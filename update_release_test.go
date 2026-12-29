package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"
)

const (
	fixtureLatest = "https://api.github.com/repos/myvlink/blanc-xkeen/releases/latest"
	fixtureCDN    = "https://release-assets.githubusercontent.com/github-production-release-asset/123/abc?token=secret"
)

var (
	fixtureCurrent, _, _ = strings.Cut(packageVersion, "-")
	fixtureFuture        = nextFixtureRelease(fixtureCurrent)
	fixtureNext          = fixtureFuture + "-2"
	fixtureBase          = "https://github.com/myvlink/blanc-xkeen/releases/download/v" + fixtureFuture + "/"
)

// Keep the 1.9 → 1.10 numeric comparison while advancing with VERSION.
func nextFixtureRelease(version string) string {
	var major, minor, patch uint64
	if _, err := fmt.Sscanf(version, "%d.%d.%d", &major, &minor, &patch); err != nil {
		panic(err)
	}
	return fmt.Sprintf("%d.%d.0", major, max(10, minor+1))
}

type releaseFixture struct {
	t                        *testing.T
	client                   releaseClient
	private                  ed25519.PrivateKey
	release, asset           map[string]any
	name, digest             string
	ipk, manifest, signature []byte
	requests                 []string
	change                   func(string, *http.Response)
}

func testRelease(t *testing.T, arch string) *releaseFixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &releaseFixture{t: t, private: private, ipk: []byte("test package")}
	f.client = releaseClient{transport: f, key: public}
	f.name = "blanc-xkeen_" + fixtureNext + "_" + arch + ".ipk"
	f.digest = fmt.Sprintf("%x", sha256.Sum256(f.ipk))
	f.asset = map[string]any{"name": f.name, "state": "uploaded", "size": len(f.ipk), "digest": "sha256:" + f.digest,
		"browser_download_url": "https://example.invalid/secret"}
	f.release = map[string]any{"tag_name": "v" + fixtureFuture, "draft": false, "prerelease": false, "assets": []any{f.asset}}
	f.manifest = []byte(f.digest + "  " + f.name + "\n" + strings.Repeat("a", 64) + "  install.sh\n")
	f.signature = ed25519.Sign(private, f.manifest)
	return f
}

func (f *releaseFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	deadline, ok := r.Context().Deadline()
	if !ok || time.Until(deadline) > 3*time.Minute || r.Method != "GET" || r.Body != nil ||
		r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Referer() != "" {
		f.t.Fatalf("unexpected request %s %s %v", r.Method, r.URL, r.Header)
	}
	url := r.URL.String()
	f.requests = append(f.requests, url)
	var body []byte
	switch url {
	case fixtureLatest:
		body, _ = json.Marshal(f.release)
	case fixtureBase + "SHA256SUMS":
		body = f.manifest
	case fixtureBase + "SHA256SUMS.sig":
		body = f.signature
	case fixtureBase + f.name, fixtureCDN:
		body = f.ipk
	default:
		f.t.Fatalf("unexpected URL %s", url)
	}
	response := &http.Response{StatusCode: 200, Header: http.Header{}, ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body))}
	if f.change != nil {
		f.change(url, response)
	}
	if response.StatusCode == 0 {
		return nil, errors.New("secret transport details")
	}
	return response, nil
}

func (f *releaseFixture) check(arch string) releaseOffer {
	f.t.Helper()
	offer, err := f.client.Check(f.t.Context(), arch)
	if err != nil || offer == nil {
		f.t.Fatalf("expected an update, got %v, %v", offer, err)
	}
	return *offer
}

func TestReleaseEmbeddedVersionAndKey(t *testing.T) {
	version, err := os.ReadFile("VERSION")
	if err != nil || packageVersion != strings.TrimSpace(string(version)) {
		t.Fatalf("embedded version %q, VERSION %q, err %v", packageVersion, version, err)
	}
	t.Logf("blanc-xkeen %s", packageVersion)
	client := newReleaseClient()
	der, err := x509.MarshalPKIXPublicKey(client.key)
	if err != nil || len(client.key) != ed25519.PublicKeySize {
		t.Fatalf("embedded Ed25519 key is invalid: %v", err)
	}
	public, err := os.ReadFile("release.pub")
	if err != nil || !bytes.Equal(public, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})) {
		t.Fatalf("embedded key does not match release.pub: %v", err)
	}
}

func TestReleaseCheckAndDownload(t *testing.T) {
	for _, arch := range []string{"aarch64-3.10", "mips-3.4", "mipsel-3.4"} {
		t.Run(arch, func(t *testing.T) {
			f := testRelease(t, arch)
			f.release["assets"] = []any{map[string]any{"name": "install.sh"}, f.asset, map[string]any{"name": "source.zip"}}
			offer := f.check(arch)
			if offer.Version != fixtureNext || offer.Arch != arch || offer.Digest != f.digest || offer.Size != int64(len(f.ipk)) ||
				!bytes.Equal(offer.Manifest, f.manifest) || !bytes.Equal(offer.Signature, f.signature) {
				t.Fatalf("incomplete offer %+v", offer)
			}
			if !slices.Equal(f.requests, []string{fixtureLatest, fixtureBase + "SHA256SUMS", fixtureBase + "SHA256SUMS.sig"}) {
				t.Fatal(f.requests)
			}
			f.change = func(url string, response *http.Response) {
				if url == fixtureBase+f.name {
					response.StatusCode = 302
					response.Header.Set("Location", fixtureCDN)
				}
			}
			dir := t.TempDir()
			path, err := f.client.Download(t.Context(), offer, dir)
			if err != nil || path != filepath.Join(dir, f.name) || !slices.Equal(f.requests[3:], []string{fixtureBase + f.name, fixtureCDN}) {
				t.Fatalf("path %q, err %v, requests %v", path, err, f.requests)
			}
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("unexpected package permissions %v %v", info, err)
			}
			data, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(data, f.ipk) {
				t.Fatalf("wrong bytes %q, %v", data, err)
			}
		})
	}
}

func TestReleaseOlderOrEqualDoesNotFetchManifest(t *testing.T) {
	for _, tag := range []string{"v1.5.0", "v1.5.100", "v1.6.0", "v0.99.99", "v" + fixtureCurrent} {
		f := testRelease(t, "mips-3.4")
		f.release["tag_name"] = tag
		delete(f.release, "assets")
		offer, err := f.client.Check(t.Context(), "mips-3.4")
		if err != nil || offer != nil || !slices.Equal(f.requests, []string{fixtureLatest}) {
			t.Fatalf("%s got %v, %v, %v", tag, offer, err, f.requests)
		}
	}
}

func TestReleaseRequiresExactStablePackage(t *testing.T) {
	const arch = "mips-3.4"
	for _, bad := range []string{"", "1.10.0", "v1.10", "v1.10.0-1", "v1.10.0-beta", "v1.010.0", "v1.+10.0", "v1.10.0/..", "v999999999999999999999.0.0"} {
		f := testRelease(t, arch)
		f.release["tag_name"] = bad
		if offer, err := f.client.Check(t.Context(), arch); err == nil || offer != nil || len(f.requests) != 1 {
			t.Fatalf("accepted %q", bad)
		}
	}
	for name, change := range map[string]func(*releaseFixture){
		"prerelease":        func(f *releaseFixture) { f.release["prerelease"] = true },
		"draft":             func(f *releaseFixture) { f.release["draft"] = true },
		"draft absent":      func(f *releaseFixture) { delete(f.release, "draft") },
		"prerelease absent": func(f *releaseFixture) { delete(f.release, "prerelease") },
		"no assets":         func(f *releaseFixture) { delete(f.release, "assets") },
		"ambiguous":         func(f *releaseFixture) { f.release["assets"] = []any{f.asset, f.asset} },
		"wrong ABI":         func(f *releaseFixture) { f.asset["name"] = "blanc-xkeen_" + fixtureNext + "_mipsel-3.4.ipk" },
		"wrong version": func(f *releaseFixture) {
			f.asset["name"] = "blanc-xkeen_" + nextFixtureRelease(fixtureFuture) + "-2_mips-3.4.ipk"
		},
		"bad revision":      func(f *releaseFixture) { f.asset["name"] = "blanc-xkeen_" + fixtureFuture + "-02_mips-3.4.ipk" },
		"zero revision":     func(f *releaseFixture) { f.asset["name"] = "blanc-xkeen_" + fixtureFuture + "-0_mips-3.4.ipk" },
		"unsafe name":       func(f *releaseFixture) { f.asset["name"] = "../" + f.name },
		"not uploaded":      func(f *releaseFixture) { f.asset["state"] = "starter" },
		"empty":             func(f *releaseFixture) { f.asset["size"] = 0 },
		"huge":              func(f *releaseFixture) { f.asset["size"] = 1 << 30 },
		"missing digest":    func(f *releaseFixture) { delete(f.asset, "digest") },
		"wrong digest type": func(f *releaseFixture) { f.asset["digest"] = "sha1:" + f.digest },
		"bad hex":           func(f *releaseFixture) { f.asset["digest"] = "sha256:" + strings.Repeat("z", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			f := testRelease(t, arch)
			change(f)
			if offer, err := f.client.Check(t.Context(), arch); err == nil || offer != nil || len(f.requests) != 1 {
				t.Fatalf("unexpected offer %v, %v, %v", offer, err, f.requests)
			}
		})
	}
	f := testRelease(t, arch)
	for _, bad := range []string{"", "../", "mips-3.4_kn", "x86-64"} {
		if _, err := f.client.Check(t.Context(), bad); err == nil || len(f.requests) != 0 {
			t.Fatalf("accepted arch %q", bad)
		}
	}
}

func TestReleaseChecksSignedManifest(t *testing.T) {
	for name, change := range map[string]func(*releaseFixture){
		"signature absent":   func(f *releaseFixture) { f.signature = nil },
		"signature modified": func(f *releaseFixture) { f.signature[1]++ },
		"signature too long": func(f *releaseFixture) { f.signature = append(f.signature, 0) },
		"changed bytes":      func(f *releaseFixture) { f.manifest = bytes.TrimSpace(f.manifest) },
		"wrong key":          func(f *releaseFixture) { f.client.key = newReleaseClient().key },
		"wrong digest":       func(f *releaseFixture) { f.asset["digest"] = "sha256:" + strings.Repeat("a", 64) },
		"unsigned":           func(f *releaseFixture) { f.manifest = nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := testRelease(t, "mips-3.4")
			change(f)
			if offer, err := f.client.Check(t.Context(), "mips-3.4"); err == nil || offer != nil {
				t.Fatalf("unexpected offer %v, %v", offer, err)
			}
		})
	}
	f := testRelease(t, "mips-3.4")
	line := f.digest + "  " + f.name + "\n"
	for _, data := range []string{line + line, line + "malformed\n", strings.Replace(line, f.name, "./"+f.name, 1),
		strings.Replace(line, "mips-", "mipsel-", 1), strings.Repeat(line, 1024)} {
		f.manifest = []byte(data)
		f.signature = ed25519.Sign(f.private, f.manifest)
		if offer, err := f.client.Check(t.Context(), "mips-3.4"); err == nil || offer != nil {
			t.Fatalf("accepted bad signed manifest (%d bytes)", len(data))
		}
	}
}

func TestReleaseNetworkFailures(t *testing.T) {
	for _, test := range []struct {
		code      int
		remaining string
		limited   bool
	}{{0, "", false}, {403, "0", true}, {403, "42", false}, {404, "", false}, {429, "", true}, {500, "", false}} {
		f := testRelease(t, "mips-3.4")
		f.change = func(_ string, response *http.Response) {
			response.StatusCode = test.code
			response.Header.Set("X-RateLimit-Remaining", test.remaining)
			response.Body = io.NopCloser(strings.NewReader("secret response"))
		}
		offer, err := f.client.Check(t.Context(), "mips-3.4")
		if err == nil || offer != nil || strings.Contains(err.Error(), "secret") ||
			errors.Is(err, errReleaseRateLimit) != test.limited {
			t.Fatalf("%+v: unexpected offer %v, %v", test, offer, err)
		}
	}
	for _, body := range []string{"{}", "{", "null", strings.Repeat(" ", 1<<20) + `{"tag_name":"v1.5.0","draft":false,"prerelease":false}`} {
		f := testRelease(t, "mips-3.4")
		f.change = func(_ string, response *http.Response) {
			response.ContentLength = -1
			response.Body = io.NopCloser(strings.NewReader(body))
		}
		if offer, err := f.client.Check(t.Context(), "mips-3.4"); err == nil || offer != nil {
			t.Fatalf("accepted invalid API response (%d bytes)", len(body))
		}
	}
	for _, target := range []string{fixtureLatest, fixtureBase + "SHA256SUMS", fixtureBase + "SHA256SUMS.sig"} {
		f := testRelease(t, "mips-3.4")
		f.change = func(url string, response *http.Response) {
			if url == target {
				response.ContentLength++
			}
		}
		if offer, err := f.client.Check(t.Context(), "mips-3.4"); err == nil || offer != nil {
			t.Fatalf("ignored early EOF for %s", target)
		}
	}
}

func TestReleaseRefusesRedirects(t *testing.T) {
	for _, location := range []string{
		"http://release-assets.githubusercontent.com/github-production-release-asset/1/abc",
		"https://release-assets.githubusercontent.com:443/github-production-release-asset/1/abc",
		"https://secret@release-assets.githubusercontent.com/github-production-release-asset/1/abc",
		"https://release-assets.githubusercontent.com.evil.invalid/github-production-release-asset/1/abc",
		"https://release-assets.githubusercontent.com/unrelated", "https://127.0.0.1/secret",
		"https://github.com/other/repo", "/somewhere",
	} {
		f := testRelease(t, "mips-3.4")
		f.change = func(url string, response *http.Response) {
			if url == fixtureBase+"SHA256SUMS" {
				response.StatusCode = 302
				response.Header.Set("Location", location)
			}
		}
		if _, err := f.client.Check(t.Context(), "mips-3.4"); err == nil || strings.Contains(err.Error(), "secret") || len(f.requests) != 2 {
			t.Fatalf("unsafe redirect %s, %v, %v", location, err, f.requests)
		}
	}
	for _, target := range []string{fixtureLatest, fixtureBase + "SHA256SUMS"} {
		f := testRelease(t, "mips-3.4")
		f.change = func(url string, response *http.Response) {
			if url == target || url == fixtureCDN {
				response.StatusCode = 302
				response.Header.Set("Location", fixtureCDN)
			}
		}
		if _, err := f.client.Check(t.Context(), "mips-3.4"); err == nil || strings.Contains(err.Error(), "secret") || len(f.requests) > 3 ||
			(target == fixtureLatest && len(f.requests) != 1) {
			t.Fatalf("unsafe redirect chain %s, %v, %v", target, err, f.requests)
		}
	}
}

func TestReleaseDownloadRefusesChangedTarget(t *testing.T) {
	for name, change := range map[string]func(*releaseFixture, *releaseOffer){
		"bad signature":      func(f *releaseFixture, o *releaseOffer) { o.Signature[0]++ },
		"unverified version": func(f *releaseFixture, o *releaseOffer) { o.Version = nextFixtureRelease(fixtureFuture) + "-1" },
		"old signed version": func(f *releaseFixture, o *releaseOffer) {
			o.Version = "1.5.0-1"
			o.Manifest = bytes.ReplaceAll(o.Manifest, []byte(fixtureNext), []byte(o.Version))
			o.Signature = ed25519.Sign(f.private, o.Manifest)
		},
		"bad arch":         func(f *releaseFixture, o *releaseOffer) { o.Arch = "../" },
		"changed digest":   func(f *releaseFixture, o *releaseOffer) { o.Digest = strings.Repeat("0", 64) },
		"oversized":        func(f *releaseFixture, o *releaseOffer) { o.Size = 1 << 30 },
		"wrong size":       func(f *releaseFixture, o *releaseOffer) { o.Size++ },
		"tampered package": func(f *releaseFixture, o *releaseOffer) { f.ipk[2]++ },
		"truncated":        func(f *releaseFixture, o *releaseOffer) { f.ipk = f.ipk[:len(f.ipk)-1] },
		"extra bytes":      func(f *releaseFixture, o *releaseOffer) { f.ipk = append(f.ipk, 'x') },
	} {
		t.Run(name, func(t *testing.T) {
			f := testRelease(t, "mips-3.4")
			o := f.check("mips-3.4")
			change(f, &o)
			f.change = func(_ string, response *http.Response) { response.ContentLength = -1 }
			dir := t.TempDir()
			path, err := f.client.Download(t.Context(), o, dir)
			files, listErr := os.ReadDir(dir)
			if err == nil || path != "" || listErr != nil || len(files) != 0 {
				t.Fatalf("path=%q err=%v files=%v listErr=%v", path, err, files, listErr)
			}
		})
	}
}

func TestReleaseDownloadNeverOverwrites(t *testing.T) {
	f := testRelease(t, "mips-3.4")
	o := f.check("mips-3.4")
	dir := t.TempDir()
	path := filepath.Join(dir, f.name)
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.Download(t.Context(), o, dir); err == nil {
		t.Fatal("overwrote an existing file")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
		t.Fatalf("existing file %q, %v", data, err)
	}
}

type fullReleaseDisk struct{}

func (fullReleaseDisk) Write([]byte) (int, error) { return 0, syscall.ENOSPC }

func TestReleaseDownloadReadAndWriteErrors(t *testing.T) {
	f := testRelease(t, "mips-3.4")
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := f.client.fetch(ctx, fixtureBase+f.name, 1024, fullReleaseDisk{}); err != errReleaseSave {
		t.Errorf("full disk: %v", err)
	}
	f.change = func(_ string, response *http.Response) {
		response.Body = io.NopCloser(iotest.ErrReader(syscall.ENOSPC))
	}
	if _, err := f.client.fetch(ctx, fixtureBase+f.name, 1024, io.Discard); err != errReleaseUnavailable {
		t.Errorf("response error: %v", err)
	}
}
