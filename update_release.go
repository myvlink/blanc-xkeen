package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed VERSION
var versionFile string

//go:embed release.pub
var releasePEM []byte

var (
	packageVersion        = strings.TrimSuffix(versionFile, "\n")
	releaseKey            = parseReleaseKey(releasePEM)
	errReleaseRateLimit   = errors.New("GitHub временно ограничил запросы. Повторите проверку позже.")
	errReleaseUnavailable = errors.New("Не удалось загрузить данные с GitHub. Проверьте подключение к интернету и время на роутере.")
	errReleaseInvalid     = errors.New("Не удалось подтвердить версию и состав выпуска панели.")
	errReleaseSignature   = errors.New("Не удалось проверить подпись и контрольную сумму обновления.")
	errReleaseSave        = errors.New("Не удалось сохранить пакет обновления на /opt.")
)

const (
	releaseLatest      = "https://api.github.com/repos/myvlink/blanc-xkeen/releases/latest"
	releaseBase        = "https://github.com/myvlink/blanc-xkeen/releases/download/v"
	maxReleaseJSON     = 512 << 10
	maxReleaseManifest = 16 << 10
	maxReleasePackage  = 16 << 20
)

type releaseClient struct {
	transport http.RoundTripper
	key       ed25519.PublicKey
}

// Only the server and the installer exchange this evidence. Never accept a URL,
// file name or an offer from the browser.
type releaseOffer struct {
	Version   string
	Arch      string
	Digest    string
	Size      int64
	Manifest  []byte
	Signature []byte
}

func parseReleaseKey(data []byte) ed25519.PublicKey {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 {
		return nil
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil
	}
	key, _ := parsed.(ed25519.PublicKey)
	return key
}

func newReleaseClient() releaseClient {
	dialer := net.Dialer{Timeout: 8 * time.Second}
	return releaseClient{key: releaseKey, transport: &http.Transport{
		DialContext: dialer.DialContext, TLSHandshakeTimeout: 8 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second, MaxResponseHeaderBytes: 64 << 10,
		IdleConnTimeout: 30 * time.Second, DisableCompression: true,
	}}
}

var releaseCDNPath = regexp.MustCompile(`^/github-production-release-asset/[0-9]+/[A-Za-z0-9-]+$`)

func releaseRedirect(next *http.Request, via []*http.Request) error {
	u := next.URL
	if len(via) != 1 || via[0].URL.Host != "github.com" || u.Scheme != "https" ||
		u.Host != "release-assets.githubusercontent.com" || u.User != nil ||
		u.Fragment != "" || !releaseCDNPath.MatchString(u.EscapedPath()) {
		return http.ErrUseLastResponse
	}
	next.Header.Del("Referer")
	return nil
}

// A local write failure must not look like a failed GitHub request.
type releaseDestination struct{ io.Writer }

func (d releaseDestination) Write(p []byte) (int, error) {
	n, err := d.Writer.Write(p)
	if err != nil || n != len(p) {
		return n, errReleaseSave
	}
	return n, nil
}

// URLs are derived from the official repository and validated release identity.
// A transport error may contain the signed CDN query, so never return it.
func (c releaseClient) fetch(ctx context.Context, url string, limit int64, out io.Writer) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil || c.transport == nil {
		return 0, errReleaseInvalid
	}
	req.Header.Set("User-Agent", "blanc-xkeen")
	if url == releaseLatest {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	client := http.Client{Transport: c.transport, CheckRedirect: releaseRedirect}
	resp, err := client.Do(req)
	if err != nil {
		return 0, errReleaseUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		return 0, errReleaseRateLimit
	case http.StatusForbidden:
		if resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != "" {
			return 0, errReleaseRateLimit
		}
		return 0, errReleaseUnavailable
	default:
		return 0, errReleaseUnavailable
	}
	if resp.ContentLength > limit {
		return 0, errReleaseInvalid
	}
	n, err := io.Copy(releaseDestination{out}, io.LimitReader(resp.Body, limit+1))
	if err == errReleaseSave {
		return 0, err
	}
	if err != nil || (resp.ContentLength >= 0 && n != resp.ContentLength) {
		return 0, errReleaseUnavailable
	}
	if n > limit {
		return 0, errReleaseInvalid
	}
	return n, nil
}

func (c releaseClient) read(ctx context.Context, url string, limit int64) ([]byte, error) {
	var out bytes.Buffer
	if _, err := c.fetch(ctx, url, limit, &out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func supportedReleaseArch(arch string) bool {
	return arch == "aarch64-3.10" || arch == "mips-3.4" || arch == "mipsel-3.4"
}

func releaseNumber(part string) (uint64, bool) {
	n, err := strconv.ParseUint(part, 10, 31)
	return n, err == nil && strconv.FormatUint(n, 10) == part
}

func releaseTriplet(version string) ([]uint64, error) {
	parts := strings.SplitN(version, ".", 4)
	if len(parts) != 3 {
		return nil, errReleaseInvalid
	}
	values := make([]uint64, 3)
	for i, part := range parts {
		n, ok := releaseNumber(part)
		if !ok {
			return nil, errReleaseInvalid
		}
		values[i] = n
	}
	return values, nil
}

func newerRelease(version string) (bool, error) {
	current, _, _ := strings.Cut(packageVersion, "-")
	local, err := releaseTriplet(current)
	if err != nil {
		return false, err
	}
	remote, err := releaseTriplet(version)
	if err != nil {
		return false, err
	}
	return slices.Compare(remote, local) > 0, nil
}

func (o releaseOffer) filename() string {
	return "blanc-xkeen_" + o.Version + "_" + o.Arch + ".ipk"
}

var releaseDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (o releaseOffer) identity() (string, error) {
	version, revision, _ := strings.Cut(o.Version, "-")
	newer, err := newerRelease(version)
	n, ok := releaseNumber(revision)
	if err != nil || !newer || !ok || n == 0 || !supportedReleaseArch(o.Arch) || o.Size <= 0 ||
		o.Size > maxReleasePackage || !releaseDigest.MatchString(o.Digest) {
		return "", errReleaseInvalid
	}
	return releaseBase + version + "/", nil
}

type githubRelease struct {
	Tag        string `json:"tag_name"`
	Draft      *bool  `json:"draft"`
	Prerelease *bool  `json:"prerelease"`
	Assets     []struct {
		Name   string `json:"name"`
		State  string `json:"state"`
		Digest string `json:"digest"`
		Size   int64  `json:"size"`
	} `json:"assets"`
}

func (r githubRelease) offer(arch string) (*releaseOffer, error) {
	version, ok := strings.CutPrefix(r.Tag, "v")
	if !ok || r.Draft == nil || *r.Draft || r.Prerelease == nil || *r.Prerelease {
		return nil, errReleaseInvalid
	}
	newer, err := newerRelease(version)
	if err != nil || !newer {
		return nil, err
	}
	var offer *releaseOffer
	for _, asset := range r.Assets {
		remainder, ok := strings.CutPrefix(asset.Name, "blanc-xkeen_"+version+"-")
		if !ok {
			continue
		}
		revision, ok := strings.CutSuffix(remainder, "_"+arch+".ipk")
		if !ok {
			continue
		}
		digest, ok := strings.CutPrefix(asset.Digest, "sha256:")
		if !ok || offer != nil || asset.State != "uploaded" {
			return nil, errReleaseInvalid
		}
		offer = &releaseOffer{Version: version + "-" + revision, Arch: arch, Digest: digest, Size: asset.Size}
	}
	if offer == nil {
		return nil, errReleaseInvalid
	}
	return offer, nil
}

// Check is explicit. An equal or older release needs no signed assets, so the
// last unsigned release remains a valid "up to date" response.
func (c releaseClient) Check(ctx context.Context, arch string) (*releaseOffer, error) {
	if !supportedReleaseArch(arch) {
		return nil, errReleaseInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, err := c.read(ctx, releaseLatest, maxReleaseJSON)
	if err != nil {
		return nil, err
	}
	var release githubRelease
	if json.Unmarshal(raw, &release) != nil {
		return nil, errReleaseInvalid
	}
	offer, err := release.offer(arch)
	if err != nil || offer == nil {
		return nil, err
	}
	base, err := offer.identity()
	if err != nil {
		return nil, err
	}
	offer.Manifest, err = c.read(ctx, base+"SHA256SUMS", maxReleaseManifest)
	if err != nil {
		return nil, err
	}
	offer.Signature, err = c.read(ctx, base+"SHA256SUMS.sig", ed25519.SignatureSize)
	if err != nil {
		return nil, err
	}
	if !c.signed(*offer) {
		return nil, errReleaseSignature
	}
	return offer, nil
}

var releaseEntry = regexp.MustCompile(`^([0-9a-f]{64})  ([a-zA-Z0-9][a-zA-Z0-9._-]*)$`)

func (c releaseClient) signed(offer releaseOffer) bool {
	if len(c.key) != ed25519.PublicKeySize || len(offer.Manifest) > maxReleaseManifest ||
		!ed25519.Verify(c.key, offer.Manifest, offer.Signature) {
		return false
	}
	found := false
	for line := range strings.SplitSeq(strings.TrimSuffix(string(offer.Manifest), "\n"), "\n") {
		match := releaseEntry.FindStringSubmatch(line)
		if match == nil {
			return false
		}
		if match[2] == offer.filename() {
			if found || match[1] != offer.Digest {
				return false
			}
			found = true
		}
	}
	return found
}

// Download runs only after confirmation. The worker supplies a private directory
// and checks its local ABI before calling. Recheck the signed target across the
// process boundary and stream the package without keeping a second copy in RAM.
func (c releaseClient) Download(ctx context.Context, offer releaseOffer, dir string) (string, error) {
	base, err := offer.identity()
	if err != nil {
		return "", err
	}
	if !c.signed(offer) {
		return "", errReleaseSignature
	}
	path := filepath.Join(dir, offer.filename())
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", errReleaseSave
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	hash := sha256.New()
	n, err := c.fetch(ctx, base+offer.filename(), offer.Size, io.MultiWriter(file, hash))
	if err == nil && (n != offer.Size || hex.EncodeToString(hash.Sum(nil)) != offer.Digest) {
		err = errReleaseSignature
	}
	if err == nil && file.Sync() != nil {
		err = errReleaseSave
	}
	if file.Close() != nil && err == nil {
		err = errReleaseSave
	}
	if err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}
