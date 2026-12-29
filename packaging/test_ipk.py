"""Проверка готового пакета. Временный /opt не связан с роутером."""
import gzip
import hashlib
import io
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION").read_text().strip()
DIST = ROOT / "dist"
# EI_CLASS, EI_DATA, e_machine, минимальный набор инструкций Go
TARGETS = {
    "aarch64-3.10": (2, 1, 183, b"GOARM64=v8.0"),
    "mips-3.4": (1, 2, 8, b"GOMIPS=softfloat"),
    "mipsel-3.4": (1, 1, 8, b"GOMIPS=softfloat"),
}
INIT = "./opt/etc/init.d/S96blanc-xkeen"
EARLY = "./opt/etc/init.d/S04blanc-guard"
HOOK = "./opt/etc/ndm/netfilter.d/blanc-guard.sh"
BINARY = "./opt/sbin/blanc-xkeen"


class Release(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(tmp.cleanup)
        self.project = Path(tmp.name)
        shutil.copytree(ROOT / "packaging", self.project / "packaging")
        self.dist = self.project / "dist"
        self.dist.mkdir()
        self.manifest = self.dist / "SHA256SUMS"
        self.signature = self.dist / "SHA256SUMS.sig"

    def test_rebuild_uses_version_and_removes_old_signature(self):
        version = self.project / "VERSION"
        version.write_text("2.10.3-4\n")
        stage = self.dist / "stage"
        stage.mkdir()
        for target in ("arm64", "mips", "mipsle"):
            (stage / target).write_text(target)
        build = [sys.executable, "packaging/ipk.py", stage]
        subprocess.run(build, cwd=self.project, check=True, capture_output=True)
        first = self.manifest.read_bytes()
        self.assertIn(b"blanc-xkeen_2.10.3-4_aarch64-3.10.ipk\n", first)
        self.signature.write_bytes(b"stale")
        subprocess.run(build, cwd=self.project, check=True, capture_output=True)
        self.assertEqual(self.manifest.read_bytes(), first)
        self.assertFalse(self.signature.exists())
        for bad in ("2.10.3", "2.10.03-4", "2.10.3-0", "2.10.3-4\nextra", "2147483648.10.3-4"):
            version.write_text(bad + "\n")
            result = subprocess.run(build, cwd=self.project, capture_output=True)
            self.assertNotEqual(result.returncode, 0, bad)
            self.assertEqual(self.manifest.read_bytes(), first)

    def test_offline_signature_requires_matching_key_and_exact_manifest(self):
        if not shutil.which("openssl") or not subprocess.check_output(["openssl", "version"]).startswith(b"OpenSSL 3."):
            self.skipTest("для подписи нужен OpenSSL 3")
        self.manifest.write_bytes(b"a" * 64 + b"  install.sh\n")
        signer = self.project / "packaging/sign.sh"
        self.assertTrue(signer.is_file())
        for name in ("correct", "other"):
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", name],
                           cwd=self.project, check=True)
        subprocess.run(["openssl", "pkey", "-in", "correct", "-pubout", "-out", "release.pub"],
                       cwd=self.project, check=True)
        for args in ([], ["other"], ["correct", "other"]):
            result = subprocess.run([signer, *args], cwd=self.project, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(list(self.dist.iterdir()), [self.manifest])
        subprocess.run([signer, "correct"], cwd=self.project, check=True, capture_output=True)
        self.assertEqual(self.signature.stat().st_size, 64)
        verify = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", "release.pub",
                  "-rawin", "-in", self.manifest, "-sigfile", self.signature]
        subprocess.run(verify, cwd=self.project, check=True, capture_output=True)
        self.manifest.write_bytes(self.manifest.read_bytes().rstrip())
        self.assertNotEqual(subprocess.run(verify, cwd=self.project, capture_output=True).returncode, 0)


class Package(unittest.TestCase):
    def archive(self, raw, expected):
        result = {}
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
            self.assertCountEqual(tar.getnames(), list(expected))
            for entry in tar:
                self.assertEqual((entry.uid, entry.gid), (0, 0))
                self.assertEqual(entry.mode, expected[entry.name], entry.name)
                if entry.isdir():
                    continue
                self.assertTrue(entry.isfile(), entry.name)
                result[entry.name] = tar.extractfile(entry).read()
        return result

    def test_unexpected_embedded_file_is_rejected(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as staging:
            project = Path(staging)
            for source in [ROOT / "go.mod", ROOT / "build.sh", ROOT / "VERSION", ROOT / "release.pub", *ROOT.glob("*.go")]:
                shutil.copy(source, project)
            shutil.copytree(ROOT / "web", project / "web")
            shutil.copytree(ROOT / "packaging", project / "packaging")
            (project / "web/password").write_text("sentinel")
            result = subprocess.run(["./build.sh"], cwd=project, text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("web/", result.stderr)
            self.assertFalse(list((project / "dist").glob("*.ipk")))

    def test_package(self):
        self.assertTrue((ROOT / "build.sh").is_file(), "отсутствует build.sh")
        result = subprocess.run(["./build.sh"], cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE)
        packages = {arch: DIST / f"blanc-xkeen_{VERSION}_{arch}.ipk" for arch in TARGETS}
        installer, sums = DIST / "install.sh", DIST / "SHA256SUMS"
        assets = [*packages.values(), installer]
        self.assertCountEqual(result.stdout.splitlines(), [str(p.relative_to(ROOT)) for p in [*assets, sums]])
        self.assertEqual(sums.read_text().splitlines(), [
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}" for p in assets
        ])
        # The release manifest and the per-ABI decisions inside the installer
        # must both identify the actual bytes shipped in this build.
        self.check_installer_hashes(installer.read_text(), packages)
        subprocess.run(["/bin/sh", "-n", installer], check=True)
        for arch, path in packages.items():
            with self.subTest(arch=arch):
                self.check_package(arch, path.read_bytes())

    def check_installer_hashes(self, script, packages):
        bindings = re.findall(r"^\s*(\S+)\)\s+sha=([0-9a-f]{64}) bytes=(\d+) kib=\d+ ;;$", script, re.M)
        self.assertCountEqual(bindings, [
            (arch, hashlib.sha256(path.read_bytes()).hexdigest(), str(path.stat().st_size))
            for arch, path in packages.items()
        ])

    def check_package(self, arch, raw):
        outer = self.archive(raw, {
            "./debian-binary": 0o644, "./data.tar.gz": 0o644, "./control.tar.gz": 0o644,
        })
        self.assertEqual(outer["./debian-binary"], b"2.0\n")
        control = self.archive(outer["./control.tar.gz"], {
            ".": 0o755, "./control": 0o644, "./postinst": 0o755, "./prerm": 0o755,
        })
        fields = dict(line.split(": ", 1) for line in control["./control"].decode().splitlines())
        self.assertEqual(fields["Package"], "blanc-xkeen")
        self.assertEqual(fields["Version"], VERSION)
        self.assertEqual(fields["Architecture"], arch)
        self.assertEqual(fields["Depends"], "ca-bundle")
        self.assertEqual(int(fields["Installed-Size"]), len(gzip.decompress(outer["./data.tar.gz"])))
        data = self.archive(outer["./data.tar.gz"], dict.fromkeys([
            ".", "./opt", "./opt/etc", "./opt/etc/init.d", "./opt/etc/ndm",
            "./opt/etc/ndm/netfilter.d", "./opt/sbin", EARLY, INIT, HOOK, BINARY,
        ], 0o755))
        for name in (INIT, EARLY, HOOK, "postinst", "prerm"):
            script = data[name] if name in data else control["./" + name]
            self.assertEqual(script, (ROOT / "packaging" / Path(name).name).read_bytes())
            subprocess.run(["/bin/sh", "-n"], input=script, check=True)
        elf = data[BINARY]
        bits, order, machine, instructions = TARGETS[arch]
        self.assertEqual(elf[:6], b"\x7fELF" + bytes([bits, order]))
        self.assertIn(instructions, elf)
        endian = "<" if order == 1 else ">"
        self.assertEqual(struct.unpack_from(endian + "H", elf, 18)[0], machine)
        if bits == 2:
            off, = struct.unpack_from(endian + "Q", elf, 32)
            size, count = struct.unpack_from(endian + "HH", elf, 54)
        else:
            off, = struct.unpack_from(endian + "I", elf, 28)
            size, count = struct.unpack_from(endian + "HH", elf, 42)
        types = {struct.unpack_from(endian + "I", elf, off+i*size)[0] for i in range(count)}
        self.assertIn(1, types)
        self.assertFalse(types & {2, 3})  # PT_DYNAMIC, PT_INTERP
        for asset in ("index.html", "app.js", "style.css", "alps.svg", "mark.svg"):
            self.assertTrue((ROOT / "web" / asset).read_bytes() in elf, f"не встроен web/{asset}")
        for asset in ("VERSION", "release.pub"):
            self.assertTrue((ROOT / asset).read_bytes() in elf, f"не встроен {asset}")
        self.assertNotIn(str(ROOT).encode(), elf)
        self.assertNotIn(b"demo-test-only", elf)
        self.assertNotIn(b"demo-setup-code-for-preview-only", elf)


class Service(unittest.TestCase):
    """Вместо /proc и BusyBox используем изолированные файлы и команды."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.init = self.root / INIT
        self.early = self.root / EARLY
        self.hook = self.root / HOOK
        self.binary = self.root / BINARY
        self.proc = self.root / "proc"
        self.state = self.root / "opt/etc/blanc-xkeen"
        self.marker = self.state / "guard.enabled"
        self.calls = self.root / "guard-calls"
        self.bin = self.root / "opt/bin"
        self.pidfile = self.root / "opt/var/run/blanc-xkeen.pid"
        for path in (self.init.parent, self.hook.parent, self.binary.parent, self.state, self.bin, self.pidfile.parent,
                     self.proc / "41", self.proc / "42"):
            path.mkdir(parents=True)
        (self.proc / "41/exe").symlink_to("/bin/sh")  # чужой процесс с тем же именем
        (self.state / "password").write_text("existing")
        self.write(self.binary, """#!/bin/sh
if [ "$*" = detect ]; then
    echo detect >> "$TEST_ROOT/detections"
    if [ "$HOME_DOWN" = 1 ]; then
        echo '{"error":"Не удалось подтвердить Home."}'
        exit 1
    fi
    echo '{"url":"https://10.13.6.9:9443","bridge":"br5","policy":"Policy7","wan":"GigabitEthernet0/Vlan2"}'
    exit 0
fi
echo "$*" >> "$TEST_ROOT/guard-calls"
case "$*" in
    "guard ensure")
        if [ "$NESTED" = 1 ]; then
            NESTED=0 table=filter "$TEST_ROOT/opt/etc/ndm/netfilter.d/blanc-guard.sh" hook
        fi
        if [ -e "$TEST_ROOT/xtables.lock" ]; then
            rm "$TEST_ROOT/xtables.lock"
            exit 1
        fi
        [ "$RCI" != down ] ;;
    "guard status")
        [ -d "$TEST_ROOT/opt/etc/blanc-xkeen" ] && [ "$ORPHAN" != 1 ] || exit 1
        if [ -e "$TEST_ROOT/opt/etc/blanc-xkeen/guard.enabled" ]; then
            echo '{"enabled":true,"active":true}'
        else
            echo '{"enabled":false,"active":false}'
        fi ;;
    *) exit 2 ;;
esac
""")
        self.write(self.bin / "pidof", '#!/bin/sh\n[ "$1" = blanc-xkeen ] && echo 41 43 42\n')
        self.write(self.binary.parent / "start-stop-daemon", r"""#!/bin/sh
binary="$TEST_ROOT/opt/sbin/blanc-xkeen"
pidfile="$TEST_ROOT/opt/var/run/blanc-xkeen.pid"
case "$*" in
    "-S -b -x $binary")
        [ "$TEST_ROOT/proc/43/exe" -ef "$binary" ] && exit 1 ;;
    "-S -b -x $binary -m -p $pidfile")
        if [ -f "$pidfile" ] && [ "$TEST_ROOT/proc/$(cat "$pidfile")/exe" -ef "$binary" ]; then
            exit 1
        fi
        echo 42 > "$pidfile" ;;
    *) exit 2 ;;
esac
echo "$SSL_CERT_FILE $PATH" >> "$TEST_ROOT/starts"
[ "$FAIL" = 1 ] && exit 0
printf '%s\000' "$binary" > "$TEST_ROOT/proc/42/cmdline"
ln -s "$binary" "$TEST_ROOT/proc/42/exe"
""")
        for dest in (self.init, self.root / "postinst", self.root / "prerm", self.early, self.hook):
            source = ROOT / "packaging" / dest.name
            self.assertTrue(source.is_file(), f"отсутствует {dest.name}")
            script = source.read_text().replace("#!/opt/bin/sh", "#!/bin/sh", 1)
            script = script.replace("/opt/", f"{self.root}/opt/").replace("/proc/", f"{self.root}/proc/")
            if dest == self.early:
                header, rest = script.split("\n", 1)
                script = header + "\n" + """
sleep() {
    echo "$1" >> "$TEST_ROOT/delays"
    if [ "$DISABLE" = 1 ]; then
        rm "$TEST_ROOT/opt/etc/blanc-xkeen/guard.enabled"
    fi
    # При запуске панели разрешаем повтор только после возврата из S96.
    while [ -f "$TEST_ROOT/hold" ]; do command sleep 0.02; done
}
""" + rest
            if dest == self.init:
                # Реальные сигналы не посылаем. Имитируем завершение после двух ожиданий.
                header, rest = script.split("\n", 1)
                script = header + "\n" + """
kill() { pending=1; echo "$*" >> "$TEST_ROOT/signals"; }
sleep() {
    [ "$pending" = 1 ] || return 0
    echo "$1" >> "$TEST_ROOT/waits"
    if [ "$HANG" != 1 ] && [ "$(wc -l < "$TEST_ROOT/waits")" -ge 2 ]; then
        pending=0
        rm -f "$TEST_ROOT/proc/42/exe"
        if [ "$ENABLE_ON_STOP" = 1 ]; then
            echo fff > "$TEST_ROOT/opt/etc/blanc-xkeen/guard.enabled"
        fi
    fi
}
""" + rest
            self.write(dest, script)

    def write(self, path, text):
        path.write_text(text)
        path.chmod(0o755)

    def invoke(self, *args, script=None, ok=True, **env):
        result = subprocess.run([script or self.init, *args], capture_output=True, text=True,
                                timeout=10, env={"TEST_ROOT": str(self.root), "PATH": "/bin:/usr/bin", **env})
        self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)
        return result

    def await_ensures(self, count):
        for _ in range(200):
            if self.calls.exists() and len(self.calls.read_text().splitlines()) >= count:
                break
            time.sleep(0.01)
        self.assertEqual(self.calls.read_text().splitlines(), ["guard ensure"] * count)

    def test_boot_retries_ensure_without_blocking_panel(self):
        self.marker.write_text("fff\n")
        self.invoke("start", script=self.early, RCI="down")
        self.assertEqual(self.calls.read_text().splitlines(), ["guard ensure"] * 2)
        self.assertFalse((self.root / "starts").exists())
        hold = self.root / "hold"
        hold.touch()
        try:
            self.invoke("start", RCI="down")
            self.invoke("status")
        finally:
            hold.unlink()
        self.await_ensures(4)
        self.invoke("stop")
        self.invoke("stop", script=self.early)
        self.assertEqual(self.calls.read_text().splitlines(), ["guard ensure"] * 4)
        self.assertEqual(self.marker.read_text(), "fff\n")

    def test_filter_retries_once_after_contention_unless_disabled(self):
        self.marker.write_text("fff\n")
        (self.root / "xtables.lock").touch()
        self.invoke("hook", script=self.hook, table="filter", NESTED="1")
        self.assertEqual(self.calls.read_text().splitlines(), ["guard ensure"] * 2)
        self.assertEqual((self.root / "delays").read_text().splitlines(), ["1"])
        self.invoke("hook", script=self.hook, table="filter", DISABLE="1", RCI="down")
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.calls.read_text().splitlines(), ["guard ensure"] * 3)

    def test_filter_hook_ignores_unrelated_tables_and_recursion(self):
        self.marker.write_text("fff\n")
        for table in ("raw", "nat", "mangle", "security"):
            self.invoke("hook", script=self.hook, table=table, type="iptables")
        self.invoke("hook", script=self.hook, table="filter", type="ebtables")
        self.invoke("hook", script=self.hook, family="bridge")
        self.assertFalse(self.calls.exists())
        for event in ({"type": "iptables", "table": "filter"}, {"type": "ip6tables", "table": "filter"},
                      {"family": "inet6"}, {}):
            self.invoke("hook", script=self.hook, NESTED="1", **event)
        self.assertEqual(self.calls.read_text().splitlines(), ["guard ensure"] * 4)
        self.assertFalse((self.root / "starts").exists())

    def test_boot_hook(self):
        self.marker.write_text("ffffaaa\n")
        self.invoke("hook", script=self.hook, table="mangle", type="iptables")
        self.assertFalse(self.calls.exists())
        (self.state / "boot.enabled").write_text("Policy0 PPPoE0\n")
        self.invoke("hook", script=self.hook, table="mangle", type="iptables")
        self.invoke("hook", script=self.hook, table="mangle", type="ip6tables")
        self.assertEqual(self.calls.read_text().splitlines(), ["guard ensure"] * 2)
        self.marker.unlink()
        self.invoke("remove", script=self.root / "prerm", ok=False)

    def test_enabled_restart_upgrade_and_remove(self):
        self.marker.write_text("fff\n")
        self.invoke("start")
        self.await_ensures(1)
        self.invoke("restart")
        self.await_ensures(2)
        self.invoke("upgrade", VERSION, script=self.root / "prerm")
        self.invoke("status", ok=False)
        self.assertEqual(self.marker.read_text(), "fff\n")
        self.invoke("configure", script=self.root / "postinst")
        self.invoke("status")
        self.await_ensures(3)
        self.assertEqual(self.marker.read_text(), "fff\n")
        result = self.invoke("remove", script=self.root / "prerm", ok=False)
        self.assertIn("guard off", result.stderr)
        self.assertEqual(self.marker.read_text(), "fff\n")
        self.invoke("status")
        self.marker.unlink()
        self.invoke("remove", script=self.root / "prerm", ORPHAN="1", ok=False)
        self.invoke("status")
        self.invoke("remove", script=self.root / "prerm")
        self.invoke("status", ok=False)

    def test_remove_detects_inflight_enable(self):
        self.invoke("start")
        self.invoke("remove", script=self.root / "prerm", ENABLE_ON_STOP="1", ok=False)
        self.assertTrue(self.marker.exists())
        self.invoke("status")

    def test_guard_process_is_not_the_panel(self):
        cli = self.proc / "43"
        cli.mkdir()
        (cli / "exe").symlink_to(self.binary)
        (cli / "cmdline").write_bytes(str(self.binary).encode() + b"\0guard\0ensure\0")
        self.pidfile.write_text("43\n")  # после сбоя PID мог достаться CLI
        self.invoke("status", ok=False)
        self.invoke("stop")
        self.assertFalse((self.root / "signals").exists())
        self.invoke("start")
        self.invoke("status")
        self.invoke("stop")
        self.invoke("status", ok=False)
        self.assertEqual((self.root / "signals").read_text().splitlines(), ["-TERM 42"])
        self.assertFalse(self.pidfile.exists())

    def test_postinst_closes_update_lock_before_start(self):
        for script in (self.init, self.binary):
            self.write(script, """#!/bin/sh
(echo inherited >&3) 2>/dev/null
echo "$1" >> "$TEST_ROOT/started"
""")
        subprocess.run(["/bin/sh", "-c", 'exec 3>"$TEST_ROOT/lock"; exec "$TEST_ROOT/postinst" configure'],
                       env={"TEST_ROOT": str(self.root), "PATH": "/usr/bin:/bin"}, check=True)
        self.assertEqual((self.root / "started").read_text().splitlines(), ["start", "detect"])
        self.assertEqual((self.root / "lock").read_bytes(), b"")

    def test_postinst_displays_detected_panel_without_exposing_access_data(self):
        postinst = self.root / "postinst"
        result = self.invoke("configure", script=postinst)
        self.assertIn("https://10.13.6.9:9443", result.stdout)
        self.assertIn("Policy7", result.stdout)
        self.assertIn("GigabitEthernet0/Vlan2", result.stdout)
        self.assertNotIn("existing", result.stdout + result.stderr)
        self.assertNotIn("setup-code", result.stdout + result.stderr)
        self.assertNotIn(str(self.state / "password"), result.stdout + result.stderr)
        self.assertEqual((self.root / "detections").read_text().splitlines(), ["detect"])
        self.assertFalse(self.calls.exists())

    def test_postinst_setup_hint_only_for_pending_owner(self):
        password = self.state / "password"
        password.unlink()
        code = self.state / "setup-code"
        code.write_text("private-code-sentinel")
        for active in (False, True):
            if active:
                password.write_text("private-verifier-sentinel")
            result = self.invoke("configure", script=self.root / "postinst")
            output = result.stdout + result.stderr
            self.assertNotIn("sentinel", output)
            self.assertNotIn(str(password), output)
            if active:
                self.assertNotIn("setup-code", output)
            else:
                self.assertIn("SSH", output)
                self.assertIn(f"cat {code}", output)

    def test_postinst_no_home_reports_wait_and_allows_service_retry(self):
        shutil.rmtree(self.state)
        result = self.invoke("configure", script=self.root / "postinst", HOME_DOWN="1")
        self.assertIn("Home", result.stdout + result.stderr)
        self.assertIn("повтор", result.stderr.lower())
        self.assertIn(f"cat {self.state / 'setup-code'}", result.stdout + result.stderr)
        self.assertIn("SSH", result.stdout + result.stderr)
        self.assertNotIn("https://", result.stdout + result.stderr)
        self.invoke("status")
        self.assertTrue(self.state.is_dir())
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
        self.assertEqual(list(self.state.iterdir()), [])
        self.invoke("remove", script=self.root / "prerm", ORPHAN="1", ok=False)
        self.invoke("remove", script=self.root / "prerm")
        self.invoke("status", ok=False)

    def test_service_refuses_unsafe_state_directory(self):
        other = self.root / "other"
        self.state.rename(other)
        other.chmod(0o755)
        self.state.symlink_to(other)
        self.invoke("configure", script=self.root / "postinst", HOME_DOWN="1", ok=False)
        self.assertEqual(other.stat().st_mode & 0o777, 0o755)
        self.state.unlink()
        self.state.write_text("keep")
        self.invoke("start", ok=False)
        self.assertEqual(self.state.read_text(), "keep")
        self.assertFalse((self.root / "starts").exists())

    def test_install_restart_upgrade_and_remove(self):
        self.invoke("start", script=self.early)
        self.invoke("hook", script=self.hook, table="filter")
        self.invoke("status", ok=False)
        self.invoke("stop")
        self.assertFalse((self.root / "signals").exists())
        self.invoke("configure", script=self.root / "postinst")
        self.invoke("start")
        self.invoke("status")
        env, = (self.root / "starts").read_text().splitlines()
        cert, path = env.split(" ", 1)
        self.assertEqual(cert, str(self.root / "opt/etc/ssl/cert.pem"))
        self.assertIn(str(self.bin), path.split(":"))
        self.assertIn(str(self.binary.parent), path.split(":"))
        self.invoke("restart")
        self.invoke("status")
        self.assertEqual(len((self.root / "starts").read_text().splitlines()), 2)
        self.invoke("upgrade", VERSION, script=self.root / "prerm")
        self.invoke("status", ok=False)
        self.assertEqual((self.root / "signals").read_text().splitlines(), ["-TERM 42", "-TERM 42"])
        self.invoke("configure", script=self.root / "postinst")
        self.invoke("status")
        self.assertEqual(len((self.root / "starts").read_text().splitlines()), 3)
        self.assertFalse(self.calls.exists())
        self.assertFalse(self.marker.exists())
        self.invoke("remove", script=self.root / "prerm")
        self.invoke("status", ok=False)
        self.assertEqual((self.state / "password").read_text(), "existing")

    def test_timeout_never_forces_or_restarts(self):
        self.invoke("start")
        self.invoke("restart", HANG="1", ok=False)
        self.assertEqual((self.root / "signals").read_text().splitlines(), ["-TERM 42"])
        self.assertGreaterEqual(sum(map(int, (self.root / "waits").read_text().splitlines())), 120)
        self.assertEqual(len((self.root / "starts").read_text().splitlines()), 1)
        self.invoke("status")

    def test_offline_and_failed_start(self):
        self.marker.write_text("fff\n")
        self.invoke("configure", script=self.root / "postinst", IPKG_NO_SCRIPT="1")
        self.invoke("configure", script=self.root / "postinst", IPKG_INSTROOT="/staging")
        self.assertFalse((self.root / "detections").exists())
        self.invoke("remove", script=self.root / "prerm", IPKG_NO_SCRIPT="1")
        self.invoke("remove", script=self.root / "prerm", IPKG_INSTROOT="/staging")
        self.assertFalse(self.calls.exists())
        self.assertFalse((self.root / "starts").exists())
        self.invoke("configure", script=self.root / "postinst", FAIL="1", ok=False)
        self.invoke("status", ok=False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
