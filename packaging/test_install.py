"""Проверка установщика без сети, настоящего opkg и доступа к /opt."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
ARM = "arch all 1\narch aarch64-3.10 10\narch aarch64-3.10_kn 11"
VERSION = (ROOT / "VERSION").read_text().strip()
URL = "https://github.com/myvlink/blanc-xkeen/releases/download/v" + VERSION.split("-")[0] + "/"
PREFIX = f"blanc-xkeen_{VERSION}_"


class Installer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Штатная упаковка и настоящее извлечение tar. Вместо Linux ELF для
        # трёх процессоров используем переносимый CLI с одной командой.
        tmp = tempfile.TemporaryDirectory(dir=ROOT)
        cls.addClassCleanup(tmp.cleanup)
        project = Path(tmp.name)
        cls.dist = project / "dist"
        stage = cls.dist / "stage"
        stage.mkdir(parents=True)
        for target in ("arm64", "mips", "mipsle"):
            (stage / target).write_text(f"""#!/bin/sh
echo "{target} $*" >> "$TEST_ROOT/events"
[ "$#" = 1 ] && [ "$1" = detect ] && [ "$FAIL" != detect ]
""")
        cls.build = subprocess.run([sys.executable, ROOT / "packaging/ipk.py", stage],
                                   cwd=project, text=True, capture_output=True)

    def setUp(self):
        self.assertEqual(self.build.returncode, 0, self.build.stderr)
        tmp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.opt = self.root / "opt"
        self.bin = self.opt / "bin"
        self.bin.mkdir(parents=True)
        self.cert = self.opt / "etc/ssl/cert.pem"
        self.cert.parent.mkdir(parents=True)
        self.cert.write_text("test")
        self.password = self.opt / "etc/blanc-xkeen/password"
        self.password.parent.mkdir(parents=True)
        self.code = self.password.with_name("setup-code")
        self.password.write_text("private-test-sentinel")
        self.script = self.root / "install.sh"
        # Сохраняем имена членов tar с префиксом ./opt/.
        source = (self.dist / "install.sh").read_text()
        self.script.write_text(re.sub(r"(?<!\.)/opt/", f"{self.opt}/", source))
        self.events = self.root / "events"
        self.command("opkg", r"""#!/bin/sh
case "$1" in
    print-architecture)
        echo "$*" >> "$TEST_ROOT/events"
        printf '%s\n' "$ABIS"
        [ "$FAIL" != print ] ;;
    install)
        echo "install ${2##*/}" >> "$TEST_ROOT/events"
        [ ! -e "${2%/*}/data.tar.gz" ] && [ ! -e "${2%/*}/blanc-xkeen" ] || exit 1
        [ "$#" = 2 ] && cmp "$2" "$DIST/${2##*/}" && [ "$FAIL" != install ] || exit 1
        if [ "$RUN_POSTINST" = 1 ]; then /bin/sh "$TEST_ROOT/postinst" configure; fi ;;
    list-installed)
        echo "$*" >> "$TEST_ROOT/events"
        echo "blanc-xkeen - $INSTALLED"
        [ "$FAIL" != list ] ;;
    *) echo "unexpected $*" >> "$TEST_ROOT/events"; exit 2 ;;
esac
""")
        self.command("curl", f"""#!{sys.executable}
from pathlib import Path
import os, sys
root = Path(os.environ["TEST_ROOT"])
args = sys.argv[1:]
def option(flag):
    return args[args.index(flag) + 1]
url, = [a for a in args if "://" in a]
name = url.rsplit("/", 1)[1]
with (root / "events").open("a") as log:
    print("download", name, file=log)
assert url == "{URL}" + name
assert args[0] in ("-q", "--disable")
assert "--insecure" not in args and "-k" not in args
assert "--fail" in args and "--location" in args
assert option("--proto") == option("--proto-redir") == "=https"
assert 0 < int(option("--connect-timeout")) <= int(option("--max-time")) <= 300
assert Path(option("--cacert")) == root / "opt/etc/ssl/cert.pem"
target = Path(option("--output"))
assert target.parent.parent == root / "opt"
assert target.parent.stat().st_mode & 0o777 == 0o700
assert target.name == name
dist = Path(os.environ["DIST"])
assert int(option("--max-filesize")) == (dist / name).stat().st_size
target.write_bytes((dist / (os.environ.get("SUBSTITUTE") or name)).read_bytes())
if os.environ["FAIL"] == "curl":
    sys.exit(60)
""")

    def command(self, name, content):
        path = self.bin / name
        path.write_text(content)
        path.chmod(0o755)

    def run_installer(self, *args, abis=ARM, **env):
        self.events.write_text("")
        result = subprocess.run(["/bin/sh", self.script, *args], cwd=self.root, timeout=10,
                              capture_output=True, text=True, env={
                                  "PATH": "/bin:/usr/bin", "TEST_ROOT": str(self.root),
                                  "DIST": str(self.dist), "ABIS": abis, "FAIL": "",
                                  "INSTALLED": VERSION, **env,
                              })
        output = result.stdout + result.stderr
        self.assertNotIn("private-test-sentinel", output)
        self.assertNotIn("private-code-sentinel", output)
        self.assertNotIn(str(self.password), output)
        if args or result.returncode:
            self.assertNotIn("setup-code", output)
            self.assertNotIn("password", output.lower())
            self.assertNotIn("парол", output.lower())
        return result

    def invoke(self, *args, arch="aarch64-3.10", ok=True, **env):
        before = set(self.opt.rglob("*"))
        cert = self.cert.read_bytes()
        result = self.run_installer(*args, **env)
        log = self.events.read_text().splitlines()
        self.assertEqual(result.returncode == 0, ok, (log, result.stdout, result.stderr))
        if not ok:
            self.assertRegex(result.stderr, "[А-Яа-я]")
            self.assertNotIn("успешно", result.stdout.lower())
        self.assertEqual(set(self.opt.rglob("*")), before)
        self.assertEqual(self.cert.read_bytes(), cert)
        return [line.replace(PREFIX + arch + ".ipk", "ipk") for line in log]

    def test_install_selects_exact_abi_and_detects_before_opkg(self):
        for arch, target, abis in [
            ("aarch64-3.10", "arm64", ARM),
            ("mips-3.4", "mips", " arch\tall  1\n\narch   mips-3.4\t10  "),
            ("mipsel-3.4", "mipsle", "arch mipsel-3.4_kn 11\narch noarch 1\narch mipsel-3.4 10"),
        ]:
            with self.subTest(arch=arch):
                self.assertEqual(self.invoke(arch=arch, abis=abis), [
                    "print-architecture", "download ipk", f"{target} detect", "install ipk",
                    "list-installed blanc-xkeen",
                ])

    def test_login_hint_only_after_verified_install_and_cleanup(self):
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("url", result.stdout)
        self.assertNotIn("setup-code", result.stdout)
        self.assertIn("парол", result.stdout.lower())
        self.assertIn("password", result.stdout.lower())
        self.assertEqual(self.password.read_text(), "private-test-sentinel")

    def test_first_install_wait_and_owner_hint(self):
        self.password.unlink()
        for ready in (False, True):
            if ready:
                self.code.write_text("private-code-sentinel")
            result = self.run_installer()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("url", result.stdout)
            self.assertIn("SSH", result.stdout)
            self.assertIn(f"cat {self.code}", result.stdout)
            self.assertIn("одноразов", result.stdout.lower())
            self.assertIn("one-time", result.stdout.lower())
            if not ready:
                self.assertIn("Home", result.stdout)
            self.invoke("--check")
        self.password.write_text("private-test-sentinel")
        self.assertNotIn("setup-code", self.run_installer().stdout)

    def test_installer_and_postinst_print_one_setup_hint(self):
        self.password.unlink()
        postinst = (ROOT / "packaging/postinst").read_text().replace("/opt/", f"{self.opt}/")
        (self.root / "postinst").write_text(postinst)
        for name in ("etc/init.d/S96blanc-xkeen", "sbin/blanc-xkeen"):
            path = self.opt / name
            path.parent.mkdir(parents=True)
            self.command(path, '#!/bin/sh\necho "$1" >> "$TEST_ROOT/events"\n')
        result = self.run_installer(RUN_POSTINST="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("start\ndetect\n", self.events.read_text())
        self.assertEqual(result.stdout.count(f"cat {self.code}"), 1)

    def test_check_only_runs_detection(self):
        events = ["print-architecture", "download ipk", "arm64 detect"]
        self.assertEqual(self.invoke("--check"), events)
        self.assertEqual(self.invoke("--check", FAIL="detect", ok=False), events)

    def test_no_download_on_invalid_or_ambiguous_architectures(self):
        for abis in ("", "arch all 1", "arch aarch64-3.10_kn 11", "arch x86-64 10",
                     "arch _kn 11\n" + ARM, ARM + "\narch mipsel-3.4 12", ARM + "\narch mips-3.4_kn 12",
                     "arch mips-3.4", "arch mips-3.4 10 extra", "arch mips-3.4 10;touch injected",
                     ARM + "\narch $(touch injected) 2"):
            with self.subTest(abis=abis):
                self.assertEqual(self.invoke(abis=abis, ok=False), ["print-architecture"])
                self.assertFalse((self.root / "injected").exists())
        self.assertEqual(self.invoke(FAIL="print", ok=False), ["print-architecture"])

    def test_no_url_override_or_invalid_arguments(self):
        for args in [("--check", "extra"), ("https://example.invalid/",), ("",)]:
            with self.subTest(args=args):
                self.assertEqual(self.invoke(*args, ok=False), [])

    def test_missing_ca_or_insufficient_space(self):
        self.cert.write_text("")
        self.assertFalse(any("download" in event for event in self.invoke(ok=False)))
        self.cert.write_text("test")
        self.command("df", "#!/bin/sh\necho 'Filesystem 1024-blocks Used Available Capacity Mounted'\n"
                           "echo 'disk 100 99 1 99% /opt'\n")
        self.assertEqual(self.invoke(ok=False), ["print-architecture"])

    def test_tls_failure_and_wrong_package_never_reach_extraction(self):
        self.command("tar", '#!/bin/sh\necho tar >> "$TEST_ROOT/events"\nexit 1\n')
        for options in [dict(FAIL="curl"), dict(SUBSTITUTE=PREFIX + "mips-3.4.ipk")]:
            with self.subTest(options=options):
                self.assertEqual(self.invoke(ok=False, **options), ["print-architecture", "download ipk"])

    def test_checksum_command_error_with_valid_output_is_fatal(self):
        self.command("sha256sum", f"""#!{sys.executable}
import hashlib, sys
print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest(), " -")
sys.exit(1)
""")
        self.assertEqual(self.invoke(ok=False), ["print-architecture", "download ipk"])

    def test_interrupted_download_cleans_up(self):
        self.command("curl", '#!/bin/sh\necho interrupted >> "$TEST_ROOT/events"\nkill -TERM "$PPID"\n')
        self.assertEqual(self.invoke(ok=False), ["print-architecture", "interrupted"])

    def test_extraction_and_detection_failure_prevent_install(self):
        self.assertEqual(self.invoke(ok=False, FAIL="detect"),
                         ["print-architecture", "download ipk", "arm64 detect"])
        self.command("tar", "#!/bin/sh\nexit 1\n")
        self.assertEqual(self.invoke(ok=False), ["print-architecture", "download ipk"])

    def test_cannot_release_preflight_files_before_install(self):
        self.command("rm", """#!/bin/sh
[ "$1" = -rf ] || exit 1
exec /bin/rm "$@"
""")
        self.assertEqual(self.invoke(ok=False), ["print-architecture", "download ipk", "arm64 detect"])

    def test_final_cleanup_failure_is_not_success(self):
        self.command("rm", """#!/bin/sh
[ "$1" != -rf ] || exit 1
exec /bin/rm "$@"
""")
        for args, state in [(("--check",), "Установка не выполнялась"), ((), "уже установлен")]:
            with self.subTest(args=args):
                before = set(self.opt.iterdir())
                result = self.run_installer(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotRegex(result.stdout.lower(), "успешно|проверка пройдена")
                self.assertIn(state, result.stderr)
                self.assertIn("не удалось удалить", result.stderr.lower())
                leftover, = set(self.opt.iterdir()) - before
                self.assertIn(str(leftover), result.stderr)
                self.assertEqual("list-installed blanc-xkeen" in self.events.read_text(), not args)

    def test_install_error_or_stale_version_is_not_success(self):
        installed = ["print-architecture", "download ipk", "arm64 detect", "install ipk"]
        self.assertEqual(self.invoke(ok=False, FAIL="install"), installed)
        for options in [dict(FAIL="list"), dict(INSTALLED="1.4.4-1")]:
            self.assertEqual(self.invoke(ok=False, **options), installed + ["list-installed blanc-xkeen"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
