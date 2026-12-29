"""Собрать пакет Entware из явного набора файлов без локальных метаданных."""
import gzip
import hashlib
import io
from pathlib import Path
import sys
import tarfile


SCRIPTS = Path(__file__).parent
VERSION = "1.5.0-1"
TARGETS = {"aarch64-3.10": "arm64", "mips-3.4": "mips", "mipsel-3.4": "mipsle"}


def archive(entries):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, mode, data in entries:
            info = tarfile.TarInfo(name)
            info.mode = mode
            if data is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return output.getvalue()


def compress(raw):
    return gzip.compress(raw, compresslevel=9, mtime=0)


def package(binary, arch):
    data = archive([
        (".", 0o755, None),
        ("./opt", 0o755, None),
        ("./opt/etc", 0o755, None),
        ("./opt/etc/init.d", 0o755, None),
        ("./opt/etc/init.d/S04blanc-guard", 0o755, (SCRIPTS / "S04blanc-guard").read_bytes()),
        ("./opt/etc/init.d/S96blanc-xkeen", 0o755, (SCRIPTS / "S96blanc-xkeen").read_bytes()),
        ("./opt/etc/ndm", 0o755, None),
        ("./opt/etc/ndm/netfilter.d", 0o755, None),
        ("./opt/etc/ndm/netfilter.d/blanc-guard.sh", 0o755, (SCRIPTS / "blanc-guard.sh").read_bytes()),
        ("./opt/sbin", 0o755, None),
        ("./opt/sbin/blanc-xkeen", 0o755, binary.read_bytes()),
    ])
    control = f"""Package: blanc-xkeen
Version: {VERSION}
Depends: ca-bundle
Section: net
Architecture: {arch}
Installed-Size: {len(data)}
Description: Локальная HTTPS-панель проверки и выбора локаций BlancVPN для XKeen
"""
    metadata = archive([
        (".", 0o755, None),
        ("./control", 0o644, control.encode()),
        ("./postinst", 0o755, (SCRIPTS / "postinst").read_bytes()),
        ("./prerm", 0o755, (SCRIPTS / "prerm").read_bytes()),
    ])
    ipk = archive([
        ("./debian-binary", 0o644, b"2.0\n"),
        ("./data.tar.gz", 0o644, compress(data)),
        ("./control.tar.gz", 0o644, compress(metadata)),
    ])
    return compress(ipk), len(data)


def build(stage):
    sums = {}
    installer = (SCRIPTS / "install.sh.in").read_text(encoding="utf-8")
    installer = installer.replace("@VERSION@", VERSION).replace("@RELEASE@", VERSION.rsplit("-", 1)[0])
    for arch, target in TARGETS.items():
        raw, installed = package(stage / target, arch)
        name = f"blanc-xkeen_{VERSION}_{arch}.ipk"
        (stage / name).write_bytes(raw)
        sums[name] = hashlib.sha256(raw).hexdigest()
        # Одновременно на диске будут IPK, data.tar.gz и исполняемый файл.
        # Оставляем ещё 1 МиБ под метаданные и округление до блоков.
        required = (2 * len(raw) + installed + 1023) // 1024 + 1024
        installer = installer.replace(f"@{arch}@", f"sha={sums[name]} bytes={len(raw)} kib={required}")
    script = stage / "install.sh"
    script.write_bytes(installer.encode())
    script.chmod(0o755)
    sums[script.name] = hashlib.sha256(script.read_bytes()).hexdigest()
    manifest = stage / "SHA256SUMS"
    manifest.write_bytes("".join(f"{digest}  {name}\n" for name, digest in sums.items()).encode())
    for name in [*sums, manifest.name]:
        target = Path("dist") / name
        (stage / name).replace(target)
        print(target)


if __name__ == "__main__":
    build(Path(sys.argv[1]))
