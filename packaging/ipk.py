"""Собрать пакет Entware из явного набора файлов без локальных метаданных."""
import gzip
import io
from pathlib import Path
import sys
import tarfile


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


def build(binary):
    scripts = Path(__file__).parent
    version = "1.4.4-1"
    arch = "aarch64-3.10"
    data = archive([
        (".", 0o755, None),
        ("./opt", 0o755, None),
        ("./opt/etc", 0o755, None),
        ("./opt/etc/init.d", 0o755, None),
        ("./opt/etc/init.d/S04blanc-guard", 0o755, (scripts / "S04blanc-guard").read_bytes()),
        ("./opt/etc/init.d/S96blanc-xkeen", 0o755, (scripts / "S96blanc-xkeen").read_bytes()),
        ("./opt/etc/ndm", 0o755, None),
        ("./opt/etc/ndm/netfilter.d", 0o755, None),
        ("./opt/etc/ndm/netfilter.d/blanc-guard.sh", 0o755, (scripts / "blanc-guard.sh").read_bytes()),
        ("./opt/sbin", 0o755, None),
        ("./opt/sbin/blanc-xkeen", 0o755, binary.read_bytes()),
    ])
    control = f"""Package: blanc-xkeen
Version: {version}
Depends: ca-bundle
Section: net
Architecture: {arch}
Installed-Size: {len(data)}
Description: Локальная HTTPS-панель проверки и выбора локаций BlancVPN для XKeen
"""
    metadata = archive([
        (".", 0o755, None),
        ("./control", 0o644, control.encode()),
        ("./postinst", 0o755, (scripts / "postinst").read_bytes()),
        ("./prerm", 0o755, (scripts / "prerm").read_bytes()),
    ])
    ipk = archive([
        ("./debian-binary", 0o644, b"2.0\n"),
        ("./data.tar.gz", 0o644, compress(data)),
        ("./control.tar.gz", 0o644, compress(metadata)),
    ])
    target = Path("dist") / f"blanc-xkeen_{version}_{arch}.ipk"
    staged = binary.parent / target.name
    staged.write_bytes(compress(ipk))
    staged.replace(target)
    print(target)


if __name__ == "__main__":
    build(Path(sys.argv[1]))
