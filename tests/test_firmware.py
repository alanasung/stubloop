"""SquashFS extraction and the firmware container, without downloading an image."""
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from stubloop.firmware import FirmwarePlatform, SERVICES, TOOL_DIR, reconstruct
from stubloop.squashfs import Squashfs, SquashfsError, carve, find_squashfs


def make_tree(root: Path) -> None:
    (root / "etc" / "config").mkdir(parents=True)
    (root / "etc" / "config" / "system").write_text("config system\n\toption hostname 'test'\n")
    (root / "empty").write_bytes(b"")
    # Larger than several 4 KiB blocks, with an incompressible tail in a fragment.
    (root / "usr" / "lib").mkdir(parents=True)
    (root / "usr" / "lib" / "big.bin").write_bytes(b"A" * 20000 + os.urandom(3000))
    (root / "usr" / "lib" / "sparse.bin").write_bytes(bytes(9000) + b"end")
    (root / "bin").mkdir()
    (root / "bin" / "tool").write_bytes(b"\x7fELF" + bytes(100))
    (root / "bin" / "tool").chmod(0o755)
    (root / "var").symlink_to("/tmp")
    (root / "lib").mkdir()
    (root / "lib" / "libc.so").write_bytes(b"x" * 5000)
    (root / "lib" / "ld-musl-armhf.so.1").symlink_to("libc.so")
    os.mkfifo(root / "fifo")


def snapshot(root: Path) -> dict:
    out = {}
    for path in sorted(root.rglob("*")):
        rel = str(path.relative_to(root))
        if path.is_symlink():
            out[rel] = ("link", os.readlink(path))
        elif path.is_dir():
            out[rel] = ("dir",)
        elif path.is_file():
            out[rel] = ("file", hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_mode & 0o111)
    return out


@pytest.mark.skipif(shutil.which("mksquashfs") is None, reason="needs squashfs-tools")
@pytest.mark.parametrize("compressor", ["gzip", "xz"])
def test_extraction_matches_the_tree_mksquashfs_packed(tmp_path, compressor):
    source = tmp_path / "source"
    make_tree(source)
    packed = tmp_path / "fs.sqsh"
    subprocess.run(["mksquashfs", str(source), str(packed), "-comp", compressor, "-b", "4096",
                    "-noappend", "-all-root", "-quiet"], check=True, capture_output=True)
    # Embedded the way a sysupgrade file holds it: after a kernel, before a trailer.
    image = b"\xd0\x0d\xfe\xed" + os.urandom(5000) + packed.read_bytes() + b"trailer" * 100
    assert find_squashfs(image) == [5004]
    manifest = Squashfs(carve(image)).extract(tmp_path / "out")
    expected = {k: v for k, v in snapshot(source).items() if k != "fifo"}
    assert snapshot(tmp_path / "out") == expected
    assert manifest.special == [("/fifo", "fifo")]
    assert manifest.symlinks == 2


def test_image_without_squashfs_is_rejected():
    with pytest.raises(SquashfsError):
        carve(b"hsqs" + bytes(200))


def test_reconstruction_adds_only_missing_mount_points(tmp_path):
    (tmp_path / "dev").mkdir()
    (tmp_path / "dev" / "null").touch()
    added = reconstruct(tmp_path)
    assert "/dev/null" not in added and "/dev/urandom" in added
    assert (tmp_path / str(TOOL_DIR / "work").lstrip("/")).is_dir()
    assert reconstruct(tmp_path) == []


def test_container_maps_work_paths_and_runs_the_image_binary(tmp_path):
    work = tmp_path / "rootfs" / ".stubloop" / "work"
    work.mkdir(parents=True)
    platform = FirmwarePlatform("fw", tmp_path, asan=False, rootfs=tmp_path / "rootfs",
                                qemu=Path("/usr/bin/qemu-arm-static"), shim=tmp_path / "shim.so", work=work)
    assert platform.guest(work / "dropbear" / "trace.log") == "/.stubloop/work/dropbear/trace.log"
    service = SERVICES["dropbear"][1]
    binary = platform.binary(service, feedback=False)
    command = platform.command(binary, service.args)
    assert command[command.index("--"):] == ["--", "/.stubloop/qemu", "/usr/sbin/dropbear", *service.args]
    assert ["--setenv", "LD_PRELOAD", "/.stubloop/libstubshim.so"] == command[
        command.index("--setenv"): command.index("--setenv") + 3]
    assert platform.binary(service, feedback=True) is None
    assert platform.env()["STUBLOOP_PREFIXES"] == "/dev/:/proc/:/sys/:/tmp/:/var/"
