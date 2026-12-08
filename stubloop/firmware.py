"""Rehosting services from an OpenWrt release image under qemu-user.

The image is downloaded from a pinned URL and checked against its published
SHA-256. Its SquashFS root filesystem is carved out of the sysupgrade file and
extracted; a few mount points are added; then each service runs inside a
bubblewrap container whose root is the extracted tree, through qemu-user, with
the interposer built against musl. Nothing here fuzzes or probes the services
beyond one benign request; the only result is the health score.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .corpus import Service
from .health import DEFAULT_TARGET, score
from .loop import rehost
from .plan import Plan
from .runner import Platform, observe
from .squashfs import Squashfs, Superblock, find_squashfs

RELEASE = "25.12.6"
IMAGE = f"openwrt-{RELEASE}-ipq40xx-generic-glinet_gl-b1300-squashfs-sysupgrade.bin"
IMAGE_URL = f"https://downloads.openwrt.org/releases/{RELEASE}/targets/ipq40xx/generic/{IMAGE}"
IMAGE_SHA256 = "4ddcd5327fb8c828a6a9d204c2a06ba0027313788681e65025e2b8c829295dc1"
MAX_DOWNLOAD = 100 * 1024 * 1024
DOWNLOAD_ATTEMPTS = 3

# Inside the container: where the tool's own files are mounted.
TOOL_DIR = PurePosixPath("/.stubloop")
# On the device these trees are created at boot (devtmpfs, procfs, sysfs, tmpfs,
# and /var as a link into /tmp), so each run gets them from its own sandbox.
RUNTIME_PREFIXES = ("/dev/", "/proc/", "/sys/", "/tmp/", "/var/")
HOST_DEVICES = ("/dev/null", "/dev/zero", "/dev/urandom", "/dev/random")

SERVICES: dict[str, tuple[str, Service]] = {
    "dropbear": ("/usr/sbin/dropbear", Service(
        name="dropbear", probe=b"", expect=b"SSH-2.0-dropbear", seeds=(), bugs={}, reproducers={},
        # Foreground, log to stderr, create host keys on first use, the configured port.
        args=("-F", "-E", "-R", "-p", "22"))),
    "uhttpd": ("/usr/sbin/uhttpd", Service(
        name="uhttpd", probe=b"GET / HTTP/1.0\r\n\r\n", expect=b" 200 ", seeds=(), bugs={},
        reproducers={}, args=("-f", "-h", "/www", "-p", "0.0.0.0:80"))),
}


def fetch(dest: Path, url: str = IMAGE_URL, sha256: str = IMAGE_SHA256) -> Path:
    """Download the image once and refuse it unless the checksum matches."""
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        partial = dest.with_suffix(".part")
        for attempt in range(DOWNLOAD_ATTEMPTS):
            try:
                with urllib.request.urlopen(url, timeout=120) as response, partial.open("wb") as out:
                    length = int(response.headers.get("Content-Length") or 0)
                    if length > MAX_DOWNLOAD:
                        raise SystemExit(f"{url} is {length} bytes, over the download limit")
                    shutil.copyfileobj(response, out)
                break
            except OSError as error:  # the mirror occasionally times out
                if attempt + 1 == DOWNLOAD_ATTEMPTS:
                    raise SystemExit(f"download failed: {error}")
                time.sleep(10)
        partial.rename(dest)
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    if digest != sha256:
        dest.unlink()
        raise SystemExit(f"checksum mismatch for {dest.name}: {digest}")
    return dest


def extract(image: Path, rootfs: Path) -> dict:
    data = image.read_bytes()
    offsets = find_squashfs(data)
    if not offsets:
        raise SystemExit(f"no SquashFS 4.0 filesystem in {image.name}")
    sb = Superblock.parse(data, offsets[0])
    if rootfs.exists():
        shutil.rmtree(rootfs)
    manifest = Squashfs(data[offsets[0]: offsets[0] + sb.bytes_used]).extract(rootfs)
    return {"image_bytes": len(data), "squashfs_offset": offsets[0], "squashfs_bytes": sb.bytes_used,
            "compressor": sb.compressor, "block_size": sb.block_size, "inodes": sb.inode_count,
            "files": manifest.files, "directories": manifest.directories,
            "symlinks": manifest.symlinks, "file_bytes": manifest.bytes,
            "special_not_created": [f"{path} ({kind})" for path, kind in manifest.special]}


def reconstruct(rootfs: Path) -> list[str]:
    """Create the mount points the container needs; return what was added.

    The image's /dev, /proc, /sys and /tmp are empty mount points. Device nodes
    cannot be created without privileges, so the host's null and random devices
    are bound onto empty files.
    """
    added = []
    for path in HOST_DEVICES + (f"{TOOL_DIR}/qemu", f"{TOOL_DIR}/libstubshim.so"):
        node = rootfs / path.lstrip("/")
        if not node.exists():
            node.parent.mkdir(parents=True, exist_ok=True)
            node.touch()
            added.append(path)
    (rootfs / str(TOOL_DIR / "work").lstrip("/")).mkdir(parents=True, exist_ok=True)
    return added


@dataclass(frozen=True)
class FirmwarePlatform(Platform):
    """Runs a binary of the extracted root filesystem in a container under qemu-user."""

    rootfs: Path = Path()
    qemu: Path = Path()
    shim: Path = Path()
    work: Path = Path()
    # The host's null and random devices, a fresh /proc and a tmpfs on /tmp, as the
    # device has after boot. Without them /dev is empty and /tmp read-only.
    runtime_mounts: bool = True

    @property
    def preload(self) -> str:
        return str(TOOL_DIR / "libstubshim.so")

    def binary(self, service: Service, feedback: bool) -> Path | None:
        # Release binaries have no comparison build; the regular run supplies feedback.
        return None if feedback else Path(SERVICES[service.name][0])

    def guest(self, path: Path) -> str:
        return str(TOOL_DIR / "work" / path.resolve().relative_to(self.work.resolve()))

    def command(self, binary: Path, args: tuple[str, ...]) -> list[str]:
        if self.runtime_mounts:
            mounts = [arg for device in HOST_DEVICES for arg in ("--dev-bind", device, device)]
            mounts += ["--proc", "/proc", "--tmpfs", "/tmp"]
        else:
            mounts = ["--tmpfs", "/dev", "--remount-ro", "/dev"]
        return ["bwrap", "--unshare-user", "--unshare-pid", "--uid", "0", "--gid", "0",
                "--die-with-parent", "--ro-bind", str(self.rootfs), "/", *mounts,
                "--bind", str(self.work), str(TOOL_DIR / "work"),
                "--ro-bind", str(self.qemu), str(TOOL_DIR / "qemu"),
                "--ro-bind", str(self.shim), self.preload,
                "--setenv", "LD_PRELOAD", self.preload, "--chdir", "/",
                "--", str(TOOL_DIR / "qemu"), str(binary), *args]

    def env(self) -> dict[str, str]:
        env = super().env()
        env["STUBLOOP_PREFIXES"] = ":".join(RUNTIME_PREFIXES)
        return env


def render(results: dict) -> str:
    lines = ["| Service | Runtime mounts | Un-rehosted | Auto | Iterations | Serving | Answered probe "
             "| Stubs | Seconds |", "|---|---|---:|---:|---:|---|---|---:|---:|"]
    for name, conditions in results["services"].items():
        for condition, r in conditions.items():
            auto = r["auto"]
            lines.append(f"| {name} | {condition} | {r['unrehosted']['score']:.1f} | {auto['score']:.1f} "
                         f"| {r['iterations']} | {'yes' if auto['serving'] else 'no'} "
                         f"| {'yes' if auto['handled'] else 'no'} | {r['stubs']} | {r['seconds']:.1f} |")
    return "\n".join(lines) + "\n"


def measure(service: Service, platform_: FirmwarePlatform, work: Path) -> dict:
    baseline = observe(service, Plan(), work / "baseline", platform=platform_)
    started = time.monotonic()
    result = rehost(service, work, DEFAULT_TARGET, platform=platform_)
    print(f"{platform_.name} {service.name}: {result.best.score:.1f} in {len(result.iterations)} "
          "iterations", flush=True)
    return {
        "unrehosted": score(baseline.observation).to_json(),
        "auto": {**result.best.to_json(), "serving": result.best.serving > 0,
                 "handled": result.best.handled > 0},
        "iterations": len(result.iterations), "seconds": round(time.monotonic() - started, 2),
        "stubs": result.plan.stub_count(), "plan": result.plan.to_json(),
        "history": [i.to_json() for i in result.iterations],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, required=True, help="download and extraction directory")
    parser.add_argument("--shim", type=Path, required=True, help="interposer built against musl")
    parser.add_argument("--qemu", type=Path, required=True, help="statically linked qemu-arm")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    image = fetch(args.dir / "download" / IMAGE)
    rootfs = args.dir / "rootfs"
    started = time.monotonic()
    extraction = extract(image, rootfs)
    extraction["seconds"] = round(time.monotonic() - started, 2)
    added = reconstruct(rootfs)
    if args.out.exists():
        shutil.rmtree(args.out)
    work = rootfs / str(TOOL_DIR / "work").lstrip("/")
    platforms = {
        label: FirmwarePlatform(f"openwrt-armhf-{label}", rootfs, asan=False, rootfs=rootfs.resolve(),
                                qemu=args.qemu.resolve(), shim=args.shim.resolve(), work=work,
                                runtime_mounts=label == "yes")
        for label in ("no", "yes")}
    results = {"image": IMAGE, "sha256": IMAGE_SHA256, "extraction": extraction,
               "mount_points_added": added, "services": {}}
    for name, (_, service) in SERVICES.items():
        results["services"][name] = {label: measure(service, platform_, work / label / name)
                                     for label, platform_ in platforms.items()}
    args.out.mkdir(parents=True)
    (args.out / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    table = render(results)
    (args.out / "table.md").write_text(table)
    print(json.dumps(extraction, indent=2))
    print(table)


if __name__ == "__main__":
    main()
