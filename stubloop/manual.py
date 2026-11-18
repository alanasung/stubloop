"""Hand-written stub sets, authored by reading the corpus sources.

This is the baseline a careful engineer would produce: plausible board values
with optional features switched on.
"""
from __future__ import annotations

import struct
import zlib

from .plan import FILL_ZERO, ByteTemplate, Plan


def _ioc(direction: int, kind: str, number: int, size: int) -> int:
    return direction << 30 | size << 16 | ord(kind) << 8 | number


def _exact(raw: bytes = b"", size: int | None = None) -> ByteTemplate:
    template = ByteTemplate(size=len(raw) if size is None else size, fill=FILL_ZERO)
    template.set_bytes(0, raw)
    return template


def _httpcfgd() -> Plan:
    return Plan(
        nvram={"board_model": "FW-X100", "fw_mode": "advanced", "auth_enable": "1", "http_port": "8080"},
        files={"/etc/fw/httpd.conf": "max_clients=4\nauth_realm=admin\n"},
        devices={"/dev/watchdog"},
        ioctls={("/dev/watchdog", _ioc(3, "W", 6, 4)): _exact(struct.pack("<I", 30))},
    )


def _nvramd() -> Plan:
    info = struct.pack("<IIII", 0x4E565241, 0x10000, 16, 0)
    return Plan(devices={"/dev/nvram"}, ioctls={("/dev/nvram", _ioc(2, "N", 1, 16)): _exact(info)})


def _sensord() -> Plan:
    info = struct.pack("<III", 0x53454E53, 2, 4)
    idle_frame = struct.pack("<HBBH", 0xA55A, 2, 0, 1) + b"\x05"
    return Plan(
        dirs={"/var/fw"},
        devices={"/dev/sensor0"},
        ioctls={("/dev/sensor0", _ioc(2, "S", 1, 12)): _exact(info),
                ("/dev/sensor0", _ioc(0, "S", 2, 0)): _exact()},
        reads={"/dev/sensor0": _exact(idle_frame)},
    )


def _upgraded() -> Plan:
    info = struct.pack("<IIIIII", 3, 0x400, 0x800000, 0x10000, 1, 0)
    return Plan(
        files={"/proc/mtd": 'dev:    size   erasesize  name\nmtd0: 00800000 00010000 "firmware"\n'},
        devices={"/dev/mtd0"},
        ioctls={("/dev/mtd0", _ioc(2, "M", 1, 24)): _exact(info)},
    )


def _eepromd() -> Plan:
    covered = bytes.fromhex("001122334455") + b"SN-0001".ljust(16, b"\0") + bytes(2)
    covered += struct.pack("<8I", *range(1, 9))
    header = struct.pack("<HBBI", 0x4545, 1, 8, zlib.crc32(covered))
    return Plan(
        devices={"/dev/i2c-0"},
        ioctls={("/dev/i2c-0", _ioc(0, "I", 3, 0)): _exact()},
        reads={"/dev/i2c-0": _exact(header + covered)},
    )


MANUAL_PLANS = {"httpcfgd": _httpcfgd, "nvramd": _nvramd, "sensord": _sensord,
                "upgraded": _upgraded, "eepromd": _eepromd}
