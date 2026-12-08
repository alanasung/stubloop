"""Metadata for the synthetic corpus: probes, fuzz seeds, planted bugs, reproducers."""
from __future__ import annotations

import struct
from dataclasses import dataclass


@dataclass(frozen=True)
class Service:
    name: str
    probe: bytes  # benign request for network services
    expect: bytes  # substring of a healthy response or status file
    seeds: tuple[bytes, ...]
    bugs: dict[int, str]
    reproducers: dict[int, bytes]
    status_path: str | None = None  # device-driven services report through a status file
    fuzz_device: str | None = None  # fuzz input source; None means the accepted socket
    args: tuple[str, ...] = ()  # command-line arguments


def _frame(ftype: int, channel: int, length: int, payload: bytes) -> bytes:
    return struct.pack("<HBBH", 0xA55A, ftype, channel, length) + payload.ljust(58, b"\0")


def _image(count: int, sections: list[tuple[int, int]], body: bytes = b"") -> bytes:
    table = b"".join(struct.pack("<II", off, length) + bytes(24) for off, length in sections)
    return b"FWUP" + struct.pack("<HHI", 1, count, len(body)) + table + body


SERVICES: dict[str, Service] = {s.name: s for s in [
    Service(
        name="httpcfgd",
        probe=b"GET /status HTTP/1.0\r\n\r\n",
        expect=b"HTTP/1.0 200",
        seeds=(
            b"GET /status HTTP/1.0\r\n\r\n",
            b"GET /config?hostname=router&x=1 HTTP/1.0\r\nCookie: session=c0ffee00\r\n\r\n",
            b"POST /upload HTTP/1.0\r\nContent-Length: 4\r\n\r\ndata",
        ),
        bugs={101: "stack overflow in url_decode (hostname)",
              102: "heap overflow copying session cookie",
              103: "heap overflow from Content-Length mismatch (advanced mode)"},
        reproducers={
            101: b"GET /config?hostname=" + b"A" * 120 + b" HTTP/1.0\r\n\r\n",
            102: b"GET /status HTTP/1.0\r\nCookie: session=" + b"B" * 64 + b"\r\n\r\n",
            103: b"POST /upload HTTP/1.0\r\nContent-Length: 2\r\n\r\n" + b"C" * 64,
        },
    ),
    Service(
        name="nvramd",
        probe=b"PING\n",
        expect=b"PONG",
        seeds=(b"PING\n", b"SET wan_ip 10.0.0.1\nGET wan_ip\nDEL wan_ip\n", b"IDX 1\nGET a\n"),
        bugs={201: "heap overflow in SET value copy",
              202: "dangling value pointer after DEL (use-after-free, double free)",
              203: "off-by-one global read in IDX"},
        reproducers={
            201: b"SET key " + b"V" * 80 + b"\n",
            202: b"SET key value\nDEL key\nGET key\n",
            203: b"IDX 16\n",
        },
    ),
    Service(
        name="sensord",
        probe=b"",
        expect=b"state=ok",
        status_path="/var/fw/sensord.status",
        fuzz_device="/dev/sensor0",
        seeds=(_frame(1, 0, 8, b"calibrat"), _frame(2, 1, 1, b"\x05"), _frame(3, 0, 4, b"temp\0")),
        bugs={301: "global overflow in calibration copy",
              302: "out-of-bounds histogram index",
              303: "stack overflow copying sensor name (fw_version >= 2)"},
        reproducers={
            301: _frame(1, 7, 200, b"X" * 58),
            302: _frame(2, 0, 1, b"\x40"),
            303: _frame(3, 0, 58, b"N" * 58),
        },
    ),
    Service(
        name="upgraded",
        probe=_image(1, [(0, 4)], b"data"),
        expect=b"OK",
        seeds=(_image(1, [(0, 4)], b"data"), _image(2, [(0, 4), (16, 4), (32, 4)], b"datadata")),
        bugs={401: "heap overflow from 16-bit section table size wrap",
              402: "heap overflow: section offset checked without length (needs /proc/mtd)"},
        reproducers={
            401: _image(0x0801, [(0, 4), (16, 4), (32, 4)], b"data"),
            402: _image(1, [(4088, 0x20)], b"D" * 64),
        },
    ),
    Service(
        name="eepromd",
        probe=b"VERSION\n",
        expect=b"EEPROM v",
        seeds=(b"VERSION\n", b"REG 1\nWRITE 00ff\n"),
        bugs={501: "stack overflow decoding WRITE payload",
              502: "out-of-bounds register read (register_count from EEPROM)"},
        reproducers={501: b"WRITE " + b"ab" * 40 + b"\n", 502: b"REG 12\n"},
    ),
]}

TOTAL_BUGS = sum(len(s.bugs) for s in SERVICES.values())
