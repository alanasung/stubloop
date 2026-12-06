"""Parsing of the event stream written by the shim and the coverage runtime."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote_to_bytes


@dataclass(frozen=True)
class Event:
    kind: str
    fields: tuple[str, ...]


def parse_line(line: str) -> Event | None:
    parts = line.rstrip("\n").split("\t")
    if not parts[0]:
        return None
    fields = tuple(unquote_to_bytes(p).decode("latin-1") for p in parts[1:])
    return Event(parts[0], fields)


def read_trace(path: Path) -> list[Event]:
    if not path.exists():
        return []
    text = path.read_text(encoding="latin-1")
    # A killed process can leave a truncated final line.
    complete = text[: text.rfind("\n") + 1]
    return [e for e in map(parse_line, complete.splitlines()) if e is not None]


def decode_sentinel(value: int, width: int) -> tuple[int, str] | None:
    """Map an operand built from sentinel bytes to (buffer offset, byte order).

    Sentinel byte k is 0x80 | k, so a little-endian load has byte values rising
    with significance and a big-endian load has them falling.
    """
    raw = value.to_bytes(width, "little")
    if any(b < 0x80 for b in raw):
        return None
    if width == 1:
        return raw[0] & 0x7F, "little"
    if all(raw[i + 1] == (raw[i] + 1) & 0xFF for i in range(width - 1)):
        return raw[0] & 0x7F, "little"
    if all(raw[i + 1] == (raw[i] - 1) & 0xFF for i in range(width - 1)):
        return raw[-1] & 0x7F, "big"
    return None


MAX_SENTINEL_DELTA = 64  # must match shim/covrt.c


def narrow(value: int, width: int) -> tuple[int, int]:
    """Drop zero- or sign-extension bytes that promotion to a wider type added."""
    while width > 1:
        top = (value >> (8 * (width - 1))) & 0xFF
        below = (value >> (8 * (width - 2))) & 0xFF
        # Sign extension is not undone down to one byte: -1 would look like one.
        if top != 0 and not (top == 0xFF and below >= 0x80 and width > 2):
            break
        width -= 1
        value &= (1 << (8 * width)) - 1
    return value, width


def decode_near_sentinel(value: int, width: int) -> tuple[int, str, int, int] | None:
    """Like decode_sentinel, but also accept a promoted operand or one a bounded distance away.

    Returns (offset, byte order, delta, field width) with value == sentinel + delta
    modulo the field width. Exact matches are preferred; single bytes only match exactly.
    """
    exact = decode_sentinel(value, width)
    if exact:
        return (*exact, 0, width)
    value, width = narrow(value, width)
    exact = decode_sentinel(value, width)
    if exact:
        return (*exact, 0, width)
    if width < 2 or (value >> (8 * (width - 1))) & 0xFF < 0x80:
        return None
    mask = (1 << (8 * width)) - 1
    for magnitude in range(1, MAX_SENTINEL_DELTA + 1):
        for delta in (-magnitude, magnitude):
            candidate = (value - delta) & mask
            # Sentinels containing 0xff sit next to small negative numbers such as -1.
            if 0xFF in candidate.to_bytes(width, "little"):
                continue
            decoded = decode_sentinel(candidate, width)
            if decoded:
                return (*decoded, delta, width)
    return None


def ioctl_output_size(request: int) -> int:
    """Output size encoded in a Linux-style _IOC request; 0 unless the read bit is set."""
    direction = request >> 30 & 3
    return request >> 16 & 0x3FFF if direction & 2 else 0
