"""Turning an observed trace into the next candidate stubs."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Callable, Iterator

from .plan import ALL_FILLS, FILL_SENTINEL, ByteTemplate, Plan
from .trace import Event, decode_sentinel, ioctl_output_size

SENTINEL_PREFIX = "SL?"
NVRAM_SENTINEL = SENTINEL_PREFIX + "n:"
FILE_SENTINEL = SENTINEL_PREFIX + "f:"


@dataclass(frozen=True)
class Change:
    key: str  # identity used to avoid retrying a rejected change
    description: str
    apply: Callable[[Plan], None]


_NAME_RULES: list[tuple[str, list[str]]] = [
    (r"(ipaddr|_ip$|gateway|netmask)", ["192.168.1.1", "255.255.255.0"]),
    (r"port$", ["8080", "80"]),
    (r"(mac|hwaddr)", ["00:11:22:33:44:55"]),
    (r"(enable|enabled)$", ["1", "0"]),
    (r"(timeout|interval|count|size|num|max|level|clients)", ["10", "1"]),
    (r"(version|_ver$)", ["1.0.0"]),
]


def value_candidates(key: str) -> list[str]:
    """Ordered guesses for a configuration key; the sentinel asks the program itself."""
    for pattern, values in _NAME_RULES:
        if re.search(pattern, key.lower()):
            return values
    return [NVRAM_SENTINEL + key, "1", "0"]


def _insert_config_line(content: str, line: str) -> str:
    """Keep the sentinel last so further keys can still be discovered."""
    lines = content.splitlines()
    sentinel = [l for l in lines if l.startswith(FILE_SENTINEL)]
    others = [l for l in lines if not l.startswith(FILE_SENTINEL)]
    return "\n".join(others + [line] + sentinel) + "\n"


def _source_template(plan: Plan, source: str) -> ByteTemplate | None:
    kind, _, rest = source.partition(":")
    if kind == "read":
        return plan.reads.setdefault(rest, ByteTemplate())
    path, _, request = rest.rpartition(":")
    return plan.ioctls.get((path, int(request, 16)))


def _binary_hint(source: str, offset: int, raw: bytes, derived: bool) -> Change:
    def apply(plan: Plan) -> None:
        template = _source_template(plan, source)
        if template is None:
            return
        # A new fixed byte invalidates any checksum computed over the old contents.
        if not derived:
            template.drop_derived()
        template.set_bytes(offset, raw, derived=derived)
    tag = "derived" if derived else "const"
    return Change(f"hint:{source}:{offset}:{raw.hex()}",
                  f"{tag} bytes {raw.hex()} at {source}+{offset}", apply)


def _string_hint(sentinel: str, expected: str) -> Change | None:
    if sentinel.startswith(NVRAM_SENTINEL):
        key = sentinel[len(NVRAM_SENTINEL):]
        def apply(plan: Plan) -> None:
            plan.nvram[key] = expected
        return Change(f"nvram:{key}={expected}", f"nvram {key}={expected} (from strcmp)", apply)
    if sentinel.startswith(FILE_SENTINEL) and expected.endswith("="):
        path = sentinel[len(FILE_SENTINEL):]
        guesses = value_candidates(expected.rstrip("="))
        line = expected + next(v for v in guesses if not v.startswith(SENTINEL_PREFIX))
        def apply(plan: Plan) -> None:
            plan.files[path] = _insert_config_line(plan.files.get(path, ""), line)
        return Change(f"file:{path}:{expected}", f"config line '{line}' in {path}", apply)
    return None


def _miss_change(event: Event) -> Change | None:
    if event.kind == "nvram_miss":
        key = event.fields[0]
        value = value_candidates(key)[0]
        def apply(plan: Plan) -> None:
            plan.nvram.setdefault(key, value)
        return Change(f"nvram:{key}={value}", f"nvram {key}={value}", apply)
    if event.kind == "ioctl_miss":
        _, path, request_hex = event.fields[0].split(":")
        request = int(request_hex, 16)
        def apply(plan: Plan) -> None:
            plan.ioctls.setdefault((path, request), ByteTemplate(size=ioctl_output_size(request)))
        return Change(f"ioctl:{path}:{request_hex}", f"ioctl {request_hex} on {path}", apply)
    if event.kind == "fs_miss":
        _, path, creating = event.fields
        if int(creating, 16):
            parent = str(PurePosixPath(path).parent)
            def apply(plan: Plan) -> None:
                plan.dirs.add(parent)
            return Change(f"dir:{parent}", f"directory {parent}", apply)
        if path.startswith("/dev/"):
            def apply(plan: Plan) -> None:
                plan.devices.add(path)
            return Change(f"dev:{path}", f"device node {path}", apply)
        def apply(plan: Plan) -> None:
            plan.files.setdefault(path, f"{FILE_SENTINEL}{path}\n")
        return Change(f"file:{path}", f"file {path}", apply)
    return None


def reactive_changes(events: list[Event]) -> list[Change]:
    """Changes directly implied by this run: unmet demands and revealed comparisons."""
    changes: dict[str, Change] = {}
    source = None
    for event in events:
        change = None
        if event.kind == "serve":
            source = event.fields[0]
        elif event.kind == "cmp" and source:
            width, kind, expected, observed = event.fields
            width = int(width)
            decoded = decode_sentinel(int(observed, 16), width)
            # Comparing against zero is nearly always a validity check, not a wanted value,
            # and two sentinel-derived operands say nothing about what either should be.
            uninformative = (kind == "c" and int(expected, 16) == 0) or (
                kind == "v" and decode_sentinel(int(expected, 16), width) is not None)
            if decoded and not uninformative:
                offset, order = decoded
                raw = int(expected, 16).to_bytes(width, order)
                change = _binary_hint(source, offset, raw, derived=kind == "v")
        elif event.kind == "scmp":
            change = _string_hint(event.fields[0], event.fields[1])
        else:
            change = _miss_change(event)
        if change and change.key not in changes:
            changes[change.key] = change
    return list(changes.values())


def alternatives(plan: Plan) -> Iterator[Change]:
    """Lower-confidence variations to try once nothing reactive is left."""
    for key, current in sorted(plan.nvram.items()):
        for value in value_candidates(key):
            if value != current and not value.startswith(SENTINEL_PREFIX):
                def apply(p: Plan, k: str = key, v: str = value) -> None:
                    p.nvram[k] = v
                yield Change(f"nvram:{key}={value}", f"try nvram {key}={value}", apply)
    templates: list[tuple[str, Callable[[Plan], ByteTemplate]]] = []
    for (path, request) in sorted(plan.ioctls):
        templates.append((f"ioctl:{path}:{request:x}", lambda p, k=(path, request): p.ioctls[k]))
    for path in sorted(plan.reads):
        templates.append((f"read:{path}", lambda p, k=path: p.reads[k]))
    for name, getter in templates:
        current_fill = getter(plan).fill
        for fill in ALL_FILLS:
            if fill != current_fill and fill != FILL_SENTINEL:
                def apply(p: Plan, g=getter, f: int = fill) -> None:
                    g(p).drop_derived()
                    g(p).fill = f
                yield Change(f"fill:{name}:{fill}", f"try fill {fill} for {name}", apply)
