"""Turning an observed trace into the next candidate stubs."""
from __future__ import annotations

import re
import zlib
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Callable, Iterator

from .plan import ALL_FILLS, FILL_SENTINEL, ByteTemplate, Plan
from .trace import Event, decode_near_sentinel, decode_sentinel, ioctl_output_size

SENTINEL_PREFIX = "SL?"
NVRAM_SENTINEL = SENTINEL_PREFIX + "n:"
FILE_SENTINEL = SENTINEL_PREFIX + "f:"
FIELD_SENTINEL = SENTINEL_PREFIX + "v"  # a string field inside a line built from a scanf format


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


# One scanf conversion: assignment suppression, width, length modifier, conversion or scan set.
_CONVERSION = re.compile(r"%(\*?)(\d*)(hh|h|ll|l|j|z|t|L)?([diouxXaAeEfFgGsScCpn%]|\[\^?\]?[^\]]*\])")
_PLACEHOLDERS = {**dict.fromkeys("diuoxX", "1"), **dict.fromkeys("aAeEfFgG", "1.0"), "p": "0x1"}


def _fit_scan_set(value: str, spec: str) -> str:
    """Return `value` if every character is in the scan set, else one character that is.

    Ranges such as a-z are treated as their literal characters.
    """
    body = spec[1:-1]
    negated = body.startswith("^")
    members = body[1:] if negated else body
    if all((c in members) != negated for c in value):
        return value
    if not negated and members:
        return members[0]
    return next(c for c in "xyz0" if c not in members)


def line_from_format(fmt: str, field_value: Callable[[int], str]) -> str:
    """Build a line that `sscanf(line, fmt, ...)` parses completely.

    Literal text is copied, whitespace becomes one space, numbers get a small
    placeholder and each string field gets `field_value(index)`, so that a later
    comparison against it can reveal the wanted string.
    """
    out: list[str] = []
    pos = field = 0
    while pos < len(fmt):
        if fmt[pos] != "%":
            out.append(" " if fmt[pos].isspace() else fmt[pos])
            pos += 1
            continue
        match = _CONVERSION.match(fmt, pos)
        if not match:
            break
        pos = match.end()
        _, width, _, conversion = match.groups()
        if conversion == "%":
            out.append("%")
            continue
        if conversion in _PLACEHOLDERS:
            out.append(_PLACEHOLDERS[conversion])
        elif conversion in "cC":
            out.append("x" * int(width or 1))
        elif conversion != "n":
            value = field_value(field)
            out.append(_fit_scan_set(value, conversion) if conversion.startswith("[") else value)
        field += 1
    return "".join(out)


def field_token(path: str, fmt: str, index: int) -> str:
    """Short, stable sentinel for one string field; short enough to survive field widths."""
    return f"{FIELD_SENTINEL}{zlib.crc32(f'{path}\0{fmt}\0{index}'.encode()) & 0xFFFF:04x}"


def _format_line(sentinel_line: str, fmt: str) -> Change | None:
    if not sentinel_line.startswith(FILE_SENTINEL):
        return None
    path = sentinel_line[len(FILE_SENTINEL):].strip()
    line = line_from_format(fmt, lambda i: field_token(path, fmt, i))
    if not line.strip():
        return None
    def apply(plan: Plan) -> None:
        plan.files[path] = _insert_config_line(plan.files.get(path, ""), line)
    return Change(f"format:{path}:{fmt}", f"line '{line}' in {path} (from scanf format)", apply)


def _source_template(plan: Plan, source: str) -> ByteTemplate | None:
    kind, _, rest = source.partition(":")
    if kind == "read":
        return plan.reads.setdefault(rest, ByteTemplate())
    path, _, request = rest.rpartition(":")
    return plan.ioctls.get((path, int(request, 16)))


def _binary_hint(source: str, offset: int, raw: bytes, order: str, derived: bool) -> Change:
    def apply(plan: Plan) -> None:
        template = _source_template(plan, source)
        if template is None:
            return
        # A new fixed byte invalidates any checksum computed over the old contents.
        if not derived:
            template.drop_derived()
            template.fields[offset] = (len(raw), order)
        template.set_bytes(offset, raw, derived=derived)
    tag = "derived" if derived else "const"
    return Change(f"hint:{source}:{offset}:{raw.hex()}",
                  f"{tag} bytes {raw.hex()} at {source}+{offset}", apply)


def _string_hint(sentinel: str, expected: str) -> Change | None:
    if sentinel.startswith(FIELD_SENTINEL):
        # The program may have truncated the field to its width, so match by prefix.
        pattern = re.compile(re.escape(sentinel) + r"[0-9a-f]*")
        def apply(plan: Plan) -> None:
            for path, content in plan.files.items():
                plan.files[path] = pattern.sub(lambda _: expected, content)
        return Change(f"field:{sentinel}={expected}", f"field {sentinel}={expected} (from strcmp)", apply)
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
            width, kind, expected_hex, observed = event.fields
            width, expected = int(width), int(expected_hex, 16)
            if kind == "c":
                decoded = decode_near_sentinel(int(observed, 16), width)
            else:
                exact = decode_sentinel(int(observed, 16), width)
                decoded = (*exact, 0, width) if exact else None
            # Comparing a raw field against zero is nearly always a validity check, not a
            # wanted value, and two sentinel-derived operands say nothing about either.
            uninformative = (kind == "c" and expected == 0 and decoded is not None and decoded[2] == 0) or (
                kind == "v" and decode_sentinel(expected, width) is not None)
            if decoded and not uninformative:
                offset, order, delta, width = decoded
                # The program compared field + delta, so the field itself should be expected - delta.
                wanted = (expected - delta) & ((1 << (8 * width)) - 1)
                change = _binary_hint(source, offset, wanted.to_bytes(width, order), order,
                                      derived=kind == "v")
        elif event.kind == "scmp":
            change = _string_hint(event.fields[0], event.fields[1])
        elif event.kind == "scanf":
            change = _format_line(event.fields[0], event.fields[1])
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


# Boundary search stops growing here: larger limits rarely add reachable state.
SEARCH_LIMIT = 1 << 16


@dataclass
class BoundarySearch:
    """Find the largest value of a checked integer field that the program still accepts.

    A comparison reveals one value that passes a check, but for a range check
    (a slot count, a channel count) that value is often the smallest legal one,
    which leaves capacity-dependent code unreachable. The program is the oracle:
    grow the value by doubling until a run loses health, then bisect between the
    last accepted and first rejected value. If the first doubling is already
    rejected, the check is treated as an exact match and the search stops.
    """

    source: str
    offset: int
    accepted: int
    rejected: int | None = None
    limit: int = SEARCH_LIMIT
    grew: bool = False

    def next_value(self) -> int | None:
        if self.rejected is None:
            value = max(1, self.accepted * 2)
            return value if value <= self.limit else None
        if self.rejected - self.accepted <= 1:
            return None
        return (self.accepted + self.rejected) // 2

    def record(self, value: int, accepted: bool) -> None:
        if accepted:
            self.accepted, self.grew = value, True
        else:
            self.rejected = value if self.grew else self.accepted + 1

    def change(self, value: int) -> Change:
        def apply(plan: Plan) -> None:
            template = _source_template(plan, self.source)
            width, order = template.fields[self.offset]
            template.drop_derived()
            template.set_bytes(self.offset, value.to_bytes(width, order))
        return Change(f"search:{self.source}:{self.offset}={value}",
                      f"boundary search {self.source}+{self.offset}={value}", apply)


def boundary_searches(plan: Plan) -> list[BoundarySearch]:
    """One search per constant-checked integer field in the plan's byte templates."""
    searches = []
    sources = [(f"ioctl:{p}:{r:x}", t) for (p, r), t in sorted(plan.ioctls.items())]
    sources += [(f"read:{p}", t) for p, t in sorted(plan.reads.items())]
    for source, template in sources:
        for offset, (width, _) in sorted(template.fields.items()):
            limit = min(SEARCH_LIMIT, (1 << (8 * width)) - 1)
            searches.append(BoundarySearch(source, offset, template.field_value(offset), limit=limit))
    return searches
