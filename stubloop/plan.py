"""The stub plan: everything the shim needs to satisfy a service's hardware demands."""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

FILL_SENTINEL, FILL_WORD_ONE, FILL_ZERO, FILL_ONES, FILL_WORD_64K = range(5)
ALL_FILLS = (FILL_SENTINEL, FILL_WORD_ONE, FILL_ZERO, FILL_ONES, FILL_WORD_64K)


@dataclass
class ByteTemplate:
    """Bytes served for an ioctl output or a device read; unset offsets use `fill`."""

    size: int = 0
    fill: int = FILL_SENTINEL
    result: int = 0
    data: dict[int, int] = field(default_factory=dict)
    # Offsets learned from computed values (checksums). They go stale when any
    # other byte changes, so they are re-learned rather than kept.
    derived: set[int] = field(default_factory=set)
    # Integer fields the program compared against a constant: offset -> (width, byte order).
    fields: dict[int, tuple[int, str]] = field(default_factory=dict)

    def set_bytes(self, offset: int, raw: bytes, derived: bool = False) -> bool:
        changed = False
        for i, byte in enumerate(raw):
            changed |= self.data.get(offset + i) != byte
            self.data[offset + i] = byte
            (self.derived.add if derived else self.derived.discard)(offset + i)
        return changed

    def field_value(self, offset: int) -> int:
        width, order = self.fields[offset]
        return int.from_bytes(bytes(self.data.get(offset + i, 0) for i in range(width)), order)

    def drop_derived(self) -> None:
        for offset in self.derived:
            self.data.pop(offset, None)
        self.derived.clear()

    def encoded(self) -> str:
        if not self.data:
            return "-"
        return ",".join(f"{off:x}={val:x}" for off, val in sorted(self.data.items()))


@dataclass
class Plan:
    nvram: dict[str, str] = field(default_factory=dict)
    files: dict[str, str] = field(default_factory=dict)
    dirs: set[str] = field(default_factory=set)
    devices: set[str] = field(default_factory=set)
    ioctls: dict[tuple[str, int], ByteTemplate] = field(default_factory=dict)
    reads: dict[str, ByteTemplate] = field(default_factory=dict)

    def clone(self) -> "Plan":
        return copy.deepcopy(self)

    def stub_count(self) -> int:
        return (len(self.nvram) + len(self.files) + len(self.dirs) + len(self.devices)
                + len(self.ioctls) + len(self.reads))

    def render(self) -> str:
        """Serialise to the tab-separated format parsed by shim/stubshim.c."""
        lines = [f"nvram\t{key}\t{quote(value, safe='')}" for key, value in sorted(self.nvram.items())]
        lines += [f"dev\t{path}" for path in sorted(self.devices)]
        for (path, request), t in sorted(self.ioctls.items()):
            lines.append(f"ioctl\t{path}\t{request:x}\t{t.result:x}\t{t.size:x}\t{t.fill:x}\t{t.encoded()}")
        for path, t in sorted(self.reads.items()):
            lines.append(f"read\t{path}\t{t.fill:x}\t{t.encoded()}")
        return "\n".join(lines) + "\n"

    def materialize(self, root: Path) -> None:
        """Create the sandbox tree that virtual paths resolve into."""
        for directory in self.dirs:
            (root / directory.lstrip("/")).mkdir(parents=True, exist_ok=True)
        for device in self.devices:
            node = root / device.lstrip("/")
            node.parent.mkdir(parents=True, exist_ok=True)
            node.touch()
        for path, content in self.files.items():
            node = root / path.lstrip("/")
            node.parent.mkdir(parents=True, exist_ok=True)
            node.write_text(content)

    def to_json(self) -> dict:
        def template(t: ByteTemplate) -> dict:
            return {"size": t.size, "fill": t.fill, "result": t.result,
                    "data": {str(k): v for k, v in sorted(t.data.items())}}
        return {
            "nvram": dict(sorted(self.nvram.items())),
            "files": dict(sorted(self.files.items())),
            "dirs": sorted(self.dirs),
            "devices": sorted(self.devices),
            "ioctls": [{"path": p, "request": r, **template(t)} for (p, r), t in sorted(self.ioctls.items())],
            "reads": [{"path": p, **template(t)} for p, t in sorted(self.reads.items())],
        }

    def dumps(self) -> str:
        return json.dumps(self.to_json(), indent=2, sort_keys=True)
