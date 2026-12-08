"""Locating and unpacking a SquashFS 4.0 root filesystem inside a firmware image.

Only what a read-only extraction needs: the superblock, metadata blocks, the
inode, directory, fragment and id tables, and gzip, LZMA or xz data blocks.
Extended attributes, the export table and device nodes are not reproduced; device
nodes and other special files are listed in the returned manifest instead.
"""
from __future__ import annotations

import lzma
import os
import stat
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path

MAGIC = b"hsqs"
SUPERBLOCK = struct.Struct("<IIIIIHHHHHHQQQQQQQQ")
METADATA_SIZE = 8192
NO_FRAGMENT = 0xFFFFFFFF
UNCOMPRESSED_DATA = 1 << 24
UNCOMPRESSED_METADATA = 0x8000
COMPRESSORS = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}

DIR, FILE, SYMLINK, BLKDEV, CHRDEV, FIFO, SOCKET = range(1, 8)
EXT_DIR, EXT_FILE, EXT_SYMLINK, EXT_BLKDEV, EXT_CHRDEV, EXT_FIFO, EXT_SOCKET = range(8, 15)
SPECIAL_KINDS = {BLKDEV: "block", CHRDEV: "char", FIFO: "fifo", SOCKET: "socket"}


class SquashfsError(ValueError):
    pass


@dataclass(frozen=True)
class Superblock:
    inode_count: int
    block_size: int
    fragment_count: int
    compressor: str
    id_count: int
    root_inode: int
    bytes_used: int
    id_table: int
    inode_table: int
    directory_table: int
    fragment_table: int

    @classmethod
    def parse(cls, data: bytes, offset: int = 0) -> "Superblock":
        if len(data) - offset < SUPERBLOCK.size:
            raise SquashfsError("truncated superblock")
        (magic, inodes, _mtime, block_size, fragments, compressor, block_log, _flags, ids, major,
         minor, root, used, id_table, _xattr, inode_table, dir_table, frag_table,
         _export) = SUPERBLOCK.unpack_from(data, offset)
        if magic != int.from_bytes(MAGIC, "little"):
            raise SquashfsError("bad magic")
        if (major, minor) != (4, 0):
            raise SquashfsError(f"unsupported version {major}.{minor}")
        if block_size != 1 << block_log or not 4096 <= block_size <= 1 << 20:
            raise SquashfsError("inconsistent block size")
        if not inode_table < dir_table <= used or used > len(data) - offset:
            raise SquashfsError("table offsets outside the image")
        return cls(inodes, block_size, fragments, COMPRESSORS.get(compressor, str(compressor)),
                   ids, root, used, id_table, inode_table, dir_table, frag_table)


def find_squashfs(image: bytes) -> list[int]:
    """Offsets of every plausible SquashFS 4.0 superblock in a firmware image."""
    found = []
    start = image.find(MAGIC)
    while start >= 0:
        try:
            Superblock.parse(image, start)
            found.append(start)
        except SquashfsError:
            pass
        start = image.find(MAGIC, start + 1)
    return found


def carve(image: bytes) -> bytes:
    """Return the first complete SquashFS filesystem found in a firmware image."""
    offsets = find_squashfs(image)
    if not offsets:
        raise SquashfsError("no SquashFS 4.0 superblock found")
    start = offsets[0]
    return image[start: start + Superblock.parse(image, start).bytes_used]


@dataclass
class Inode:
    kind: int
    mode: int
    number: int
    # Directories
    dir_block: int = 0
    dir_offset: int = 0
    dir_size: int = 0
    # Regular files
    blocks_start: int = 0
    file_size: int = 0
    fragment: int = NO_FRAGMENT
    fragment_offset: int = 0
    block_sizes: list[int] = field(default_factory=list)
    # Symlinks and devices
    target: bytes = b""
    device: int = 0


@dataclass
class Manifest:
    """What an extraction produced, for reporting and for the reconstruction step."""

    files: int = 0
    directories: int = 0
    symlinks: int = 0
    bytes: int = 0
    special: list[tuple[str, str]] = field(default_factory=list)  # (path, kind) not created


class Squashfs:
    def __init__(self, data: bytes):
        self.data = data
        self.sb = Superblock.parse(data)
        if self.sb.compressor not in ("gzip", "lzma", "xz"):
            raise SquashfsError(f"unsupported compressor {self.sb.compressor}")
        self._metadata: dict[int, tuple[bytes, int]] = {}
        self.fragments = [struct.unpack_from("<QI", entry) for entry in
                          self._lookup_table(self.sb.fragment_table, self.sb.fragment_count, 16)]

    def _decompress(self, raw: bytes, limit: int) -> bytes:
        if self.sb.compressor == "gzip":
            out = zlib.decompress(raw)
        elif self.sb.compressor == "xz":
            out = lzma.decompress(raw, format=lzma.FORMAT_XZ)
        else:
            out = lzma.decompress(raw, format=lzma.FORMAT_ALONE)
        if len(out) > limit:
            raise SquashfsError("block decompresses past its size limit")
        return out

    def _metadata_block(self, position: int) -> tuple[bytes, int]:
        """Decompressed metadata block at an absolute position, and the next block's position."""
        if position not in self._metadata:
            if position + 2 > self.sb.bytes_used:
                raise SquashfsError("metadata block outside the image")
            (header,) = struct.unpack_from("<H", self.data, position)
            size = header & ~UNCOMPRESSED_METADATA & 0xFFFF
            raw = self.data[position + 2: position + 2 + size]
            body = raw if header & UNCOMPRESSED_METADATA else self._decompress(raw, METADATA_SIZE)
            self._metadata[position] = (body, position + 2 + size)
        return self._metadata[position]

    def _read_metadata(self, position: int, offset: int, length: int) -> tuple[bytes, int, int]:
        """Read `length` bytes of a metadata stream; return them and where reading stopped."""
        out = bytearray()
        while len(out) < length:
            body, following = self._metadata_block(position)
            if offset > len(body):
                raise SquashfsError("metadata offset past the block")
            chunk = body[offset: offset + length - len(out)]
            out += chunk
            offset += len(chunk)
            if offset >= len(body):
                position, offset = following, 0
        return bytes(out), position, offset

    def _lookup_table(self, start: int, count: int, entry_size: int) -> list[bytes]:
        """Entries of a table stored as metadata blocks behind a list of block pointers."""
        if not count:
            return []
        total = count * entry_size
        pointers = struct.unpack_from(f"<{-(-total // METADATA_SIZE)}Q", self.data, start)
        raw = b"".join(self._read_metadata(p, 0, min(METADATA_SIZE, total - i * METADATA_SIZE))[0]
                       for i, p in enumerate(pointers))
        return [raw[i: i + entry_size] for i in range(0, total, entry_size)]

    def inode(self, ref: int) -> Inode:
        position = self.sb.inode_table + (ref >> 16)
        reader = _Cursor(self, position, ref & 0xFFFF)
        kind, mode, _uid, _gid, _mtime, number = struct.unpack("<HHHHII", reader.take(16))
        inode = Inode(kind, mode, number)
        if kind == DIR:
            inode.dir_block, _links, inode.dir_size, inode.dir_offset, _parent = \
                struct.unpack("<IIHHI", reader.take(16))
        elif kind == EXT_DIR:
            _links, inode.dir_size, inode.dir_block, _parent, _indexes, inode.dir_offset, _x = \
                struct.unpack("<IIIIHHI", reader.take(24))
        elif kind in (FILE, EXT_FILE):
            if kind == FILE:
                inode.blocks_start, inode.fragment, inode.fragment_offset, inode.file_size = \
                    struct.unpack("<IIII", reader.take(16))
            else:
                (inode.blocks_start, inode.file_size, _sparse, _links, inode.fragment,
                 inode.fragment_offset, _x) = struct.unpack("<QQQIIII", reader.take(40))
            whole, rest = divmod(inode.file_size, self.sb.block_size)
            count = whole + (1 if rest and inode.fragment == NO_FRAGMENT else 0)
            inode.block_sizes = list(struct.unpack(f"<{count}I", reader.take(4 * count)))
        elif kind in (SYMLINK, EXT_SYMLINK):
            _links, size = struct.unpack("<II", reader.take(8))
            inode.target = reader.take(size)
        elif kind in (BLKDEV, CHRDEV, EXT_BLKDEV, EXT_CHRDEV):
            _links, inode.device = struct.unpack("<II", reader.take(8))
        elif kind not in (FIFO, SOCKET, EXT_FIFO, EXT_SOCKET):
            raise SquashfsError(f"unknown inode type {kind}")
        return inode

    def listdir(self, directory: Inode) -> list[tuple[str, int]]:
        """(name, inode reference) for each entry of a directory inode."""
        # The stored size counts three bytes for the implicit "." and ".." entries.
        remaining = directory.dir_size - 3
        reader = _Cursor(self, self.sb.directory_table + directory.dir_block, directory.dir_offset)
        entries = []
        while remaining > 0:
            count, start, _base = struct.unpack("<III", reader.take(12))
            remaining -= 12
            for _ in range(count + 1):
                offset, _delta, _kind, name_size = struct.unpack("<HhHH", reader.take(8))
                name = reader.take(name_size + 1).decode("utf-8", "surrogateescape")
                remaining -= 8 + name_size + 1
                if name in ("", ".", "..") or "/" in name or "\0" in name:
                    raise SquashfsError(f"unsafe directory entry {name!r}")
                entries.append((name, start << 16 | offset))
        return entries

    def read_file(self, inode: Inode) -> bytes:
        out = bytearray()
        position = inode.blocks_start
        for index, word in enumerate(inode.block_sizes):
            size = word & ~UNCOMPRESSED_DATA
            expected = min(self.sb.block_size, inode.file_size - index * self.sb.block_size)
            if size == 0:  # sparse block
                out += bytes(expected)
                continue
            raw = self.data[position: position + size]
            out += raw if word & UNCOMPRESSED_DATA else self._decompress(raw, self.sb.block_size)
            position += size
        if inode.fragment != NO_FRAGMENT:
            start, word = self.fragments[inode.fragment]
            size = word & ~UNCOMPRESSED_DATA
            raw = self.data[start: start + size]
            block = raw if word & UNCOMPRESSED_DATA else self._decompress(raw, self.sb.block_size)
            tail = inode.file_size - len(out)
            out += block[inode.fragment_offset: inode.fragment_offset + tail]
        if len(out) != inode.file_size:
            raise SquashfsError(f"file size mismatch for inode {inode.number}")
        return bytes(out)

    def walk(self, ref: int | None = None, prefix: str = ""):
        """Yield (path, inode) for the whole tree, parents before children."""
        ref = self.sb.root_inode if ref is None else ref
        node = self.inode(ref)
        yield prefix or "/", node
        if node.kind in (DIR, EXT_DIR):
            for name, child in self.listdir(node):
                yield from self.walk(child, f"{prefix}/{name}")

    def extract(self, dest: Path) -> Manifest:
        """Write the tree below `dest`. Entries are created without following symlinks."""
        manifest = Manifest()
        dest.mkdir(parents=True, exist_ok=True)
        directories = []
        for path, node in self.walk():
            target = dest / path.lstrip("/") if path != "/" else dest
            permissions = stat.S_IMODE(node.mode) & ~(stat.S_ISUID | stat.S_ISGID)
            if node.kind in (DIR, EXT_DIR):
                if path != "/":
                    target.mkdir()
                manifest.directories += 1
                directories.append((target, permissions))
            elif node.kind in (FILE, EXT_FILE):
                content = self.read_file(node)
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(content)
                os.chmod(target, permissions)
                manifest.files += 1
                manifest.bytes += len(content)
            elif node.kind in (SYMLINK, EXT_SYMLINK):
                os.symlink(node.target.decode("utf-8", "surrogateescape"), target)
                manifest.symlinks += 1
            else:
                kind = SPECIAL_KINDS[node.kind if node.kind < EXT_DIR else node.kind - 7]
                manifest.special.append((path, kind))
        # Read-only directories are restored last so their children can be written first.
        for target, permissions in reversed(directories):
            os.chmod(target, permissions | stat.S_IRWXU)
        return manifest


class _Cursor:
    """Sequential reader over a metadata stream."""

    def __init__(self, fs: Squashfs, position: int, offset: int):
        self.fs, self.position, self.offset = fs, position, offset

    def take(self, length: int) -> bytes:
        data, self.position, self.offset = self.fs._read_metadata(self.position, self.offset, length)
        return data
