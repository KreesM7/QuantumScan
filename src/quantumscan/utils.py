"""Bounded file access, scan-root traversal, and gitignore-style path matching."""

from __future__ import annotations

import fnmatch
import io
import os
import stat
import tempfile
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

MAX_FILE_SIZE = 2 * 1024 * 1024
SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "dist", "build", "__pycache__"})


class SkippedInput(ValueError):
    """The entry is outside the supported set of regular, bounded files."""


if os.name == "nt":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _final_path = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
    _final_path.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD)
    _final_path.restype = wintypes.DWORD

    _long_path = ctypes.WinDLL("kernel32", use_last_error=True).GetLongPathNameW
    _long_path.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
    _long_path.restype = wintypes.DWORD

    def normalized_path(path: Path) -> Path:
        """Expand DOS aliases without following symlinks or junctions."""
        path = Path(os.path.abspath(path))
        buf = ctypes.create_unicode_buffer(32768)
        length = _long_path(str(path), buf, len(buf))
        if not length:
            error = ctypes.WinError(ctypes.get_last_error())
            if isinstance(error, FileNotFoundError) and path.parent != path:
                return normalized_path(path.parent) / path.name
            raise error
        if length >= len(buf):
            raise OSError("cannot expand the Windows path")
        return Path(buf.value)

    def _comparison_name(path: str) -> str:
        if path.startswith("\\\\?\\UNC\\"):
            return os.path.normcase("\\\\" + path[8:])
        return os.path.normcase(path.removeprefix("\\\\?\\"))

    def _open_descriptor(path: Path) -> int:
        fd = os.open(path, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
        try:
            buf = ctypes.create_unicode_buffer(32768)
            count = _final_path(msvcrt.get_osfhandle(fd), buf, len(buf), 0)
            if not 0 < count < len(buf):
                raise OSError("cannot verify the opened file path")
            actual = _comparison_name(buf.value)
            if actual != _comparison_name(str(path)) and actual != _comparison_name(str(normalized_path(path))):
                raise SkippedInput("reparse point or redirected input")
            return fd
        except BaseException:
            os.close(fd)
            raise

else:
    def normalized_path(path: Path) -> Path:
        return Path(os.path.abspath(path))

    def _open_descriptor(path: Path) -> int:
        # Resolve from a directory handle at each step, even if a directory is renamed.
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        parent = os.open(path.anchor, flags)
        try:
            for part in path.parts[1:-1]:
                child = os.open(part, flags, dir_fd=parent)
                os.close(parent)
                parent = child
            return os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        finally:
            os.close(parent)


class _LimitedFile(io.FileIO):
    def __init__(self, fd: int, size: int) -> None:
        super().__init__(fd, "rb", closefd=True)
        self._size = size

    def readinto(self, buffer: bytearray) -> int:
        limit = max(0, self._size - self.tell())
        return super().readinto(memoryview(buffer)[:limit]) or 0

    def readall(self) -> bytes:
        return super().read(max(0, self._size - self.tell())) or b""


@contextmanager
def open_input(path: Path, max_size: int = MAX_FILE_SIZE) -> Iterator[io.BufferedReader]:
    path = Path(os.path.abspath(path))
    fd = _open_descriptor(path)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > max_size:
            raise SkippedInput("file is oversized or not a regular file")
        raw = _LimitedFile(fd, metadata.st_size)
    except BaseException:
        os.close(fd)
        raise
    with io.BufferedReader(raw) as stream:
        yield stream


def write_utf8(path: Path, content: str) -> None:
    """Replace the destination only once the complete UTF-8 document exists."""
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
    ) as fp:
        temporary = Path(fp.name)
        try:
            fp.write(content)
        except BaseException:
            fp.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


@dataclass(frozen=True, slots=True)
class PathPattern:
    base: str
    parts: tuple[str, ...]
    basename: bool
    directory: bool
    negate: bool

    @classmethod
    def parse(cls, base: str, line: str) -> PathPattern | None:
        pattern = line.rstrip()
        if not pattern or pattern.startswith("#"):
            return None
        negate = pattern.startswith("!")
        if negate:
            pattern = pattern[1:]
        if pattern.startswith(("\\!", "\\#")):
            pattern = pattern[1:]
        directory = pattern.endswith("/")
        pattern = pattern.rstrip("/")
        basename = "/" not in pattern
        parts = tuple(pattern.lstrip("/").split("/"))
        if len(parts) > 128 or len(pattern) > 2048:
            raise ValueError("path pattern is too long")
        return cls(base, parts, basename, directory, negate)

    def matches(self, relative: str, is_dir: bool = False) -> bool:
        if self.directory and not is_dir:
            return False
        if self.base:
            prefix = self.base + "/"
            if not relative.startswith(prefix):
                return False
            relative = relative[len(prefix):]
        path = relative.split("/")
        if self.basename:
            return fnmatch.fnmatchcase(path[-1], self.parts[0])
        if "**" not in self.parts:
            return len(path) == len(self.parts) and all(
                fnmatch.fnmatchcase(name, glob) for name, glob in zip(path, self.parts)
            )
        # Dynamic programming bounds work for multiple recursive wildcards.
        positions = {0}
        for index, glob in enumerate(self.parts):
            if not positions:
                break
            if glob == "**":
                # A trailing "/**" applies to contents so the directory can still be traversed.
                extra = int(index == len(self.parts) - 1 and index > 0)
                positions = set(range(min(positions) + extra, len(path) + 1))
            else:
                positions = {i + 1 for i in positions if i < len(path)
                             and fnmatch.fnmatchcase(path[i], glob)}
        return len(path) in positions


def parse_patterns(base: str, lines: Iterable[str]) -> tuple[PathPattern, ...]:
    return tuple(rule for line in lines if (rule := PathPattern.parse(base, line)))


def _ignores(directory: Path, relative: str) -> tuple[PathPattern, ...]:
    path = directory / ".gitignore"
    try:
        if redirected(path.lstat()):
            return ()
        with open_input(path, 256 * 1024) as stream:
            return parse_patterns(relative, stream.read().decode("utf-8-sig", "replace").splitlines())
    except (FileNotFoundError, SkippedInput):
        return ()


def redirected(metadata: os.stat_result) -> bool:
    return stat.S_ISLNK(metadata.st_mode) or bool(
        getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def discover(root: Path, excludes: Iterable[str], omitted: set[Path]) -> Iterator[tuple[Path, str]]:
    meta = root.lstat()
    if redirected(meta):
        raise ValueError("scan root must be a regular file or directory, not a link")
    extra = parse_patterns("", excludes)

    def ignored(name: str, is_dir: bool, local: tuple[PathPattern, ...]) -> bool:
        return next((not p.negate for group in (extra, local) for p in reversed(group)
                     if p.matches(name, is_dir)), False)

    if stat.S_ISREG(meta.st_mode):
        if root not in omitted and meta.st_size <= MAX_FILE_SIZE and not ignored(
            root.name, False, _ignores(root.parent, "")
        ):
            yield root, root.name
        return
    if not stat.S_ISDIR(meta.st_mode):
        raise ValueError("scan root must be a regular file or directory")

    stack: list[tuple[Path, str, tuple[PathPattern, ...]]] = [(root, "", ())]
    while stack:
        directory, prefix, inherited = stack.pop()
        patterns = inherited + _ignores(directory, prefix)
        with os.scandir(directory) as entries:
            for entry in entries:
                name = entry.name
                relative = f"{prefix}/{name}" if prefix else name
                metadata = entry.stat(follow_symlinks=False)
                if redirected(metadata):
                    continue
                is_dir = stat.S_ISDIR(metadata.st_mode)
                if (is_dir and name in SKIP_DIRS) or ignored(relative, is_dir, patterns):
                    continue
                path = Path(entry.path)
                if is_dir:
                    stack.append((path, relative, patterns))
                elif stat.S_ISREG(metadata.st_mode) and metadata.st_size <= MAX_FILE_SIZE and path not in omitted:
                    yield path, relative
