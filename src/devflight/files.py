"""Bounded reads of named repository files; no evaluation or command execution."""

import json
import ntpath
import os
import stat
from pathlib import Path, PureWindowsPath

MAX_MANIFEST_BYTES = 262144
_POSIX_DESCRIPTOR_READS = (
    os.name == "posix"
    and os.open in os.supports_dir_fd
    and hasattr(os, "O_DIRECTORY")
    and hasattr(os, "O_NOFOLLOW")
)


class ManifestError(ValueError):
    pass


def _relative_parts(name: str) -> tuple[str, ...]:
    if not isinstance(name, str) or not name or "\x00" in name:
        raise ManifestError("file name must be a nonempty relative path")
    path = Path(name)
    windows_path = PureWindowsPath(name)
    if (
        path.is_absolute()
        or windows_path.drive
        or windows_path.root
        or ".." in path.parts
        or ".." in windows_path.parts
        or not path.parts
    ):
        raise ManifestError("file name must stay within the selected root")
    return path.parts


def _read_regular_fd(fd: int, verify=None, *, reject_hardlinks=False) -> bytes:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise ManifestError("manifest is not a regular file")
    if reject_hardlinks and info.st_nlink != 1:
        raise ManifestError("multiply linked files are not inspected for change review")
    if info.st_size > MAX_MANIFEST_BYTES:
        raise ManifestError("manifest exceeds the 256 KiB limit")
    if verify is not None:
        verify(fd)
    content = bytearray()
    while len(content) <= MAX_MANIFEST_BYTES:
        chunk = os.read(fd, min(65536, MAX_MANIFEST_BYTES + 1 - len(content)))
        if not chunk:
            break
        content.extend(chunk)
    if len(content) > MAX_MANIFEST_BYTES:
        raise ManifestError("manifest exceeds the 256 KiB limit")
    return bytes(content)


def _open_posix_root(root: Path) -> int:
    """Capture the explicitly selected trust root, without requiring ancestor access."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    expected = os.stat(root, follow_symlinks=False)
    current = os.open(root, flags)
    try:
        observed = os.fstat(current)
        if (expected.st_dev, expected.st_ino) != (observed.st_dev, observed.st_ino):
            raise ManifestError("selected root changed while being opened")
        return current
    except BaseException:
        os.close(current)
        raise


def _read_posix(root: Path, parts: tuple[str, ...], *, reject_hardlinks=False) -> bytes | None:
    directory = _open_posix_root(root)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        try:
            for part in parts[:-1]:
                child = os.open(part, flags, dir_fd=directory)
                os.close(directory)
                directory = child
            leaf_flags = (
                os.O_RDONLY
                | os.O_NOFOLLOW
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            leaf = os.open(parts[-1], leaf_flags, dir_fd=directory)
        except FileNotFoundError:
            return None
        try:
            return _read_regular_fd(leaf, reject_hardlinks=reject_hardlinks)
        finally:
            os.close(leaf)
    finally:
        os.close(directory)


def _windows_final_path(fd: int) -> str:
    """Ask Windows for the final normalized path of this already-open handle."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    get_path = kernel.GetFinalPathNameByHandleW
    get_path.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    get_path.restype = wintypes.DWORD
    handle = msvcrt.get_osfhandle(fd)
    capacity = 1024
    while capacity <= 32768:
        buffer = ctypes.create_unicode_buffer(capacity)
        length = get_path(wintypes.HANDLE(handle), buffer, capacity, 0)
        if not length:
            raise ManifestError("manifest final location could not be verified")
        if length < capacity:
            return buffer.value
        capacity = length + 1
    raise ManifestError("manifest final location could not be verified")


def _windows_normalized_path(value: str) -> str:
    if value.startswith("\\\\?\\UNC\\"):
        value = "\\\\" + value[8:]
    elif value.startswith("\\\\?\\"):
        value = value[4:]
    value = ntpath.normpath(value)
    drive, rest = ntpath.splitdrive(value)
    # Drive letters are case-insensitive; retain directory case to fail closed
    # on Windows directories explicitly configured with case sensitivity.
    return (drive.upper() if len(drive) == 2 and drive[1] == ":" else drive) + rest


def _verify_windows_fd(root: Path, parts: tuple[str, ...], fd: int) -> None:
    captured_root = _windows_normalized_path(str(root))
    expected = ntpath.join(captured_root, *parts)
    actual = _windows_normalized_path(_windows_final_path(fd))
    if actual != expected or not actual.startswith(captured_root.rstrip("\\") + "\\"):
        raise ManifestError(
            "manifest final location could not be verified within the selected root"
        )


def _read_windows(root: Path, parts: tuple[str, ...], *, reject_hardlinks=False) -> bytes | None:
    path = root
    for part in parts:
        path = path / part
        if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
            raise ManifestError("symlinked manifest or parent is not inspected")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)
    try:
        leaf = os.open(path, flags)
    except FileNotFoundError:
        return None
    try:
        return _read_regular_fd(
            leaf, lambda fd: _verify_windows_fd(root, parts, fd), reject_hardlinks=reject_hardlinks
        )
    finally:
        os.close(leaf)


def read_bounded_bytes(root: Path, name: str, *, reject_hardlinks=False) -> bytes | None:
    """Read exact bounded bytes; unverifiable locations produce an incomplete check.

    POSIX paths below the captured root use descriptor-relative no-follow opens.
    Windows verifies the opened handle's final path before reading content and
    refuses ambiguous cases. These are file-access defenses, not a filesystem sandbox.
    """
    parts = _relative_parts(name)
    try:
        captured_root = Path(root).resolve(strict=True)
        if _POSIX_DESCRIPTOR_READS:
            content = _read_posix(captured_root, parts, reject_hardlinks=reject_hardlinks)
        elif os.name == "nt":
            content = _read_windows(captured_root, parts, reject_hardlinks=reject_hardlinks)
        else:
            raise ManifestError("manifest location cannot be verified on this platform")
        return content
    except ManifestError:
        raise
    except (OSError, UnicodeError, ValueError, ImportError, AttributeError, NotImplementedError):
        raise ManifestError("manifest could not be verified and read") from None


def read_manifest(root: Path, name: str) -> str | None:
    """Read a bounded UTF-8 manifest, accepting an optional UTF-8 byte-order mark."""
    content = read_bounded_bytes(root, name)
    try:
        return None if content is None else content.decode("utf-8-sig")
    except UnicodeError:
        raise ManifestError("manifest could not be verified and read as UTF-8") from None


def parse_json(content: str) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON property")
            result[key] = value
        return result

    result = json.loads(content, object_pairs_hook=unique)
    if not isinstance(result, dict):
        raise ValueError("Expected a JSON object")
    return result


def strip_jsonc(content: str) -> str:
    """Remove // and /* */ comments and trailing commas outside strings (VS Code JSONC)."""
    out = []
    i, n = 0, len(content)
    in_string = False
    while i < n:
        char = content[i]
        if in_string:
            out.append(char)
            if char == "\\" and i + 1 < n:
                out.append(content[i + 1])
                i += 2
                continue
            if char == '"':
                in_string = False
            i += 1
            continue
        if char == '"':
            in_string = True
            out.append(char)
            i += 1
        elif content.startswith("//", i):
            end = content.find("\n", i)
            i = n if end == -1 else end
        elif content.startswith("/*", i):
            end = content.find("*/", i + 2)
            if end == -1:
                raise ValueError("Unterminated comment")
            out.append(" ")
            i = end + 2
        elif char in "}]":
            j = len(out) - 1
            while j >= 0 and out[j].isspace():
                j -= 1
            if j >= 0 and out[j] == ",":
                del out[j]
            out.append(char)
            i += 1
        else:
            out.append(char)
            i += 1
    return "".join(out)


def parse_jsonc(content: str) -> dict:
    """Parse JSON with comments and trailing commas, keeping duplicate-key rejection."""
    return parse_json(strip_jsonc(content))
