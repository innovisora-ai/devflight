import os
from pathlib import Path

import pytest

from devflight import files
from devflight.files import MAX_MANIFEST_BYTES, ManifestError, parse_json, read_manifest


@pytest.mark.parametrize("name", ["package.json", ".codex/config.toml", "nested space/é.json"])
def test_native_regular_reads_and_bom(tmp_path, name):
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"\xef\xbb\xbf" + 'content = "héllo"\n'.encode())
    assert read_manifest(tmp_path, name) == 'content = "héllo"\n'


def test_missing_leaf_and_parent_are_absent(tmp_path):
    assert read_manifest(tmp_path, "package.json") is None
    assert read_manifest(tmp_path, ".codex/config.toml") is None


@pytest.mark.skipif(not files._POSIX_DESCRIPTOR_READS, reason="POSIX descriptor-relative traversal")
def test_selected_root_does_not_require_access_to_every_ancestor(tmp_path, monkeypatch):
    (tmp_path / "package.json").write_text("{}")
    original = os.open
    opened = []

    def restricted(path, flags, *args, **kwargs):
        opened.append(str(path))
        if str(path) == tmp_path.parent.name and kwargs.get("dir_fd") is not None:
            raise PermissionError("Ancestor access is restricted by the host sandbox")
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", restricted)
    assert read_manifest(tmp_path, "package.json") == "{}"
    assert str(tmp_path.resolve()) in opened
    assert tmp_path.parent.name not in opened


@pytest.mark.parametrize(
    "name",
    [
        "../config",
        "nested/../../config",
        "/config",
        "",
        ".",
        "C:\\config",
        "C:config",
        "\\\\server\\share\\config",
        "nested\\..\\config",
        "bad\x00name",
    ],
)
def test_names_cannot_escape_the_selected_root(tmp_path, name):
    with pytest.raises(ManifestError):
        read_manifest(tmp_path, name)


def test_nonregular_oversized_and_invalid_utf8_are_rejected(tmp_path):
    (tmp_path / "directory").mkdir()
    with pytest.raises(ManifestError):
        read_manifest(tmp_path, "directory")
    (tmp_path / "large.json").write_bytes(b"x" * (MAX_MANIFEST_BYTES + 1))
    with pytest.raises(ManifestError, match="256 KiB"):
        read_manifest(tmp_path, "large.json")
    (tmp_path / "invalid.json").write_bytes(b"\xffPRIVATE_CANARY")
    with pytest.raises(ManifestError) as error:
        read_manifest(tmp_path, "invalid.json")
    assert "PRIVATE_CANARY" not in str(error.value)


@pytest.mark.skipif(os.name == "nt", reason="POSIX FIFO behavior")
def test_fifo_is_refused_without_opening_for_blocking_io(tmp_path):
    os.mkfifo(tmp_path / "pipe.json")
    with pytest.raises(ManifestError, match="regular file"):
        read_manifest(tmp_path, "pipe.json")


def test_leaf_and_parent_symlinks_are_refused(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "config.toml").write_text('value = "outside-synthetic"')
    root = tmp_path / "project"
    root.mkdir()
    try:
        (root / "leaf.toml").symlink_to(outside / "config.toml")
        (root / ".codex").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("Native symlink creation privilege is unavailable")
    for name in ("leaf.toml", ".codex/config.toml"):
        with pytest.raises(ManifestError):
            read_manifest(root, name)


@pytest.mark.skipif(not files._POSIX_DESCRIPTOR_READS, reason="POSIX descriptor-relative traversal")
@pytest.mark.parametrize("swap_before", ["parent", "leaf"])
def test_parent_swap_cannot_redirect_a_content_read(tmp_path, monkeypatch, swap_before):
    root = tmp_path / "project"
    parent = root / ".codex"
    parent.mkdir(parents=True)
    (parent / "config.toml").write_text('value = "inside-synthetic"')
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_file = outside / "config.toml"
    outside_file.write_text('value = "outside-synthetic-canary"')
    outside_identity = (outside_file.stat().st_dev, outside_file.stat().st_ino)
    native_open, native_read = os.open, os.read
    swapped = False

    def racing_open(path, flags, mode=0o777, *, dir_fd=None):
        nonlocal swapped
        target = ".codex" if swap_before == "parent" else "config.toml"
        if not swapped and dir_fd is not None and os.fspath(path) == target:
            parent.rename(root / ".codex.original")
            parent.symlink_to(outside, target_is_directory=True)
            swapped = True
        return native_open(path, flags, mode, dir_fd=dir_fd)

    def guarded_read(fd, size):
        info = os.fstat(fd)
        assert (info.st_dev, info.st_ino) != outside_identity, (
            "Outside content was about to be read"
        )
        return native_read(fd, size)

    monkeypatch.setattr(os, "open", racing_open)
    monkeypatch.setattr(os, "read", guarded_read)
    if swap_before == "parent":
        with pytest.raises(ManifestError):
            read_manifest(root, ".codex/config.toml")
    else:
        assert read_manifest(root, ".codex/config.toml") == 'value = "inside-synthetic"'
    assert swapped


def test_growth_after_stat_cannot_bypass_size_limit(tmp_path, monkeypatch):
    target = tmp_path / "growing.json"
    target.write_bytes(b"1234")
    monkeypatch.setattr(files, "MAX_MANIFEST_BYTES", 4)
    native_read = os.read
    grew = False

    def grow_before_read(fd, size):
        nonlocal grew
        if not grew:
            target.write_bytes(b"12345")
            grew = True
        return native_read(fd, size)

    monkeypatch.setattr(os, "read", grow_before_read)
    with pytest.raises(ManifestError, match="256 KiB"):
        read_manifest(tmp_path, "growing.json")


@pytest.mark.parametrize("final", [r"\\?\C:\outside\config.toml", r"C:\project\Other\config.toml"])
def test_windows_open_handle_path_must_match_captured_root(monkeypatch, final):
    monkeypatch.setattr(files, "_windows_final_path", lambda _: final)
    with pytest.raises(ManifestError):
        files._verify_windows_fd(Path("C:/project"), (".codex", "config.toml"), 123)


def test_windows_handle_prefixes_are_normalized_without_folding_directory_case():
    assert files._windows_normalized_path(r"\\?\C:\project\.codex\config.toml") == (
        r"C:\project\.codex\config.toml"
    )
    assert files._windows_normalized_path(r"\\?\UNC\server\share\project\config.toml") == (
        r"\\server\share\project\config.toml"
    )
    assert files._windows_normalized_path(r"c:\project\Config.toml") == r"C:\project\Config.toml"


def test_matching_windows_final_handle_path_is_accepted(monkeypatch):
    monkeypatch.setattr(
        files, "_windows_final_path", lambda _: r"\\?\C:\project\.codex\config.toml"
    )
    files._verify_windows_fd(Path("C:/project"), (".codex", "config.toml"), 123)


def test_unverifiable_windows_path_is_refused_before_content_read(tmp_path, monkeypatch):
    (tmp_path / "config.toml").write_text('value = "synthetic"')
    monkeypatch.setattr(files, "_windows_final_path", lambda _: str(tmp_path / "outside.toml"))

    def forbidden(*args, **kwargs):
        pytest.fail("Unverified Windows handle content was read")

    monkeypatch.setattr(os, "read", forbidden)
    with pytest.raises(ManifestError):
        files._read_windows(tmp_path.resolve(), ("config.toml",))


def test_duplicate_json_keys_are_rejected_at_any_depth():
    assert parse_json('{"nested":{"one":1}}') == {"nested": {"one": 1}}
    for content in ('{"key":1,"key":2}', '{"nested":{"key":1,"key":2}}'):
        with pytest.raises(ValueError, match="Duplicate JSON"):
            parse_json(content)
    with pytest.raises(ValueError, match="Expected a JSON object"):
        parse_json("[]")
