import ctypes
import os
import platform
import subprocess
import sys
from types import SimpleNamespace

import pytest

from devflight import host
from devflight.audit import audit
from devflight.scanner import scan


@pytest.mark.parametrize("inspect", [audit, scan])
def test_static_paths_never_invoke_platform_fallbacks_or_processes(tmp_path, monkeypatch, inspect):
    (tmp_path / "package.json").write_text('{"engines":{"node":">=22"}}')

    def forbidden(*args, **kwargs):
        pytest.fail("Static diagnostics invoked platform fallbacks or a subprocess")

    monkeypatch.setattr(platform, "system", forbidden)
    monkeypatch.setattr(platform, "machine", forbidden)
    monkeypatch.setattr(platform, "uname", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "check_output", forbidden)
    result = inspect(tmp_path)
    assert result.platform in {
        "Darwin",
        "Linux",
        "Windows",
        "FreeBSD",
        "OpenBSD",
        "NetBSD",
        "SunOS",
        "AIX",
        "Other",
    }
    assert result.architecture


@pytest.mark.parametrize(
    "platform_id,expected",
    [
        ("win32", "Windows"),
        ("darwin", "Darwin"),
        ("linux", "Linux"),
        ("freebsd14", "FreeBSD"),
        ("unrecognized", "Other"),
    ],
)
def test_coarse_system_has_no_host_lookup(platform_id, expected):
    assert host._coarse_system(platform_id) == expected


@pytest.mark.parametrize(
    "native_code,expected", [(0, "x86"), (9, "AMD64"), (12, "arm64"), (65535, "unknown")]
)
def test_windows_architecture_uses_native_system_info(monkeypatch, native_code, expected):
    class NativeQuery:
        def __call__(self, pointer):
            info = ctypes.cast(pointer, ctypes.POINTER(host._SystemInfo)).contents
            info.processor_architecture = native_code

    calls = []

    def library(name, **kwargs):
        calls.append(name)
        return SimpleNamespace(GetNativeSystemInfo=NativeQuery())

    monkeypatch.setattr(host.ctypes, "WinDLL", library, raising=False)
    monkeypatch.setenv("PROCESSOR_ARCHITECTURE", "UNTRUSTED_ARCHITECTURE_CANARY")
    monkeypatch.setenv("PROCESSOR_ARCHITEW6432", "UNTRUSTED_ARCHITECTURE_CANARY")
    assert host._windows_architecture() == expected
    assert calls == ["kernel32"]


def test_windows_native_failure_is_unknown_not_an_environment_guess(monkeypatch):
    def unavailable(*args, **kwargs):
        raise OSError("synthetic unavailable native API")

    monkeypatch.setattr(host.ctypes, "WinDLL", unavailable, raising=False)
    monkeypatch.setenv("PROCESSOR_ARCHITECTURE", "AMD64")
    assert host._windows_architecture() == "unknown"


def test_windows_missing_native_evidence_is_not_fabricated_x86(monkeypatch):
    class EmptyQuery:
        def __call__(self, pointer):
            pass

    monkeypatch.setattr(
        host.ctypes,
        "WinDLL",
        lambda *args, **kwargs: SimpleNamespace(GetNativeSystemInfo=EmptyQuery()),
        raising=False,
    )
    assert host._windows_architecture() == "unknown"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX uname path")
def test_posix_metadata_uses_uname_not_environment(monkeypatch):
    monkeypatch.setattr(host.os, "uname", lambda: SimpleNamespace(machine="arm64"))
    monkeypatch.setenv("PROCESSOR_ARCHITECTURE", "UNTRUSTED_ARCHITECTURE_CANARY")
    assert host.host_metadata()[1] == "arm64"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX uname path")
def test_posix_native_failure_is_unknown(monkeypatch):
    def unavailable():
        raise OSError("synthetic unavailable uname")

    monkeypatch.setattr(host.os, "uname", unavailable)
    assert host.host_metadata()[1] == "unknown"


@pytest.mark.skipif(os.name != "nt", reason="Exercise the actual native Windows API in CI")
def test_real_windows_native_metadata_never_starts_a_process(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Native Windows metadata started a process")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(subprocess, "check_output", forbidden)
    monkeypatch.setenv("PROCESSOR_ARCHITECTURE", "UNTRUSTED_ARCHITECTURE_CANARY")
    monkeypatch.setenv("PROCESSOR_ARCHITEW6432", "UNTRUSTED_ARCHITECTURE_CANARY")
    system, architecture = host.host_metadata()
    assert system == "Windows"
    assert architecture in {"x86", "AMD64", "arm64", "arm", "ia64"}
