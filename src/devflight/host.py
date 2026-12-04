"""Coarse host metadata without shell commands or environment-based architecture guesses."""

import ctypes
import os
import re
import sys


class _SystemInfo(ctypes.Structure):
    # SYSTEM_INFO uses a DWORD/WORD union in its first four bytes. The WORD view
    # is sufficient here; fixed-width fields preserve its native Windows layout.
    _fields_ = [
        ("processor_architecture", ctypes.c_uint16),
        ("reserved", ctypes.c_uint16),
        ("page_size", ctypes.c_uint32),
        ("minimum_address", ctypes.c_void_p),
        ("maximum_address", ctypes.c_void_p),
        ("active_processor_mask", ctypes.c_size_t),
        ("number_of_processors", ctypes.c_uint32),
        ("processor_type", ctypes.c_uint32),
        ("allocation_granularity", ctypes.c_uint32),
        ("processor_level", ctypes.c_uint16),
        ("processor_revision", ctypes.c_uint16),
    ]


def _windows_architecture() -> str:
    """Query the native OS directly; do not fall back to platform or a shell."""
    try:
        native = ctypes.WinDLL("kernel32", use_last_error=True).GetNativeSystemInfo
        native.argtypes = [ctypes.POINTER(_SystemInfo)]
        native.restype = None
        info = _SystemInfo()
        info.processor_architecture = 65535
        native(ctypes.byref(info))
        return {
            0: "x86",
            5: "arm",
            6: "ia64",
            9: "AMD64",
            12: "arm64",
        }.get(info.processor_architecture, "unknown")
    except (AttributeError, OSError, TypeError, ValueError):
        return "unknown"


def _coarse_system(platform_id: str) -> str:
    if platform_id == "win32":
        return "Windows"
    if platform_id == "darwin":
        return "Darwin"
    for prefix, system in (
        ("linux", "Linux"),
        ("freebsd", "FreeBSD"),
        ("openbsd", "OpenBSD"),
        ("netbsd", "NetBSD"),
        ("sunos", "SunOS"),
        ("aix", "AIX"),
    ):
        if platform_id.startswith(prefix):
            return system
    return "Other"


def host_metadata() -> tuple[str, str]:
    """Return coarse OS and kernel/native architecture without launching processes.

    ``platform.system`` and ``platform.machine`` can indirectly execute Windows'
    ``ver`` command on some supported Python releases. Never use those fallbacks
    in static diagnostics. Missing native evidence yields ``unknown``.
    """
    system = _coarse_system(sys.platform)
    if sys.platform == "win32":
        return system, _windows_architecture()
    try:
        machine = os.uname().machine
    except (AttributeError, OSError):
        return system, "unknown"
    architecture = (
        machine
        if isinstance(machine, str) and re.fullmatch(r"[A-Za-z0-9_+-]{1,64}", machine)
        else "unknown"
    )
    return system, architecture
