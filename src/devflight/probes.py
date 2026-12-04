"""Opt-in version probes. Trusted executables are required; this is not a sandbox."""

import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
from pathlib import Path

from packaging.version import InvalidVersion
from packaging.version import Version as PythonVersion
from semantic_version import Version as SemVersion

from devflight.models import Tool

PROBES = {
    "git": ("git", "--version"),
    "python": ("python3", "-I", "--version"),
    "node": ("node", "--version"),
    "npm": ("npm", "--version"),
    "pnpm": ("pnpm", "--version"),
    "yarn": ("yarn", "--version"),
    "bun": ("bun", "--version"),
    "uv": ("uv", "--version"),
    "docker": ("docker", "--version"),
}
# Preserve only OS/runtime essentials. Do not pass cloud/API credentials, proxy credentials,
# dynamic-loader injection variables, shell startup hooks, or arbitrary package-manager config.
_ENV_ALLOWLIST = {
    "PATH",
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
}
_SEMVER = r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
_BANNERS = {
    "git": re.compile(r"git version (\d+\.\d+(?:\.\d+)?)(?:\.\S+)?(?: \([^\n]*\))?"),
    "python": re.compile(r"Python (\d+\.\d+\.\d+(?:(?:a|b|rc)\d+|\.dev\d+)?(?:\+[A-Za-z0-9.]+)?)"),
    "node": re.compile(r"v(" + _SEMVER + r")"),
    "npm": re.compile(r"(" + _SEMVER + r")"),
    "pnpm": re.compile(r"(" + _SEMVER + r")"),
    "yarn": re.compile(r"(" + _SEMVER + r")"),
    "bun": re.compile(r"(" + _SEMVER + r")"),
    "uv": re.compile(r"uv (" + _SEMVER + r")(?: \([^\n]*\))?"),
    "docker": re.compile(r"Docker version (" + _SEMVER + r"), build [0-9A-Za-z._-]+"),
}


def _inside(path: Path, root: Path) -> bool:
    return path == root or path.is_relative_to(root)


def probe_environment(
    *, project_root: Path | None = None, trust_project_tools: bool = False
) -> dict[str, str]:
    """Minimize inherited data; HOME remains available for normal tool lookup/configuration."""
    env = {key: value for key, value in os.environ.items() if key.upper() in _ENV_ALLOWLIST}
    safe_path = []
    root = (project_root or Path.cwd()).resolve()
    for entry in os.environ.get("PATH", os.defpath).split(os.pathsep):
        if not entry or not Path(entry).is_absolute():
            continue
        try:
            lexical = Path(entry).absolute()
            resolved = lexical.resolve()
            if not trust_project_tools and (_inside(lexical, root) or _inside(resolved, root)):
                continue
        except (OSError, RuntimeError, ValueError):
            continue
        safe_path.append(entry)
    env["PATH"] = os.pathsep.join(safe_path)
    env.update(
        {
            "NO_COLOR": "1",
            "CI": "1",
            "DO_NOT_TRACK": "1",
            "COREPACK_ENABLE_NETWORK": "0",
            "COREPACK_ENABLE_DOWNLOAD_PROMPT": "0",
            "COREPACK_ENABLE_AUTO_PIN": "0",
            "YARN_ENABLE_NETWORK": "0",
            "YARN_ENABLE_TELEMETRY": "0",
            "NPM_CONFIG_UPDATE_NOTIFIER": "false",
            "UV_OFFLINE": "1",
        }
    )
    return env


def capture(
    argv: list[str],
    *,
    timeout: float = 8,
    limit: int = 65536,
    project_root: Path | None = None,
    trust_project_tools: bool = False,
) -> tuple[str, str]:
    """Bound output/time and terminate the process group on POSIX; never invoke a shell."""
    env = probe_environment(project_root=project_root, trust_project_tools=trust_project_tools)
    with tempfile.TemporaryDirectory(
        prefix="devflight-probe-", ignore_cleanup_errors=True
    ) as workdir:
        try:
            process = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                cwd=workdir,
                env=env,
                start_new_session=os.name != "nt",
            )
        except OSError:
            return "unknown", ""
        output = bytearray()
        exceeded = threading.Event()
        read_failed = threading.Event()

        def stop():
            try:
                if os.name != "nt":
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
            except (OSError, ProcessLookupError):
                pass

        def read():
            assert process.stdout is not None
            try:
                while chunk := process.stdout.read(4096):
                    remaining = limit - len(output)
                    output.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        exceeded.set()
                        stop()
                        break
            except OSError:
                read_failed.set()

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        timed_out = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            stop()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                return "unknown", ""
        reader.join(timeout=1)
        if reader.is_alive():
            stop()
            reader.join(timeout=1)
            if reader.is_alive():
                return "unknown", ""
        if process.stdout:
            process.stdout.close()
        if exceeded.is_set() or read_failed.is_set() or timed_out or process.returncode != 0:
            return "unknown", ""
        return "installed", output.decode("utf-8", errors="replace").replace("\r\n", "\n")


def parse_version(name: str, output: str) -> str | None:
    """Require the entire expected banner; never turn prereleases into stable releases."""
    match = _BANNERS[name].fullmatch(output.strip())
    if not match:
        return None
    version = match[1]
    try:
        if name == "python":
            PythonVersion(version)
        elif name in {"node", "npm", "pnpm", "yarn", "bun", "uv", "docker"}:
            SemVersion(version)
    except (InvalidVersion, ValueError):
        return None
    return version


def _inspect_selection(
    name: str, *, project_root: Path | None = None, trust_project_tools: bool = False
) -> tuple[Tool, str | None]:
    """Resolve and inspect the selected executable without replacing an unsafe selection."""
    command = PROBES[name]
    candidates = (command[0],)
    if name == "python":
        candidates = ("python", "python3") if os.name == "nt" else ("python3", "python")
    try:
        executable = next(
            (found for candidate in candidates if (found := shutil.which(candidate))), None
        )
    except (OSError, ValueError):
        return Tool(name, "unknown", reason="Executable lookup failed."), None
    if not executable:
        return Tool(name, "missing", reason="No executable was found on PATH."), None
    shown = str(Path(executable)).replace(str(Path.home()), "~", 1)
    path = Path(executable)
    if not path.is_absolute():
        return Tool(
            name,
            "unknown",
            executable=shown,
            reason="A relative or current-directory PATH executable was refused.",
        ), None
    if os.name == "nt" and path.suffix.casefold() in {".cmd", ".bat"}:
        # Windows may implicitly launch batch files through cmd.exe even with shell=False.
        return Tool(
            name,
            "unknown",
            executable=shown,
            reason="Windows batch wrappers are not executed; review the native tool manually.",
        ), None
    try:
        root = (project_root or Path.cwd()).resolve()
        if not trust_project_tools and (
            _inside(path.absolute(), root) or _inside(path.resolve(), root)
        ):
            return Tool(
                name,
                "unknown",
                executable=shown,
                reason="A project-controlled executable was refused; explicit trust is required.",
            ), None
    except (OSError, RuntimeError, ValueError):
        return Tool(
            name,
            "unknown",
            executable=shown,
            reason="Executable provenance could not be resolved safely.",
        ), None
    return Tool(
        name,
        "unknown",
        executable=shown,
        reason="Executable located but not executed; version remains unverified.",
    ), executable


def inspect_tool(
    name: str, *, project_root: Path | None = None, trust_project_tools: bool = False
) -> Tool:
    """Preview selected PATH provenance without launching a process or checking a version."""
    tool, _ = _inspect_selection(
        name, project_root=project_root, trust_project_tools=trust_project_tools
    )
    return tool


def probe(
    name: str, *, project_root: Path | None = None, trust_project_tools: bool = False
) -> Tool:
    tool, executable = _inspect_selection(
        name, project_root=project_root, trust_project_tools=trust_project_tools
    )
    if executable is None:
        return tool
    command = PROBES[name]
    shown = tool.executable
    status, output = capture(
        [executable, *command[1:]],
        project_root=project_root,
        trust_project_tools=trust_project_tools,
    )
    if status != "installed":
        return Tool(
            name,
            "unknown",
            executable=shown,
            reason="The version probe failed, timed out, or exceeded its output limit.",
        )
    version = parse_version(name, output)
    if version is None:
        return Tool(
            name,
            "unknown",
            executable=shown,
            reason="Version output did not match the tool's expected banner.",
        )
    return Tool(name, "installed", version, shown)
