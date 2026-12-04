"""Bounded version probes. Installed binaries are trusted by the caller, not sandboxed."""

import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
from pathlib import Path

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
VERSION = re.compile(r"(?<![\w.])v?(\d+\.\d+(?:\.\d+)?(?:(?:[ab]|rc)\d+)?)(?![\w.])")


def capture(argv: list[str], *, timeout: float = 8, limit: int = 65536) -> tuple[str, str]:
    """Return (status, output), killing timed out or noisy probes; never invoke a shell."""
    env = dict(os.environ)
    for name in ("NODE_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP"):
        env.pop(name, None)
    env.update({"NO_COLOR": "1", "CI": "1", "COREPACK_ENABLE_NETWORK": "0"})
    with tempfile.TemporaryDirectory(prefix="devflight-probe-") as workdir:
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
                pass

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        timed_out = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            stop()
            process.wait()
        reader.join(timeout=1)
        if reader.is_alive():
            stop()
            return "unknown", ""
        if process.stdout:
            process.stdout.close()
        if exceeded.is_set() or timed_out or process.returncode != 0:
            return "unknown", ""
        return "installed", output.decode("utf-8", errors="replace").replace("\r\n", "\n")


def probe(name: str) -> Tool:
    command = PROBES[name]
    executable = shutil.which("python" if name == "python" and os.name == "nt" else command[0])
    if name == "python" and not executable:
        executable = shutil.which("python")
    if not executable:
        return Tool(name, "missing")
    shown = str(Path(executable)).replace(str(Path.home()), "~", 1)
    status, output = capture([executable, *command[1:]])
    match = VERSION.search(output)
    if status != "installed" or not match:
        return Tool(name, "unknown", executable=shown)
    return Tool(name, "installed", match[1], shown)
