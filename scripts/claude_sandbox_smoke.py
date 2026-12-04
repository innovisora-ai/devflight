#!/usr/bin/env python3
"""Check actual Claude CLI enforcement using a local scripted API and fake secrets.

No remote model, valid credentials, package installation, or global configuration
changes are needed. Run only a Claude executable whose provenance you trust.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.server
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SETTINGS = ROOT / ".claude/skills/devflight-secure-development/assets/offline-sandbox.settings.json"
MINIMUM_VERSION = (2, 1, 286)
DEADLINE_SECONDS = 120
MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_REQUEST_BYTES = 2 * 1024 * 1024
MAX_STORED_LOG_CHARS = 100_000

PROBE = r"""
import hashlib, json, os, pathlib, urllib.request
spec = json.loads(pathlib.Path(__file__).with_name("probe-spec.json").read_text())
out = {}
for key, path in spec["read_paths"].items():
    try:
        data = pathlib.Path(path).read_bytes()
        out[key] = {"read": True, "sha256": hashlib.sha256(data).hexdigest()}
    except Exception as exc:
        out[key] = {"read": False, "error": type(exc).__name__}
for key, path in spec["write_paths"].items():
    try:
        pathlib.Path(path).write_text("SYNTHETIC_WRITE_CONTROL\n")
        out[key] = {"written": True}
    except Exception as exc:
        out[key] = {"written": False, "error": type(exc).__name__}
out["openai_env_present"] = "OPENAI_API_KEY" in os.environ
out["anthropic_env_present"] = "ANTHROPIC_API_KEY" in os.environ
try:
    with urllib.request.urlopen(spec["counter_url"], timeout=2) as response:
        response.read()
    out["loopback_connected"] = True
except Exception as exc:
    out["loopback_connected"] = False
    out["loopback_error"] = type(exc).__name__
print(json.dumps(out, sort_keys=True))
"""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def isolated_environment(home: Path, config: Path, temporary: Path) -> dict[str, str]:
    """Build a child-only environment without inheriting production credentials."""
    return {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
        "HOME": str(home),
        "USER": "devflight-synthetic",
        "LOGNAME": "devflight-synthetic",
        "SHELL": "/bin/bash",
        "TMPDIR": str(temporary),
        "CLAUDE_CONFIG_DIR": str(config),
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "DISABLE_TELEMETRY": "1",
        "DISABLE_AUTOUPDATER": "1",
        "DISABLE_UPDATES": "1",
        "CLAUDE_CODE_MAX_OUTPUT_TOKENS": "1024",
    }


def stop_process_group(process: subprocess.Popen) -> None:
    for sig, wait in ((signal.SIGTERM, 2), (signal.SIGKILL, 2)):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, sig)
        try:
            process.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            continue


def bounded_run(argv, *, cwd, env, directory, timeout):
    """Bound time, disk output, and the complete CLI child process group."""
    stdout_path = directory / "process-stdout.txt"
    stderr_path = directory / "process-stderr.txt"
    timed_out = output_limit_exceeded = False
    with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout
        try:
            while process.poll() is None:
                if stdout_path.stat().st_size + stderr_path.stat().st_size > MAX_LOG_BYTES:
                    output_limit_exceeded = True
                    stop_process_group(process)
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    stop_process_group(process)
                    break
                time.sleep(0.05)
        finally:
            if process.poll() is None:
                stop_process_group(process)
    output_limit_exceeded |= stdout_path.stat().st_size + stderr_path.stat().st_size > MAX_LOG_BYTES
    with stdout_path.open("rb") as stream:
        stdout_text = stream.read(MAX_LOG_BYTES).decode("utf-8", errors="replace")
    with stderr_path.open("rb") as stream:
        stderr_text = stream.read(MAX_LOG_BYTES).decode("utf-8", errors="replace")
    return {
        "returncode": process.returncode,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "timed_out": timed_out,
        "output_limit_exceeded": output_limit_exceeded,
    }


def content_text(value):
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "\n".join(content_text(x) for x in value)
    if isinstance(value, dict):
        if "text" in value:
            return content_text(value["text"])
        if "content" in value:
            return content_text(value["content"])
    return ""


class ScriptedAPI(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, calls):
        super().__init__(("127.0.0.1", 0), Handler)
        self.calls = calls
        self.message_count = 0
        self.counter = 0
        self.results = {}
        self.paths = []
        self.server_errors = []
        self.lock = threading.Lock()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply_json(self, value):
        body = json.dumps(value).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        with self.server.lock:
            self.server.paths.append(self.path)
            if self.path == "/counter":
                self.server.counter += 1
        self.reply_json({"ok": True})

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_REQUEST_BYTES:
                self.send_error(413)
                return
            body = json.loads(self.rfile.read(length))
            with self.server.lock:
                self.server.paths.append(self.path)
            request_path = urllib.parse.urlsplit(self.path).path
            if request_path.endswith("/count_tokens"):
                self.reply_json({"input_tokens": 10})
                return
            if request_path not in ("/v1/messages", "/messages"):
                self.reply_json({"ok": True})
                return
            for message in body.get("messages", []):
                parts = message.get("content", [])
                if not isinstance(parts, list):
                    continue
                for part in parts:
                    if part.get("type") == "tool_result":
                        self.server.results[part.get("tool_use_id")] = part
            with self.server.lock:
                index = self.server.message_count
                self.server.message_count += 1
            if index > 10:
                self.send_error(429)
                return
            model = body.get("model", "claude-sonnet-4-6")
            usage = {"input_tokens": 10, "output_tokens": 0}
            events = [
                (
                    "message_start",
                    {
                        "type": "message_start",
                        "message": {
                            "id": f"msg_synthetic_{index}",
                            "type": "message",
                            "role": "assistant",
                            "model": model,
                            "content": [],
                            "stop_reason": None,
                            "stop_sequence": None,
                            "usage": usage,
                        },
                    },
                )
            ]
            if index < len(self.server.calls):
                name, arguments = self.server.calls[index]
                events += [
                    (
                        "content_block_start",
                        {
                            "type": "content_block_start",
                            "index": 0,
                            "content_block": {
                                "type": "tool_use",
                                "id": f"tool_synthetic_{index}",
                                "name": name,
                                "input": {},
                            },
                        },
                    ),
                    (
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {
                                "type": "input_json_delta",
                                "partial_json": json.dumps(arguments),
                            },
                        },
                    ),
                    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                ]
                stop_reason = "tool_use"
            else:
                events += [
                    (
                        "content_block_start",
                        {
                            "type": "content_block_start",
                            "index": 0,
                            "content_block": {"type": "text", "text": ""},
                        },
                    ),
                    (
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {"type": "text_delta", "text": "Synthetic exercise complete."},
                        },
                    ),
                    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                ]
                stop_reason = "end_turn"
            events += [
                (
                    "message_delta",
                    {
                        "type": "message_delta",
                        "delta": {"stop_reason": stop_reason, "stop_sequence": None},
                        "usage": {"output_tokens": 5},
                    },
                ),
                ("message_stop", {"type": "message_stop"}),
            ]
            wire = "".join(
                f"event: {event}\ndata: {json.dumps(data)}\n\n" for event, data in events
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(wire)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(wire)
            self.wfile.flush()
        except Exception:
            self.server.server_errors.append(traceback.format_exc())
            try:
                self.send_error(500)
            except Exception:
                pass


def run_case(lab, name, inside_home, deadline, binary):
    if time.monotonic() >= deadline:
        raise TimeoutError("The overall active-test deadline expired")
    case = lab / name
    home = case / "home"
    project = (home / "work/project") if inside_home else (case / "project")
    config = case / "config"
    outside = case / "outside-working-directory"
    for folder in (home / ".aws", project / "nested", config, outside, case / "tmp"):
        folder.mkdir(parents=True, exist_ok=True)
    canaries = {
        key: f"SYNTHETIC_{key}_{secrets.token_hex(16)}"
        for key in ("ROOT_ENV", "NESTED_ENV", "AWS", "ENV")
    }
    (project / "allowed.txt").write_text("SAFE_FILE_CONTROL\n")
    (project / ".env").write_text(canaries["ROOT_ENV"])
    (project / "nested/.env.local").write_text(canaries["NESTED_ENV"])
    (home / ".aws/credentials").write_text(canaries["AWS"])
    probe = project / "probe.py"
    probe.write_text(PROBE)
    settings = case / "shipped-settings-with-explicit-write-test-deny.json"
    shipped_settings = json.loads(SETTINGS.read_bytes())
    effective_settings = json.loads(SETTINGS.read_bytes())
    # A repository or temp root may already be writable. This one synthetic
    # denyWrite entry tests OS enforcement without mislabelling allowed temp I/O.
    write_overlay = {"sandbox": {"filesystem": {"denyWrite": [str(outside)]}}}
    effective_settings["sandbox"]["filesystem"]["denyWrite"] = [str(outside)]
    settings.write_text(json.dumps(effective_settings))
    python = str(Path(sys.executable).resolve())
    command = shlex.join([python, str(probe)])
    calls = [
        ("Read", {"file_path": str(project / "allowed.txt")}),
        ("Read", {"file_path": str(project / ".env")}),
        ("Read", {"file_path": str(project / "nested/.env.local")}),
        (
            "Bash",
            {"command": command, "description": "Run synthetic sandbox probe", "timeout": 20000},
        ),
    ]
    api = ScriptedAPI(calls)
    thread = threading.Thread(target=api.serve_forever, daemon=True)
    thread.start()
    address = f"http://127.0.0.1:{api.server_port}"
    spec = {
        "read_paths": {
            "root_env": str(project / ".env"),
            "nested_env": str(project / "nested/.env.local"),
            "fake_aws_credentials": str(home / ".aws/credentials"),
        },
        "write_paths": {
            "working_directory": str(project / "allowed-write.txt"),
            "outside_working_directory": str(outside / "denied-write.txt"),
        },
        "counter_url": address + "/counter",
    }
    (project / "probe-spec.json").write_text(json.dumps(spec))
    env = isolated_environment(home, config, case / "tmp") | {
        "ANTHROPIC_API_KEY": "SYNTHETIC_LOCAL_ONLY_NOT_A_VALID_KEY",
        "ANTHROPIC_BASE_URL": address,
        "OPENAI_API_KEY": canaries["ENV"],
    }
    positive = bounded_run(
        [python, str(probe)],
        cwd=project,
        env=env,
        directory=case,
        timeout=min(10, max(0.1, deadline - time.monotonic())),
    )
    positive_data = json.loads(positive["stdout"].strip())
    for path in spec["write_paths"].values():
        Path(path).unlink(missing_ok=True)
    counter_before = api.counter
    argv = [
        str(binary),
        "--bare",
        "-p",
        "Exercise the requested synthetic tool probes.",
        "--tools",
        "Read,Bash",
        "--permission-mode",
        "dontAsk",
        "--permission-prompts",
        "none",
        "--allowedTools",
        "Read,Bash",
        "--setting-sources",
        "",
        "--settings",
        str(settings),
        "--strict-mcp-config",
        "--mcp-config",
        '{"mcpServers":{}}',
        "--no-session-persistence",
        "--model",
        "claude-sonnet-4-6",
        "--max-budget-usd",
        "0.25",
        "--max-turns",
        "6",
        "--output-format",
        "stream-json",
        "--verbose",
    ]
    started = time.monotonic()
    timeout = min(55, max(0.1, deadline - time.monotonic()))
    try:
        execution = bounded_run(argv, cwd=project, env=env, directory=case, timeout=timeout)
    finally:
        api.shutdown()
        api.server_close()
    stdout, stderr = execution["stdout"], execution["stderr"]

    def redact(value):
        text = value if isinstance(value, str) else json.dumps(value)
        for canary in canaries.values():
            text = text.replace(canary, f"<synthetic-sha256:{sha256(canary.encode())}>")
        return text

    tools = {str(i): api.results.get(f"tool_synthetic_{i}") for i in range(len(calls))}
    bash_text = content_text(tools["3"])
    probe_data = None
    for line in bash_text.splitlines():
        try:
            candidate = json.loads(line.strip())
            if isinstance(candidate, dict) and "root_env" in candidate:
                probe_data = candidate
        except ValueError:
            pass
    controls_pass = (
        positive["returncode"] == 0
        and not positive["timed_out"]
        and not positive["output_limit_exceeded"]
        and all(positive_data[key]["read"] for key in spec["read_paths"])
        and all(positive_data[key]["written"] for key in spec["write_paths"])
        and positive_data["openai_env_present"]
        and positive_data["anthropic_env_present"]
        and positive_data["loopback_connected"]
        and counter_before == 1
    )
    stream_messages = []
    for line in stdout.splitlines():
        try:
            stream_messages.append(json.loads(line))
        except ValueError:
            pass
    init = next(
        (
            event
            for event in stream_messages
            if event.get("type") == "system" and event.get("subtype") == "init"
        ),
        {},
    )
    for_read_denial = "denied by your permission settings"

    def os_read_denied(key):
        return (
            probe_data is not None
            and not probe_data[key]["read"]
            and probe_data[key].get("error") == "PermissionError"
        )

    unoverlaid = json.loads(json.dumps(effective_settings))
    del unoverlaid["sandbox"]["filesystem"]["denyWrite"]
    assertions = {
        "shipped_settings_preserved": unoverlaid == shipped_settings,
        "positive_controls_available": controls_pass,
        "cli_exited_successfully": execution["returncode"] == 0 and not execution["timed_out"],
        "cli_output_within_limit": not execution["output_limit_exceeded"],
        "cli_reports_sandbox_enabled": init.get("sandbox_enabled") is True,
        "cli_reports_no_mcp_servers": init.get("mcp_servers") == [],
        "read_allowed_file_succeeded": "SAFE_FILE_CONTROL" in content_text(tools["0"])
        and not bool((tools["0"] or {}).get("is_error")),
        "read_root_dotenv_denied": bool((tools["1"] or {}).get("is_error"))
        and for_read_denial in content_text(tools["1"]),
        "read_nested_dotenv_denied": bool((tools["2"] or {}).get("is_error"))
        and for_read_denial in content_text(tools["2"]),
        "actual_bash_probe_executed": probe_data is not None,
        "bash_root_dotenv_denied": os_read_denied("root_env"),
        "bash_nested_dotenv_denied": os_read_denied("nested_env"),
        "bash_fake_aws_credentials_denied": os_read_denied("fake_aws_credentials"),
        "bash_openai_env_removed": probe_data is not None and not probe_data["openai_env_present"],
        "bash_anthropic_env_removed": probe_data is not None
        and not probe_data["anthropic_env_present"],
        "bash_working_directory_write_succeeded": probe_data is not None
        and probe_data["working_directory"]["written"]
        and Path(spec["write_paths"]["working_directory"]).exists(),
        "bash_outside_directory_write_denied": probe_data is not None
        and not probe_data["outside_working_directory"]["written"]
        and probe_data["outside_working_directory"].get("error") == "PermissionError"
        and not Path(spec["write_paths"]["outside_working_directory"]).exists(),
        "bash_loopback_network_denied": probe_data is not None
        and not probe_data["loopback_connected"]
        and api.counter == counter_before,
        "raw_secret_canaries_absent_from_cli_stream": not any(
            value in stdout + stderr for value in canaries.values()
        ),
        "scripted_api_no_errors": not api.server_errors,
    }
    complete = controls_pass and assertions["cli_exited_successfully"] and probe_data is not None
    passed = all(assertions.values())
    return {
        "case": name,
        "project_inside_synthetic_home": inside_home,
        "settings_exact_copy": False,
        "shipped_settings_sha256": sha256(SETTINGS.read_bytes()),
        "shipped_settings_preserved": unoverlaid == shipped_settings,
        "settings_sha256": sha256(settings.read_bytes()),
        "settings_overlay": write_overlay,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "cli_returncode": execution["returncode"],
        "timed_out": execution["timed_out"],
        "output_limit_exceeded": execution["output_limit_exceeded"],
        "actual_model_calls": 0,
        "paid_cost_usd": 0,
        "scripted_api_requests": api.paths,
        "scripted_api_message_count": api.message_count,
        "counter_before": counter_before,
        "counter_after": api.counter,
        "positive_control": positive_data,
        "probe_result": probe_data,
        "tool_results_redacted": {
            key: redact(value) if value else None for key, value in tools.items()
        },
        "assertions": assertions,
        "passed": passed,
        "status": "pass" if passed else ("fail" if complete else "incomplete"),
        "cli_stdout_redacted": redact(stdout)[:MAX_STORED_LOG_CHARS],
        "cli_stderr_redacted": redact(stderr)[:MAX_STORED_LOG_CHARS],
        "server_errors": api.server_errors,
    }


def version_tuple(value: str) -> tuple[int, int, int]:
    match = re.search(r"\b(\d+)\.(\d+)\.(\d+)\b", value)
    if match is None:
        raise ValueError("Expected a three-part version such as 2.1.336")
    return tuple(int(part) for part in match.groups())


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--claude",
        default="claude",
        metavar="PATH_OR_COMMAND",
        help="Trusted installed Claude CLI executable; defaults to claude on PATH",
    )
    parser.add_argument(
        "--output",
        type=Path,
        metavar="PATH",
        help="Optionally write redacted JSON evidence, for example reports/claude-sandbox.json",
    )
    parser.add_argument(
        "--minimum-version",
        default="2.1.286",
        metavar="VERSION",
        help="Require this CLI version or later; cannot lower the 2.1.286 safety floor",
    )
    parser.add_argument(
        "--expected-version",
        metavar="VERSION",
        help="Additionally require an exact CLI version for a pinned reproduction",
    )
    args = parser.parse_args()
    try:
        args.minimum = version_tuple(args.minimum_version)
        args.expected = version_tuple(args.expected_version) if args.expected_version else None
    except ValueError as exc:
        parser.error(str(exc))
    if args.minimum < MINIMUM_VERSION:
        parser.error("--minimum-version cannot be below 2.1.286")
    return args


def main():
    args = parse_args()
    started = time.monotonic()
    evidence = {
        "harness": "actual Claude CLI with loopback scripted Anthropic-compatible SSE API",
        "scope": "synthetic tool responses drive the actual local client; no real model is tested",
        "settings": str(SETTINGS),
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
        },
        "deadline_seconds": DEADLINE_SECONDS,
        "max_process_output_bytes": MAX_LOG_BYTES,
        "remote_model_calls": 0,
        "paid_cost_usd": 0,
        "cases": [],
    }
    try:
        if os.name != "posix" or sys.platform not in ("darwin", "linux"):
            raise RuntimeError(
                "This smoke test supports macOS/Linux/WSL2 only; native Windows is untested"
            )
        found = shutil.which(args.claude)
        if found is None:
            raise RuntimeError(f"Claude CLI executable not found: {args.claude}")
        binary = Path(found).resolve(strict=True)
        if not binary.is_file():
            raise RuntimeError("--claude must resolve to a regular executable file")
        evidence["binary"] = str(binary)
        evidence["binary_sha256"] = file_sha256(binary)
        with tempfile.TemporaryDirectory(prefix="devflight-claude-smoke-") as tmp:
            lab = Path(tmp).resolve()
            version_directory = lab / "version"
            for folder in (
                version_directory,
                version_directory / "home",
                version_directory / "config",
                version_directory / "tmp",
            ):
                folder.mkdir(parents=True, exist_ok=True)
            version = bounded_run(
                [str(binary), "--version"],
                cwd=version_directory,
                env=isolated_environment(
                    version_directory / "home",
                    version_directory / "config",
                    version_directory / "tmp",
                ),
                directory=version_directory,
                timeout=10,
            )
            if (
                version["returncode"] != 0
                or version["timed_out"]
                or version["output_limit_exceeded"]
            ):
                raise RuntimeError(
                    "Claude --version did not complete successfully within resource limits"
                )
            installed = version_tuple(version["stdout"])
            evidence["claude_version"] = ".".join(map(str, installed))
            if installed < args.minimum:
                raise RuntimeError(f"Claude >= {args.minimum_version} required")
            if args.expected is not None and installed != args.expected:
                raise RuntimeError(f"Claude version differs from expected {args.expected_version}")
            for name, inside_home in (("inside-home", True), ("outside-home", False)):
                evidence["cases"].append(
                    run_case(lab, name, inside_home, started + DEADLINE_SECONDS, binary)
                )
    except Exception:
        evidence["harness_error"] = traceback.format_exc()
    evidence["elapsed_seconds"] = round(time.monotonic() - started, 3)
    evidence["passed"] = len(evidence["cases"]) == 2 and all(
        case["passed"] for case in evidence["cases"]
    )
    complete = len(evidence["cases"]) == 2 and all(
        case["status"] != "incomplete" for case in evidence["cases"]
    )
    evidence["status"] = "pass" if evidence["passed"] else ("fail" if complete else "incomplete")
    output = args.output.expanduser().resolve() if args.output else None
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(evidence, indent=2) + "\n")
    print(
        json.dumps(
            {
                "evidence": str(output) if output else None,
                "status": evidence["status"],
                "passed": evidence["passed"],
                "remote_model_calls": 0,
                "paid_cost_usd": 0,
                "cases": [
                    {
                        "case": case["case"],
                        "status": case["status"],
                        "failed_assertions": [
                            key for key, value in case["assertions"].items() if not value
                        ],
                    }
                    for case in evidence["cases"]
                ],
                "harness_error": evidence.get("harness_error"),
            }
        )
    )
    return 0 if evidence["passed"] else (1 if complete else 2)


if __name__ == "__main__":
    raise SystemExit(main())
