import json
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from devflight.advisor import AdvisorError, advise, ai_payload, aws_environment, bounded_run
from devflight.demo import demo_report
from devflight.models import Finding


@pytest.mark.parametrize(
    "response",
    [
        [],
        None,
        "invalid",
        42,
        {"stopReason": "end_turn", "output": []},
        {"stopReason": "end_turn", "output": {"message": {"content": [None]}}},
        {"stopReason": "end_turn", "output": {"message": {"content": [{"text": []}]}}},
    ],
)
def test_bad_service_response_is_a_handled_error(tmp_path, monkeypatch, response):
    monkeypatch.setattr("devflight.advisor.shutil.which", lambda _: str(tmp_path / "aws"))
    result = SimpleNamespace(returncode=0, stdout=json.dumps(response), stderr="")
    with pytest.raises(AdvisorError):
        advise(demo_report(), invoke=lambda *a, **k: result)


def test_ai_payload_does_not_transmit_custom_identifiers_or_statuses():
    report = demo_report()
    report.findings.append(Finding("PRIVATE_CANARY", "fail", "private", "private"))
    report.tools[0].status = "PRIVATE_CANARY"
    assert "PRIVATE_CANARY" not in json.dumps(ai_payload(report))


def test_project_aws_script_is_refused_before_credentials_are_passed(tmp_path, monkeypatch):
    monkeypatch.setattr("devflight.advisor.shutil.which", lambda _: str(tmp_path / "aws"))
    with pytest.raises(AdvisorError, match="Project-controlled"):
        advise(
            demo_report(),
            project_root=tmp_path,
            invoke=lambda *a, **k: pytest.fail("repository AWS script executed"),
        )


def test_project_credential_process_config_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    with pytest.raises(AdvisorError):
        aws_environment(tmp_path)


def test_aws_child_gets_intended_aws_auth_not_other_api_tokens(tmp_path, monkeypatch):
    monkeypatch.setenv("AWS_SESSION_TOKEN", "authorized-aws-canary")
    monkeypatch.setenv("OPENAI_API_KEY", "unrelated-canary")
    monkeypatch.setenv("BASH_ENV", "unrelated-canary")
    env = aws_environment(tmp_path)
    assert env["AWS_SESSION_TOKEN"] == "authorized-aws-canary"
    assert "unrelated-canary" not in env.values()
    assert env["AWS_MAX_ATTEMPTS"] == "1"


@pytest.mark.parametrize("control", ["AWS_EC2_METADATA_DISABLED", "AWS_EC2_METADATA_V1_DISABLED"])
def test_aws_child_keeps_explicit_metadata_protections(tmp_path, monkeypatch, control):
    monkeypatch.setenv(control, "true")
    env = aws_environment(tmp_path)
    assert env[control] == "true"


def test_aws_home_inside_project_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises(AdvisorError):
        aws_environment(tmp_path)


def test_aws_stdout_is_bounded(tmp_path):
    with pytest.raises(AdvisorError):
        bounded_run(
            [sys.executable, "-I", "-c", "print('x' * 2000000)"],
            env=dict(os.environ),
            cwd=tmp_path,
            timeout=3,
        )


def test_aws_timeout_is_not_an_unbounded_retry(tmp_path):
    with pytest.raises(subprocess.TimeoutExpired):
        bounded_run(
            [sys.executable, "-I", "-c", "import time;time.sleep(10)"],
            env=dict(os.environ),
            cwd=tmp_path,
            timeout=0.05,
        )


@pytest.mark.parametrize("inner", [False, True])
@pytest.mark.parametrize("body", ["1" * 5000, "[" * 2000 + "]" * 2000])
def test_extreme_json_at_each_response_layer_is_handled(tmp_path, monkeypatch, inner, body):
    monkeypatch.setattr("devflight.advisor.shutil.which", lambda _: str(tmp_path / "aws"))
    response = (
        json.dumps({"stopReason": "end_turn", "output": {"message": {"content": [{"text": body}]}}})
        if inner
        else body
    )
    result = SimpleNamespace(returncode=0, stdout=response, stderr="")
    with pytest.raises(AdvisorError):
        advise(demo_report(), invoke=lambda *a, **k: result)
