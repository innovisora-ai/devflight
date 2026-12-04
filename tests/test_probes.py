import sys

from devflight.probes import capture, probe


def test_large_output_is_bounded_and_rejected():
    status, output = capture([sys.executable, "-c", "print('x' * 200000)"], limit=1024)
    assert status == "unknown"
    assert output == ""


def test_timeout_is_incomplete():
    status, output = capture([sys.executable, "-c", "import time;time.sleep(10)"], timeout=0.05)
    assert (status, output) == ("unknown", "")


def test_failure_output_is_not_reported():
    status, output = capture([sys.executable, "-c", "print('private');raise SystemExit(1)"])
    assert (status, output) == ("unknown", "")


def test_node_v_prefix_is_recognized(monkeypatch):
    monkeypatch.setattr("devflight.probes.shutil.which", lambda _: "/trusted/node")
    monkeypatch.setattr("devflight.probes.capture", lambda _: ("installed", "v22.14.0\n"))
    assert probe("node").version == "22.14.0"


def test_overrides_are_removed_and_probe_does_not_run_in_project(monkeypatch, tmp_path):
    monkeypatch.setenv("NODE_OPTIONS", "private-canary")
    monkeypatch.setenv("PYTHONPATH", "private-canary")
    status, output = capture(
        [
            sys.executable,
            "-I",
            "-c",
            "import os;print(os.environ.get('NODE_OPTIONS'));"
            "print(os.environ.get('PYTHONPATH'));print(os.getcwd())",
        ]
    )
    assert status == "installed"
    assert output.startswith("None\nNone\n")
    assert str(tmp_path) not in output
