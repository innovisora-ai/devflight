import pytest

from devflight.models import Tool


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in ("VIRTUAL_ENV", "PYTHONPATH", "NODE_OPTIONS"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def installed():
    versions = {
        "git": "2.47.1",
        "python": "3.13.1",
        "node": "22.14.0",
        "npm": "10.9.2",
        "pnpm": "9.15.0",
        "uv": "0.11.20",
    }

    def fake(name):
        return Tool(name, "installed", versions.get(name, "1.0.0"), f"/tools/{name}")

    return fake
