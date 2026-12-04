import pytest

from devflight.requirements import compare, pins_compatible


@pytest.mark.parametrize(
    ("tool", "version", "requirement", "pin", "expected"),
    [
        ("python", "3.12.5", ">=3.11,<3.14", False, True),
        ("python", "3.10.9", ">=3.11", False, False),
        ("python", "3.13.2", "3.13", True, True),
        ("python", "3.14.0", "3.13", True, False),
        ("python", "3.13.2", "3.13.1", True, False),
        ("python", "3.13.0rc1", ">=3.12,<3.14", False, False),
        ("python", "3.13.0rc1", ">=3.13.0rc1,<3.14", False, True),
        ("python", "3.12.9", "~=3.12.0,!=3.12.8", False, True),
        ("node", "22.14.0", ">=20 <23", False, True),
        ("node", "24.0.0", "^22.0.0", False, False),
        ("node", "22.14.0", "20.x || 22.x", False, True),
        ("node", "22.14.0", "v22", True, True),
        ("node", "22.0.0", ">22.0.0-alpha <22.0.0", False, None),
        ("node", "22.0.0", ">22.0.0-1 <22.0.0", False, None),
        ("node", "22.0.0-rc.1", ">=22.0.0", False, False),
        ("pnpm", "9.15.1", "9.15.0", True, False),
        ("python", "3.12.0", "lts/*", True, None),
        ("node", "22.14.0", "lts/*", True, None),
        ("node", "22.14.0", "022.14", True, None),
        ("python", "3.12.0", "===private-label", False, None),
        ("python", "not-a-version", ">=3.11", False, None),
        ("ruby", "3.12.0", ">=3", False, None),
        ("node", "22.14.0", {"version": ">=22"}, False, None),
        ("python", None, ">=3.11", False, None),
    ],
)
def test_observed_runtime_comparison(tool, version, requirement, pin, expected):
    assert compare(tool, version, requirement, pin=pin) is expected


@pytest.mark.parametrize(
    ("pin", "requirement", "expected"),
    [
        ("3.12", ">=3.12.5", True),
        ("3.12.0", ">=3.12.5", False),
        ("3.12.5", ">=3.12.5", True),
        ("3.12", ">=3.13", False),
        ("3.12", ">=3.12.5,<3.12.7,!=3.12.5", True),
        ("3.12", ">=3.12.5,<3.12.7,!=3.12.5,!=3.12.6", False),
        ("3.12", "!=3.12.*", False),
        ("3.12", "==3.12", True),
        ("3.12", "!=3.12", True),
        ("3.12", "~=3.12.8", True),
        ("3.12", "~=3.13.0", False),
        ("3.12", ">3.12.0.5,<3.12.2", True),
        ("3.12", ">=3.12.0rc1", True),
        ("3.12", "==3.12.0rc1", None),
        ("3.12.0", "==3.12.0rc1", False),
        ("3.12", "lts", None),
        ("3", ">=3", None),
        ("3.12\nprint('run')", ">=3.11", None),
    ],
)
def test_python_pin_family_intersection(pin, requirement, expected):
    assert pins_compatible("python", pin, requirement) is expected


@pytest.mark.parametrize(
    ("pin", "requirement", "expected"),
    [
        ("22", ">=22.14.5 <23", True),
        ("22.14", ">=22.14.5 <22.15", True),
        ("22.14.0", ">=22.14.5 <22.15", False),
        ("22", ">=23", False),
        ("22", "20.x || >=22.999.999 <23", True),
        ("22", ">=22.1 <22.2 || >=22.9 <23", True),
        ("22", "22.8 - 22.9", True),
        ("22.7", "22.8 - 22.9", False),
        ("22.14", "~22.14.2", True),
        ("22.13", "~22.14.2", False),
        ("0", "^0.2.99", True),
        ("0.1", "^0.2.99", False),
        ("v22", "22.x", True),
        ("v022", "22.x", None),
        ("22", "*", True),
        ("22", ">=22.0.0-alpha", None),
        ("22", ">22.0.0-alpha <22.0.0", None),
        ("lts/*", ">=22", None),
        ("22", "^", None),
        (None, ">=22", None),
    ],
)
def test_npm_numeric_pin_family_intersection(pin, requirement, expected):
    assert pins_compatible("node", pin, requirement) is expected


def test_consistency_has_no_runtime_or_process_dependency(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A declaration comparison tried to launch a process")

    monkeypatch.setattr("subprocess.Popen", forbidden)
    assert pins_compatible("python", "3.12", ">=3.12.8,<3.13") is True
    assert pins_compatible("node", "22", ">=24") is False


def test_oversized_inputs_are_incomplete():
    assert compare("python", "3.12", ">=" + "3" * 300) is None
    assert pins_compatible("node", "22", ">=" + "3" * 300) is None
