"""Runtime matching and conservative consistency checks for numeric version pins.

``None`` means unsupported/indeterminate, never a successful check. Partial pins
represent release families, so Python ``3.12`` can satisfy ``>=3.12.5`` without
pretending the pin selects patch zero. Consistency does not inspect or execute tools.
"""

import itertools
import re
from collections.abc import Callable

from packaging.specifiers import SpecifierSet
from packaging.version import Version
from semantic_version import NpmSpec
from semantic_version import Version as SemVersion

NPM_TOOLS = {"node", "npm", "pnpm", "yarn", "bun"}
MAX_REQUIREMENT_LENGTH = 200


def _text(value: object) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_REQUIREMENT_LENGTH:
        raise ValueError("unsupported version declaration")
    return value.strip()


def _pin_parts(tool: str, pin: object) -> tuple[int, ...]:
    value = _text(pin)
    if tool == "python":
        pattern = r"\d+\.\d+(?:\.\d+)?"
    elif tool in NPM_TOOLS:
        value = value.removeprefix("v")
        pattern = r"\d+(?:\.\d+){0,2}"
    else:
        raise ValueError("unsupported tool")
    if not re.fullmatch(pattern, value):
        raise ValueError("unsupported numeric pin")
    if tool in NPM_TOOLS and any(
        len(part) > 1 and part.startswith("0") for part in value.split(".")
    ):
        raise ValueError("npm numeric pins cannot contain leading zeros")
    return tuple(int(part) for part in value.split("."))


def _matcher(tool: str, requirement: object) -> Callable[[str], bool]:
    value = _text(requirement)
    if tool == "python":
        # Arbitrary string equality does not identify an interpretable runtime range.
        if "===" in value:
            raise ValueError("arbitrary version equality is unsupported")
        specifiers = SpecifierSet(value)
        return lambda version: specifiers.contains(
            Version(version), prereleases=bool(specifiers.prereleases)
        )
    if tool not in NPM_TOOLS:
        raise ValueError("unsupported tool")
    # semantic-version 2.10's prerelease range expansion can admit a stable
    # version excluded by an explicit upper bound. Do not turn that into a pass.
    if not re.fullmatch(r"[0-9vVxX*.<>=~^| \t-]+", value) or re.search(r"\d-[0-9A-Za-z]", value):
        raise ValueError("npm prerelease/build ranges are unsupported")
    # npm's comparator trimming accepts e.g. Express's ">= 18", while
    # semantic-version requires ">=18". Normalize only operator-to-version
    # horizontal whitespace; keep comparator sets, ORs and hyphen ranges intact.
    value = re.sub(r"(^|[ \t]|\|\|)(>=|<=|>|<|=|~|\^)[ \t]+(?=[vV]?[0-9xX*])", r"\1\2", value)
    specifiers = NpmSpec(value.removeprefix("v"))
    return lambda version: specifiers.match(SemVersion.coerce(version.removeprefix("v")))


def compare(tool: str, version: object, requirement: object, *, pin: bool = False) -> bool | None:
    """Compare an observed runtime with PEP 440 or npm requirements.

    Numeric pins use the same family semantics as their ecosystems. Unsupported
    tools, malformed values and aliases return ``None`` for an incomplete check.
    """
    try:
        observed = _text(version)
        declaration = _text(requirement)
        if pin:
            parts = _pin_parts(tool, declaration)
            declaration = ".".join(str(part) for part in parts)
            if tool == "python":
                declaration = "==" + declaration + (".*" if len(parts) == 2 else "")
        return _matcher(tool, declaration)(observed)
    except (TypeError, ValueError):
        return None


def pins_compatible(tool: str, pin: object, requirement: object) -> bool | None:
    """Whether a numeric pin's stable release family intersects a requirement.

    Exact pins are checked directly. For partial pins and ordinary stable-release
    ranges, truth can change only at numeric constraint boundaries. Representatives
    at each boundary and its adjacent discrete values cover those regions, including
    npm's implicit caret, tilde, wildcard and hyphen bounds. PEP 440 prerelease/post
    declarations can prove compatibility with a stable witness; without one they
    remain unknown. npm prerelease/build ranges are always unsupported, because the
    range library can expand their upper bounds incorrectly.
    """
    try:
        parts = _pin_parts(tool, pin)
        declaration = _text(requirement)
        matches = _matcher(tool, declaration)
        if len(parts) == 3:
            return matches(".".join(str(part) for part in parts))

        boundaries = [
            tuple(int(part) for part in token.split("."))
            for token in re.findall(r"\d+(?:\.\d+){0,3}", declaration)
        ]

        def representatives(index: int) -> list[int]:
            values = {0, 1}
            for boundary in boundaries:
                number = boundary[index] if len(boundary) > index else 0
                values.update({max(number - 1, 0), number, number + 1})
            return sorted(values)

        minors = [parts[1]] if len(parts) >= 2 else representatives(1)
        patches = representatives(2)
        if len(minors) * len(patches) > 10000:
            return None
        for minor, patch in itertools.product(minors, patches):
            if matches(f"{parts[0]}.{minor}.{patch}"):
                return True

        # Only these stable, numeric range grammars have complete boundary coverage.
        # The ecosystem parser above still rejects malformed expressions within them.
        grammar = r"[0-9.*<>=!~, \t]+" if tool == "python" else r"[0-9vVxX*.<>=~^| \t-]+"
        return False if re.fullmatch(grammar, declaration) else None
    except (TypeError, ValueError):
        return None
