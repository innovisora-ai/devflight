"""Normalize a documented subset of package.json devEngines without executing tools.

Array alternatives and platform/libc declarations require additional semantics and
are reported as unknown rather than silently accepted. Raw malformed values never
enter finding IDs or evidence. npm itself validates only node/npm names; the other
known package managers below are Devflight's explicit advisory interpretation.
"""

from devflight.models import Finding
from devflight.requirements import compare

SUPPORTED_FIELDS = {"runtime", "packageManager", "os", "cpu", "libc"}
ENTRY_FIELDS = {"name", "version", "onFail"}
PACKAGE_MANAGERS = {"npm", "pnpm", "yarn", "bun"}


def _unknown(field: str, reason: str) -> Finding:
    return Finding(
        "devengines." + field,
        "unknown",
        "Incomplete devEngines coverage",
        f"package.json#devEngines{'.' + field if field in SUPPORTED_FIELDS else ''}: {reason}",
        "Review the declaration locally and use the project's documented tooling checks.",
        "Rerun Devflight after correcting or explicitly reviewing the declaration.",
        "No changes were made.",
    )


def inspect_devengines(package: dict) -> tuple[list[dict], list[Finding]]:
    """Return normalized requirements and explicit coverage/ignored findings.

    Requirements have exactly ``tool``, ``version`` (optional/None), ``source``
    (a fixed field reference), and ``on_fail`` (error/warn). No entry with an
    unknown shape, name, version syntax, or onFail policy is treated as checked.
    """
    if not isinstance(package, dict):
        return [], [_unknown("structure", "the package metadata must be an object.")]
    if "devEngines" not in package:
        return [], []
    engines = package["devEngines"]
    if not isinstance(engines, dict):
        return [], [_unknown("structure", "expected an object; array forms are unsupported.")]

    requirements = []
    findings = []
    if any(field not in SUPPORTED_FIELDS for field in engines):
        findings.append(
            _unknown("fields", "one or more field names are unsupported; names omitted.")
        )

    for field in ("runtime", "packageManager", "os", "cpu", "libc"):
        if field not in engines:
            continue
        if field in {"os", "cpu", "libc"}:
            findings.append(
                _unknown(field, "platform and libc requirements are not evaluated yet.")
            )
            continue
        entry = engines[field]
        if not isinstance(entry, dict):
            findings.append(
                _unknown(field, "expected one object; array alternatives are unsupported.")
            )
            continue
        if any(key not in ENTRY_FIELDS for key in entry):
            findings.append(
                _unknown(field, "the object contains unsupported attributes; names omitted.")
            )
            continue
        name = entry.get("name")
        allowed = {"node"} if field == "runtime" else PACKAGE_MANAGERS
        if not isinstance(name, str) or name not in allowed:
            findings.append(
                _unknown(field, "a supported exact tooling name is required; value omitted.")
            )
            continue
        policy = entry.get("onFail", "error")
        if not isinstance(policy, str) or policy not in {"error", "warn", "ignore"}:
            findings.append(
                _unknown(field, "onFail must be error, warn, or ignore; value omitted.")
            )
            continue
        version = entry.get("version")
        if "version" in entry and (
            not isinstance(version, str) or compare(name, "0.0.0", version) is None
        ):
            findings.append(
                _unknown(field, "the version range is malformed or unsupported; value omitted.")
            )
            continue
        if policy == "ignore":
            findings.append(
                Finding(
                    "devengines." + field + ".ignored",
                    "info",
                    "devEngines requirement explicitly ignored",
                    f"package.json#devEngines.{field} uses onFail=ignore. "
                    "No tooling check was added.",
                    "Confirm locally that ignoring this requirement is intentional.",
                    "Review the project's declared tooling policy.",
                    "No changes were made.",
                )
            )
            continue
        requirements.append(
            {
                "tool": name,
                "version": version.strip() if version is not None else None,
                "source": "package.json#devEngines." + field,
                "on_fail": policy,
            }
        )
    return requirements, findings
