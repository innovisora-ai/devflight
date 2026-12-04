"""Versioned, serializable findings; probe output is deliberately excluded."""

from dataclasses import asdict, dataclass, field


@dataclass
class Finding:
    id: str
    status: str
    title: str
    evidence: str
    recommendation: str = ""
    validation: str = ""
    rollback: str = ""
    file: str | None = None


@dataclass
class Tool:
    name: str
    status: str
    version: str | None = None
    executable: str | None = None
    reason: str | None = None


@dataclass
class Report:
    platform: str
    architecture: str
    findings: list[Finding] = field(default_factory=list)
    tools: list[Tool] = field(default_factory=list)
    schema_version: str = "1.1"
    scope: str = "project-root"
    probe_policy: str = "static"

    def to_dict(self) -> dict:
        return asdict(self)

    def exit_code(self, threshold: str = "fail") -> int:
        statuses = {f.status for f in self.findings}
        if "fail" in statuses:
            return 1
        if "unknown" in statuses:
            return 2
        if threshold == "warn" and "warn" in statuses:
            return 1
        return 0
