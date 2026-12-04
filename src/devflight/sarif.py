"""SARIF 2.1.0 export for local findings; no source snippets or executable paths."""

import hashlib
import json
from pathlib import PurePosixPath
from urllib.parse import quote

from devflight import __version__
from devflight.models import Report


def render_sarif(report: Report) -> str:
    findings = [f for f in report.findings if f.status != "pass"]
    ids = sorted({finding.id for finding in findings})
    indexes = {identifier: index for index, identifier in enumerate(ids)}
    results = []
    for finding in findings:
        result = {
            "ruleId": finding.id,
            "ruleIndex": indexes[finding.id],
            "level": {"fail": "error", "warn": "warning", "unknown": "warning"}.get(
                finding.status, "note"
            ),
            "message": {"text": finding.title + ": " + finding.evidence},
            "properties": {"status": finding.status, "recommendation": finding.recommendation},
            "partialFingerprints": {
                "finding/v1": hashlib.sha256(
                    (finding.id + "|" + (finding.file or "")).encode()
                ).hexdigest()
            },
        }
        if finding.file:
            path = PurePosixPath(finding.file)
            if not path.is_absolute() and ".." not in path.parts and "\\" not in finding.file:
                result["locations"] = [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": quote(finding.file, safe="/")},
                            "region": {"startLine": 1},
                        }
                    }
                ]
        results.append(result)
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Devflight",
                            "version": __version__,
                            "informationUri": "https://github.com/innovisora-ai/devflight",
                            "rules": [{"id": identifier} for identifier in ids],
                        }
                    },
                    "invocations": [
                        {
                            "executionSuccessful": not any(
                                f.status == "unknown" for f in report.findings
                            )
                        }
                    ],
                    "properties": {"scope": report.scope, "probePolicy": report.probe_policy},
                    "results": results,
                }
            ],
        },
        indent=2,
        ensure_ascii=True,
    )
