from __future__ import annotations

from typing import Any
from urllib.parse import quote

from quantumscan.models import Finding

LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}


def build_sarif(findings: list[Finding]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for item in findings:
        if item.severity == "Info":
            continue
        rules.setdefault(item.rule_id, {
            "id": item.rule_id, "shortDescription": {"text": f"Review {item.algorithm}"},
            "help": {"text": item.fix}, "properties": {"tags": ["security", item.category]},
        })
        path = item.path.replace("\\", "/")
        uri = quote(path, safe="/:[]" if path.startswith("tls://") else "/")
        physical: dict[str, Any] = {"artifactLocation": {"uri": uri}}
        if item.line > 0:
            physical["region"] = {"startLine": item.line}
        results.append({
            "ruleId": item.rule_id, "level": LEVEL[item.severity],
            "message": {"text": f"{item.algorithm} ({item.severity}). {item.fix}"},
            "locations": [{"physicalLocation": physical}],
            "partialFingerprints": {"quantumscanFinding/v1": item.fingerprint},
            "properties": {"severity": item.severity, "riskScore": item.score},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "QuantumScan", "rules": list(rules.values())}},
                      "results": results}]}
