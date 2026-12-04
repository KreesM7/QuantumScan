"""Report dispatch and shared migration ordering."""
from __future__ import annotations

import json
from collections import Counter
from typing import Any

from quantumscan.models import SEVERITIES, Finding, priority

from .cbom import build_cbom
from .csv_out import to_csv
from .html import to_html
from .sarif import build_sarif


def migration(findings: list[Finding]) -> list[dict[str, Any]]:
    """Group work by remedy, ranked by the most urgent matching occurrence."""
    steps: dict[str, dict[str, Any]] = {}
    for item in sorted(findings, key=priority):
        if item.severity == "Info":
            continue
        step = steps.setdefault(item.fix, {"action": item.fix, "severity": item.severity,
                                           "path": item.path, "line": item.line, "occurrences": 0})
        step["occurrences"] += 1
    return list(steps.values())


def render(findings: list[Finding], fmt: str, *, files_scanned: int | None = None) -> str:
    ordered = sorted(findings, key=priority)
    if fmt == "csv":
        return to_csv(ordered)
    data: dict[str, Any]
    if fmt == "cbom":
        data = build_cbom(ordered)
    elif fmt == "sarif":
        data = build_sarif(ordered)
    elif fmt in {"json", "html"}:
        counts = Counter(f.severity for f in ordered)
        summary = {level: counts[level] for level in (*reversed(SEVERITIES), "Info")}
        steps = migration(ordered)
        if fmt == "html":
            return to_html(ordered, summary, steps)
        if files_scanned is not None:
            summary["files_scanned"] = files_scanned
        data = {"summary": summary, "findings": [f.to_dict() for f in ordered], "migration": steps}
    else:
        raise ValueError(f"unknown report format {fmt!r}")
    return json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
