from __future__ import annotations

import csv
import io
import json

from quantumscan.models import Finding


def _cell(value: object) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def to_csv(findings: list[Finding]) -> str:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    fields = ("rule_id", "path", "line", "severity", "score", "algorithm", "category", "quantum_risk",
              "algorithm_risk", "key_size", "snippet", "fix", "fingerprint", "details")
    writer.writerow(fields)
    for item in findings:
        row = item.to_dict()
        row["details"] = json.dumps(item.details, ensure_ascii=False, sort_keys=True)
        row["fingerprint"] = item.fingerprint
        writer.writerow(_cell(row.get(field)) for field in fields)
    return buffer.getvalue()
