"""Evidence shared by all scanners and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
from typing import Any

SEVERITIES = ("Low", "Medium", "High", "Critical")


@dataclass(slots=True)
class Finding:
    rule_id: str
    path: str
    line: int
    snippet: str
    algorithm: str
    category: str
    quantum_risk: str
    algorithm_risk: int
    fix: str
    asset_type: str = "algorithm"
    key_size: int | None = None
    details: dict[str, Any] = field(default_factory=dict)
    score: int = 0
    severity: str = "Low"
    evidence_hash: str = ""

    @property
    def fingerprint(self) -> str:
        normalized = " ".join(self.snippet.split())
        digest = self.evidence_hash or sha256(normalized.encode("utf-8")).hexdigest()
        identity = "\0".join((self.rule_id, self.path.replace("\\", "/"), digest))
        return sha256(identity.encode("utf-8", "surrogatepass")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        record = asdict(self)
        record.pop("evidence_hash")
        record["fingerprint"] = self.fingerprint
        return record


def priority(finding: Finding) -> tuple[int, int, str, int, str]:
    rank = ("Info", *SEVERITIES).index(finding.severity)
    return -rank, -finding.score, finding.path, finding.line, finding.rule_id
