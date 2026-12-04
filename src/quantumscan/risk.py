"""Policy for migration priority. The numerical score stays separately auditable."""

from dataclasses import dataclass, replace

from .models import SEVERITIES, Finding


@dataclass(frozen=True, slots=True)
class RiskContext:
    sensitivity: int = 3
    exposure: int = 3
    data_lifetime_years: int = 0

    def __post_init__(self) -> None:
        for name in ("sensitivity", "exposure"):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= 5:
                raise ValueError(f"{name} must be an integer from 1 to 5")
        if type(self.data_lifetime_years) is not int or self.data_lifetime_years < 0:
            raise ValueError("data_lifetime_years must be a nonnegative integer")


def assess(finding: Finding, context: RiskContext) -> Finding:
    weight = finding.algorithm_risk
    if not 0 <= weight <= 5:
        raise ValueError(f"invalid algorithm risk for {finding.rule_id}")
    if weight == 0:
        return replace(finding, score=0, severity="Info")
    score = weight * context.sensitivity * context.exposure
    rank = sum(score >= threshold for threshold in (12, 30, 60))
    if (finding.quantum_risk.casefold() == "shor"
            and finding.category in {"key-exchange", "encryption"}
            and context.data_lifetime_years >= 10):
        rank = min(rank + 1, 3)
    if finding.algorithm.upper() in {"MD5", "DES", "RC4", "ARC4"}:
        rank = 3
    return replace(finding, score=score, severity=SEVERITIES[rank])
