"""Explainable risk scoring.

Every check produces a Finding with a number of points and a human-readable
reason. The risk score is the capped sum of points; the verdict comes from two
configurable thresholds. A finding can also force a minimum verdict (for
example an exact match in a threat-intelligence feed).
"""
from dataclasses import dataclass, asdict, field
from typing import List, Optional

CLEAN, SUSPICIOUS, MALICIOUS = "Clean", "Suspicious", "Malicious"
_ORDER = {CLEAN: 0, SUSPICIOUS: 1, MALICIOUS: 2}


@dataclass
class Finding:
    check: str            # which engine produced it, e.g. "magic-bytes"
    reason: str           # what the analyst reads
    points: int           # contribution to the risk score (can be negative)
    severity: str = "info"  # info | low | medium | high | critical
    force_verdict: Optional[str] = None  # minimum verdict this finding implies
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def severity_for(points: int) -> str:
    if points >= 60:
        return "critical"
    if points >= 30:
        return "high"
    if points >= 15:
        return "medium"
    if points > 0:
        return "low"
    return "info"


def make(check: str, reason: str, points: int, force_verdict: Optional[str] = None, **evidence) -> Finding:
    return Finding(check=check, reason=reason, points=points,
                   severity=severity_for(points), force_verdict=force_verdict,
                   evidence=evidence)


def score(findings: List[Finding], suspicious_at: int = 30, malicious_at: int = 70) -> dict:
    raw = sum(f.points for f in findings)
    risk = max(0, min(100, raw))

    if risk >= malicious_at:
        verdict = MALICIOUS
    elif risk >= suspicious_at:
        verdict = SUSPICIOUS
    else:
        verdict = CLEAN

    # A forced verdict can only raise the outcome, never lower it.
    for f in findings:
        if f.force_verdict and _ORDER[f.force_verdict] > _ORDER[verdict]:
            verdict = f.force_verdict
            floor = malicious_at if verdict == MALICIOUS else suspicious_at
            risk = max(risk, floor)

    reasons = [f.reason for f in sorted(findings, key=lambda f: -f.points) if f.points > 0]
    return {"risk_score": risk, "raw_points": raw, "verdict": verdict, "reasons": reasons}
