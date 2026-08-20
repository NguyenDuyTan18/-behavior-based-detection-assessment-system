from typing import Any, Dict, List

from .config import RULE_DETECTED_THRESHOLD
from .evidence_builder import build_evidence_for_item
from .utils import clamp


# =========================
# BEHAVIOR SCORE
# =========================
def _behavior_score(observed, expected):
    observed = set(observed or [])
    expected = set(expected or [])

    if not expected:
        return None  # neutral (không có ground truth)

    return len(observed & expected) / len(expected)


# =========================
# ARTIFACT SCORE
# =========================
def _artifact_score(observed: Dict, expected: Dict):
    keys = ["processes", "keywords", "targets", "event_ids"]
    components = []

    for k in keys:
        exp = set(expected.get(k, []) or [])
        obs = set(observed.get(k, []) or [])

        # nếu không có expected → bỏ qua (không penalize)
        if not exp:
            continue

        # có match → 1, không → 0
        if obs & exp:
            components.append(1.0)
        else:
            components.append(0.0)

    if not components:
        return None  # neutral

    return sum(components) / len(components)


# =========================
# SEVERITY SCORE
# =========================
def _severity_score(evidence: List[Dict]):
    if not evidence:
        return 0.0

    max_level = max(int(e.get("rule_level") or 0) for e in evidence)

    if max_level <= 0:
        return 0.0
    elif max_level <= 3:
        return 0.2
    elif max_level <= 6:
        return 0.4
    elif max_level <= 9:
        return 0.6
    elif max_level <= 12:
        return 0.8
    else:
        return 1.0


# =========================
# CORE SCORING
# =========================
def _score_from_summary(summary: Dict[str, Any]) -> Dict[str, float]:
    expected = summary.get("expected", {}) or {}
    observed = summary.get("observed", {}) or {}

    # --- Behavior ---
    behavior = _behavior_score(
        observed.get("behaviors"),
        expected.get("behaviors")
    )
    behavior = behavior if behavior is not None else 1.0  # neutral nếu không có expected

    # --- Artifact ---
    artifact = _artifact_score(observed, expected)
    artifact = artifact if artifact is not None else 1.0  # neutral

    # --- Severity ---
    severity = _severity_score(summary.get("evidence", []))

    # --- Final ---
    total = (
        behavior * 0.6 +
        artifact * 0.3 +
        severity * 0.1
    )

    return {
        "behavior_score": round(behavior, 3),
        "artifact_score": round(artifact, 3),
        "severity_score": round(severity, 3),
        "total": int(clamp(total * 100))
    }


# =========================
# REASON
# =========================
def _reason(score_parts: Dict[str, float]) -> str:
    parts = []

    if score_parts["behavior_score"] > 0:
        parts.append(
            f"Behavior match ({int(score_parts['behavior_score']*100)}%)"
        )

    if score_parts["artifact_score"] > 0:
        parts.append(
            f"Artifact match ({int(score_parts['artifact_score']*100)}%)"
        )

    if score_parts["severity_score"] > 0:
        parts.append(
            f"Severity impact ({int(score_parts['severity_score']*100)}%)"
        )

    return ", ".join(parts) if parts else "Không có tín hiệu đủ mạnh."


# =========================
# MAIN API
# =========================
def calculate_rule_score(
    openaev_item: Dict[str, Any],
    wazuh_alerts: List[Dict[str, Any]],
    mitre_db: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:

    summary = build_evidence_for_item(
        openaev_item,
        wazuh_alerts,
        mitre_db,
        max_evidence=8
    )

    score_parts = _score_from_summary(summary)

    evidence = []
    for e in summary.get("evidence", []):
        overlap = e.get("overlap", {}) or {}

        evidence.append({
            "score": score_parts["total"],

            "timestamp": e.get("timestamp"),
            "agent": e.get("agent"),
            "computer": e.get("computer"),

            "rule_id": e.get("rule_id"),
            "rule_description": e.get("rule_description"),
            "rule_level": e.get("rule_level"),

            "event_id": e.get("event_id"),
            "provider": e.get("provider"),

            "match_type": "summary_match",

            "matched_mitre_ids": overlap.get("mitre", []),

            "behavior_score": score_parts["behavior_score"],
            "artifact_score": score_parts["artifact_score"],
            "severity_score": score_parts["severity_score"],

            "matched_behaviors": overlap.get("behaviors", []),
            "matched_processes": overlap.get("processes", []),
            "matched_targets": overlap.get("targets", []),
            "matched_keywords": overlap.get("keywords", []),

            "commandLine": e.get("commandLine"),
            "image": e.get("image"),
            "parentImage": e.get("parentImage"),
            "targetObject": e.get("targetObject"),
            "details": e.get("details"),
            "user": e.get("user"),

            "reason": _reason(score_parts),
        })

    return {
        "rule_score": score_parts["total"],
        "rule_detected": score_parts["total"] >= RULE_DETECTED_THRESHOLD,
        "score_breakdown": score_parts,
        "evidence_summary": summary,
        "rule_evidence": evidence[:8],
    }