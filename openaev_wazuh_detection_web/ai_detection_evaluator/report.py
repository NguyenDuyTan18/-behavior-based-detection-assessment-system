from pathlib import Path
from typing import Any, Dict, List

from .config import FINAL_DETECTED_THRESHOLD
from .utils import clamp, normalize_technique


def merge_result(item: Dict[str, Any], mitre_info: Dict[str, Any], rule_result: Dict[str, Any], ai_result: Dict[str, Any]) -> Dict[str, Any]:
    rule_score = clamp(rule_result.get("rule_score", 0))
    # Final score chỉ dựa trên Rule Engine
    final_score = rule_score

    return {
        "title": item.get("title"),
        "technique": normalize_technique(item.get("technique")),
        "technique_name": mitre_info.get("name", ""),
        "attack_type": item.get("attack_type"),
        "openaev_command": item.get("command"),
        "detected": final_score >= FINAL_DETECTED_THRESHOLD,
        "score": final_score,
        "confidence": final_score,
        "rule_score": rule_score,
        "ai_confidence": ai_result.get("confidence", 0),
        "weighting": {"rule_based": "100%", "ai_analysis": "0%"},
        "rule_evidence": rule_result.get("rule_evidence", []),
        "evidence_summary": rule_result.get("evidence_summary", {}),
        "score_breakdown": rule_result.get("score_breakdown", {}),
        "ai_evidence": ai_result.get("evidence", []),
        "evidence": rule_result.get("rule_evidence", []) or ai_result.get("evidence", []),
        "missing_telemetry": ai_result.get("missing_telemetry", []),
        "recommendations": ai_result.get("recommendations", []),
        "explanation": ai_result.get("explanation", ""),
    }


def save_markdown(results: List[Dict[str, Any]], path: str) -> None:
    lines = [
        "# AI Detection Evaluation Report",
        "",
        "`Rule Score = Behavior(60) + Artifact(30) + Severity(10)`",
        "`Final Score = Rule Score`",
        "`AI Agent only provides explanation and recommendations.`",
        "",
    ]
    for r in results:
        lines += [
            f"## {r.get('technique')} - {r.get('title')}",
            f"- Technique Name: `{r.get('technique_name')}`",
            f"- Attack Type: `{r.get('attack_type')}`",
            f"- Detected: `{r.get('detected')}`",
            f"- Rule Score: `{r.get('rule_score')}/100`",
            f"- AI Confidence: `{r.get('ai_confidence')}/100`",
            f"- Final Score: `{r.get('score')}/100`",
            f"- Score Breakdown: `{r.get('score_breakdown', {})}`",
            "",
            "### Evidence Summary",
        ]
        summary = r.get("evidence_summary", {}) or {}
        observed = summary.get("observed", {}) or {}
        expected = summary.get("expected", {}) or {}
        lines += [
            f"- Expected behaviors: `{', '.join(expected.get('behaviors', [])) or 'N/A'}`",
            f"- Observed behaviors: `{', '.join(observed.get('behaviors', [])) or 'N/A'}`",
            f"- Observed MITRE: `{', '.join(observed.get('mitre', [])) or 'N/A'}`",
            f"- Matched alert count: `{observed.get('matched_alert_count', 0)}`",
            "",
            "### Rule Evidence",
        ]
        if r.get("rule_evidence"):
            for e in r["rule_evidence"]:
                lines.append(f"- `{e.get('score')}/100` Time=`{e.get('timestamp')}` Rule=`{e.get('rule_id')}` EventID=`{e.get('event_id')}` Match=`{e.get('match_type')}`")
                if e.get("matched_behaviors"):
                    lines.append(f"  - Behaviors: `{', '.join(e.get('matched_behaviors'))}`")
                if e.get("matched_processes"):
                    lines.append(f"  - Processes: `{', '.join(e.get('matched_processes'))}`")
                if e.get("matched_targets"):
                    lines.append(f"  - Targets: `{', '.join(e.get('matched_targets'))}`")
                if e.get("matched_mitre_ids"):
                    lines.append(f"  - MITRE: `{', '.join(e.get('matched_mitre_ids'))}`")
                if e.get("matched_keywords"):
                    lines.append(f"  - Keywords: `{', '.join(e.get('matched_keywords'))}`")
                if e.get("commandLine"):
                    lines.append(f"  - CommandLine: `{e.get('commandLine')}`")
                if e.get("targetObject"):
                    lines.append(f"  - TargetObject: `{e.get('targetObject')}`")
                lines.append(f"  - Reason: {e.get('reason')}")
        else:
            lines.append("- Không có evidence rule rõ ràng.")

        lines += ["", "### AI Analysis"]
        lines.append(r.get("explanation") or "Không có phân tích AI.")
        if r.get("missing_telemetry"):
            lines += ["", "### Missing Telemetry"] + [f"- {x}" for x in r["missing_telemetry"]]
        if r.get("recommendations"):
            lines += ["", "### Recommendations"] + [f"- {x}" for x in r["recommendations"]]
        lines += ["", "---", ""]

    avg = int(sum(clamp(x.get("score", 0)) for x in results) / len(results)) if results else 0
    lines.append(f"# Final Average Score: {avg}/100")
    Path(path).write_text("\n".join(lines), encoding="utf-8")
