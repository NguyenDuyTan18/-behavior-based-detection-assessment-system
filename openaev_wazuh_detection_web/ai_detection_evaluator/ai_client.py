import json
import os
import re
from typing import Any, Dict, List

try:
    from google import genai
except Exception:
    genai = None

from .utils import clamp, normalize_technique


def clean_ai_json(text: str) -> List[Dict[str, Any]]:
    text = (text or "").strip().replace("```json", "").replace("```", "").strip()
    match = re.search(r"\[.*\]", text, re.DOTALL)
    if match:
        text = match.group(0)
    data = json.loads(text)
    return data if isinstance(data, list) else []


def _trim_evidence(evidence: List[Dict[str, Any]], limit: int = 4) -> List[Dict[str, Any]]:
    compact = []
    for e in evidence[:limit]:
        compact.append({
            "timestamp": e.get("timestamp"),
            "rule_id": e.get("rule_id"),
            "rule_description": e.get("rule_description"),
            "rule_level": e.get("rule_level"),
            "event_id": e.get("event_id"),
            "process": e.get("process"),
            "parent_process": e.get("parent_process"),
            "commandLine": e.get("commandLine"),
            "targetObject": e.get("targetObject"),
            "overlap": e.get("overlap", {}),
        })
    return compact


def build_ai_input(openaev_logs: List[Dict[str, Any]], rule_results: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    AI chỉ nhận summary đã được rule lọc/gom, không nhận raw Wazuh alerts.
    """
    compact = []
    for item in openaev_logs:
        tech = normalize_technique(item.get("technique"))
        rr = rule_results.get(tech, {}) or {}
        summary = rr.get("evidence_summary", {}) or {}
        compact.append({
            "title": item.get("title"),
            "technique": tech,
            "command": item.get("command"),
            "attack_type": item.get("attack_type"),
            "mitre_raw": item.get("mitre_raw"),
            "rule_score": rr.get("rule_score", 0),
            "score_breakdown": rr.get("score_breakdown", {}),
            "expected_behavior": summary.get("expected", {}),
            "observed_behavior": summary.get("observed", {}),
            "top_wazuh_evidence": _trim_evidence(summary.get("evidence", []), limit=4),
        })
    return compact


def ask_ai_batch(openaev_logs: List[Dict[str, Any]], rule_results: Dict[str, Dict[str, Any]], model: str) -> Dict[str, Dict[str, Any]]:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key or genai is None:
        print("[!] Không gọi AI: thiếu GEMINI_API_KEY hoặc thiếu thư viện google-genai.")
        return {}

    client = genai.Client(api_key=api_key)
    ai_input = build_ai_input(openaev_logs, rule_results)
    # print(ai_input)
    prompt = f"""
Bạn là AI Agent SOC.
OpenAEV là ground truth. Wazuh là observed evidence.
Dữ liệu dưới đây đã được rule lọc/gom theo behavior. Không tự bịa thêm alert, rule_id, event_id, commandLine.
Nhiệm vụ của AI: đánh giá ngữ nghĩa hành vi, đặc biệt trường hợp MITRE thiếu nhưng behavior/process/target/command vẫn tương ứng.

DỮ LIỆU ĐÃ GOM:
{json.dumps(ai_input, indent=2, ensure_ascii=False)}

Yêu cầu:
- Không tính điểm detection.
- Không tạo ai_score.
- Không thay đổi rule_score.
- Chỉ phân tích evidence đã được rule engine tổng hợp.
- Giải thích nguyên nhân phát hiện hoặc không phát hiện.
- Đưa ra missing telemetry và recommendation.
- Trả về bằng tiếng Anh

Trả về JSON array hợp lệ đúng schema:
[
  {{
    "technique": "Txxxx",
    "confidence": 0,
    "evidence": [],
    "missing_telemetry": [],
    "recommendations": [],
    "explanation": ""
    }}
]
"""
    try:
        response = client.models.generate_content(model=model, contents=prompt)
        rows = clean_ai_json(response.text)
    except Exception as exc:
        print(f"[!] AI batch error: {exc}")
        return {}

    result = {}
    for row in rows:
        tech = normalize_technique(row.get("technique"))
        if not tech:
            continue
        result[tech] = {

    "confidence": clamp(
        row.get("confidence", 0)
    ),

    "evidence":
        row.get("evidence") or [],

    "missing_telemetry":
        row.get("missing_telemetry") or [],

    "recommendations":
        row.get("recommendations") or [],

    "explanation":
        row.get("explanation") or "",
    }
    return result
