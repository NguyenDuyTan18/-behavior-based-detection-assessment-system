import argparse
import json
from pathlib import Path

try:
    from dotenv import load_dotenv
except Exception:
    load_dotenv = None

from .ai_client import ask_ai_batch
from .config import DEFAULT_MITRE_FILE, DEFAULT_OPENAEV_LOG, DEFAULT_OUTPUT_JSON, DEFAULT_OUTPUT_MD, DEFAULT_WAZUH_LOG
from .loaders import get_mitre_info, load_mitre_db, load_openaev_logs, load_wazuh_alerts
from .report import merge_result, save_markdown
from .scoring import calculate_rule_score
from .utils import normalize_technique


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate OpenAEV ground truth against Wazuh alerts without time-window matching.")
    parser.add_argument("--openaev", default=DEFAULT_OPENAEV_LOG)
    parser.add_argument("--wazuh", default=DEFAULT_WAZUH_LOG)
    parser.add_argument("--mitre", default=DEFAULT_MITRE_FILE)
    parser.add_argument("--out-json", default=DEFAULT_OUTPUT_JSON)
    parser.add_argument("--out-md", default=DEFAULT_OUTPUT_MD)
    parser.add_argument("--model", default="gemini-2.5-flash")
    parser.add_argument("--no-ai", action="store_true", help="Chỉ tính rule_score, không gọi Gemini")
    parser.add_argument("--limit-alerts", type=int, default=0, help="0 = đọc toàn bộ alerts.json")
    return parser.parse_args()


def main() -> None:
    if load_dotenv:
        load_dotenv()

    args = parse_args()
    print("[+] Loading MITRE Atomic database...")
    mitre_db = load_mitre_db(args.mitre)

    print("[+] Loading OpenAEV logs...")
    openaev_logs = load_openaev_logs(args.openaev)

    print("[+] Loading Wazuh alerts...")
    wazuh_alerts = load_wazuh_alerts(args.wazuh, limit=args.limit_alerts or None)
    print(f"[+] Wazuh alerts: {len(wazuh_alerts)} alerts loaded.")

    rule_results = {}
    for item in openaev_logs:
        tech = normalize_technique(item.get("technique"))
        print(f"[+] Rule scoring: {tech} - {item.get('title')}")
        rule_results[tech] = calculate_rule_score(item, wazuh_alerts, mitre_db)

    ai_results = {} if args.no_ai else ask_ai_batch(openaev_logs, rule_results, args.model)

    results = []
    for item in openaev_logs:
        tech = normalize_technique(item.get("technique"))
        mitre_info = get_mitre_info(tech, mitre_db)
        default_ai = {
            "ai_score": 0,
            "ai_detected": False,
            "confidence": 0,
            "evidence": [],
            "missing_telemetry": ["AI không chạy hoặc không trả kết quả cho technique này."],
            "recommendations": ["Chạy lại không dùng --no-ai và kiểm tra GEMINI_API_KEY nếu cần AI score."],
            "explanation": "AI analysis unavailable.",
            "_ai_unavailable": True,
        }
        final = merge_result(item, mitre_info, rule_results.get(tech, {}), ai_results.get(tech, default_ai))
        print(f"[+] Final: {tech} rule={final['rule_score']} ai={final['ai_score']} final={final['score']}")
        results.append(final)

    Path(args.out_json).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    save_markdown(results, args.out_md)
    print(f"[+] Saved: {args.out_json}")
    print(f"[+] Saved: {args.out_md}")
