from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from typing import Any, Dict, List

from dotenv import load_dotenv
from flask import Flask, abort, jsonify, render_template, request, send_file
from werkzeug.utils import secure_filename

from ai_detection_evaluator.ai_client import ask_ai_batch
from ai_detection_evaluator.loaders import get_mitre_info, load_mitre_db, load_openaev_logs, load_wazuh_alerts
from ai_detection_evaluator.report import merge_result, save_markdown
from ai_detection_evaluator.scoring import calculate_rule_score
from ai_detection_evaluator.utils import normalize_technique
from standards import LEVEL_BASELINES, STANDARD_CATALOG, level_profile, map_result_to_standards

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
REPORT_DIR = BASE_DIR / "reports"
DATA_DIR = BASE_DIR / "data"

load_dotenv(BASE_DIR / ".env")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "local-development-key")
app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("MAX_UPLOAD_MB", "30")) * 1024 * 1024
UPLOAD_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

ALLOWED_EXTENSIONS = {".json", ".jsonl", ".ndjson", ".log", ".txt"}


def save_upload(file_storage, prefix: str, job_dir: Path) -> Path:
    if not file_storage or not file_storage.filename:
        raise ValueError(f"Thiếu file {prefix}")
    suffix = Path(secure_filename(file_storage.filename)).suffix.lower()
    if suffix not in ALLOWED_EXTENSIONS:
        raise ValueError(f"File {prefix} phải là JSON/JSONL/NDJSON/TXT/LOG")
    target = job_dir / f"{prefix}{suffix}"
    file_storage.save(target)
    return target


def default_ai_result() -> Dict[str, Any]:
    return {
        "ai_score": 0,
        "ai_detected": False,
        "confidence": 0,
        "evidence": [],
        "missing_telemetry": [],
        "recommendations": [],
        "explanation": "Chế độ rule-based; AI chưa được bật.",
        "_ai_unavailable": True,
    }


def build_summary(results: List[Dict[str, Any]], level: int) -> Dict[str, Any]:
    total = len(results)
    detected = sum(1 for row in results if row.get("detected"))
    avg = round(sum(int(row.get("score", 0)) for row in results) / total, 1) if total else 0
    required_rows = [r for r in results if r.get("compliance", {}).get("required_by_level_baseline")]
    required_detected = sum(1 for r in required_rows if r.get("detected"))
    coverage = round(required_detected * 100 / len(required_rows), 1) if required_rows else 0
    return {
        "total": total,
        "detected": detected,
        "missed": total - detected,
        "average_score": avg,
        "detection_rate": round(detected * 100 / total, 1) if total else 0,
        "level": level_profile(level),
        "baseline_techniques_in_test": len(required_rows),
        "baseline_detected": required_detected,
        "baseline_coverage": coverage,
    }


@app.get("/")
def index():
    return render_template("index.html", levels=LEVEL_BASELINES, standards=STANDARD_CATALOG)


@app.post("/api/evaluate")
def evaluate():
    job_id = uuid.uuid4().hex[:12]
    job_dir = UPLOAD_DIR / job_id
    job_dir.mkdir(parents=True, exist_ok=True)

    try:
        openaev_path = save_upload(request.files.get("openaev_log"), "openaev", job_dir)
        wazuh_path = save_upload(request.files.get("wazuh_log"), "wazuh", job_dir)
        level = max(1, min(5, int(request.form.get("security_level", "2"))))
        use_ai = request.form.get("use_ai") == "true"
        model = request.form.get("model") or os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

        mitre_db = load_mitre_db(str(DATA_DIR / "mitre.json"))
        openaev_logs = load_openaev_logs(str(openaev_path))
        wazuh_alerts = load_wazuh_alerts(str(wazuh_path))
        if not openaev_logs:
            raise ValueError("OpenAEV log không có bản ghi hợp lệ")
        if not wazuh_alerts:
            raise ValueError("Wazuh log không có cảnh báo hợp lệ")

        rule_results: Dict[str, Dict[str, Any]] = {}
        for item in openaev_logs:
            technique = normalize_technique(item.get("technique"))
            if technique:
                rule_results[technique] = calculate_rule_score(item, wazuh_alerts, mitre_db)

        ai_results = ask_ai_batch(openaev_logs, rule_results, model) if use_ai else {}
        results: List[Dict[str, Any]] = []
        for item in openaev_logs:
            technique = normalize_technique(item.get("technique"))
            row = merge_result(
                item,
                get_mitre_info(technique, mitre_db),
                rule_results.get(technique, {}),
                ai_results.get(technique, default_ai_result()),
            )
            row["compliance"] = map_result_to_standards(row, level)
            results.append(row)

        payload = {
            "job_id": job_id,
            "summary": build_summary(results, level),
            "results": results,
        }
        json_path = REPORT_DIR / f"{job_id}.json"
        md_path = REPORT_DIR / f"{job_id}.md"
        json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        save_markdown(results, str(md_path))
        return jsonify(payload)
    except (ValueError, json.JSONDecodeError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        app.logger.exception("Evaluation failed")
        return jsonify({"error": f"Không thể xử lý: {exc}"}), 500


@app.get("/api/reports/<job_id>/<fmt>")
def download_report(job_id: str, fmt: str):
    if not job_id.isalnum():
        abort(400)
    if fmt not in {"json", "md"}:
        abort(404)
    path = REPORT_DIR / f"{job_id}.{fmt}"
    if not path.exists():
        abort(404)
    return send_file(path, as_attachment=True, download_name=f"detection_report_{job_id}.{fmt}")


@app.get("/api/sample/<kind>")
def sample(kind: str):
    mapping = {
        "openaev": DATA_DIR / "sample_openaev_log.json",
        "wazuh": DATA_DIR / "sample_wazuh_alerts.json",
    }
    path = mapping.get(kind)
    if not path:
        abort(404)
    return send_file(path, as_attachment=True, download_name=path.name)


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
