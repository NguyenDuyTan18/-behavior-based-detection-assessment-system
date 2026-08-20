import json
from pathlib import Path
from typing import Any, Dict


def normalize_technique(value: Any) -> str:
    return str(value or "").strip().upper()


def safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except Exception:
        if isinstance(value, str):
            v = value.strip().lower()
            if v in {"high", "cao"}:
                return 90
            if v in {"medium", "trung bình", "trung binh"}:
                return 60
            if v in {"low", "thấp", "thap"}:
                return 30
        return default


def clamp(value: Any, low: int = 0, high: int = 100) -> int:
    return max(low, min(high, safe_int(value, low)))


def load_json_any(path: str) -> Any:
    """Đọc được cả JSON chuẩn và JSONL Wazuh alerts.json."""
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="ignore").strip()
    if not text:
        return []

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        rows = []
        for line_no, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                print(f"[!] Bỏ qua dòng JSONL lỗi {path}:{line_no}: {exc}")
        return rows


def get_path(obj: Dict[str, Any], path: str, default: Any = None) -> Any:
    cur: Any = obj
    for part in path.split("."):
        if not isinstance(cur, dict):
            return default
        cur = cur.get(part)
    return cur if cur is not None else default
