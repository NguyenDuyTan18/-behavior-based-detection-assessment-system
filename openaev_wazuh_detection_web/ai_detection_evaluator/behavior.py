import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import STOPWORDS
from .loaders import get_mitre_info
from .utils import normalize_technique

# Các từ/target sinh nhiễu mạnh trong behavior_rules tạo từ Atomic/MITRE.
# Nếu không lọc, một rule có target "system" hoặc keyword "execution" sẽ match gần như mọi alert.
NOISE_KEYWORDS = {
    "system", "windows", "command", "commandline", "powershell", "cmd", "exe",
    "atomic", "red", "team", "test", "technique", "execution", "successful",
    "upon", "using", "used", "uses", "string", "local", "remote", "source",
    "executor", "platform", "description", "name", "https", "http", "www",
    "microsoft", "docs", "com", "the", "and", "for", "with", "from", "this", "that",
    "true", "false", "null", "none", "output", "expected", "result", "attackers",
}

NOISE_TARGETS = {
    "system", "security", "sam", "software", "windows", "temp", "tmp", "users",
    "local", "domain", "administrator", "admin", "user",
}

# Target chỉ đáng tin nếu là registry path, file path, biến temp cụ thể, hoặc object đủ đặc trưng.
TARGET_HINTS = ("\\", "/", ":", "%", "$env", "hklm", "hkcu", "ntds.dit", ".dmp", ".dll", ".exe")


def tokenize(text: str) -> List[str]:
    text = str(text or "").lower()
    text = re.sub(r"#\{[^}]+\}", " ", text)
    words = re.findall(r"[a-z0-9_.:\\/-]{3,}", text)
    cleaned: List[str] = []
    for w in words:
        base = re.sub(r"[^a-z0-9]+", " ", w).split()
        for b in base:
            if len(b) >= 3 and b not in STOPWORDS and b not in NOISE_KEYWORDS:
                cleaned.append(b)
    return list(dict.fromkeys(cleaned))


def atomic_commands_for(technique: str, mitre_db: Dict[str, Dict[str, Any]]) -> List[str]:
    info = get_mitre_info(technique, mitre_db)
    commands: List[str] = []
    for test in info.get("atomic_tests", []):
        if not isinstance(test, dict):
            continue
        executor = test.get("executor") or {}
        if not isinstance(executor, dict):
            executor = {}
        for key in ("command", "cleanup_command", "steps"):
            value = executor.get(key) or test.get(key)
            if isinstance(value, str) and value.strip():
                commands.append(value.strip())
    return commands


def basename_lower(path_value: Any) -> str:
    text = str(path_value or "").replace("\\", "/").lower()
    return text.rsplit("/", 1)[-1]


def contains_any(text: str, patterns: List[str]) -> bool:
    t = str(text or "").lower()
    return any(str(p or "").lower() in t for p in patterns if p)


def normalize_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    result: List[str] = []
    for item in value:
        item = str(item or "").strip()
        if item:
            result.append(item)
    return list(dict.fromkeys(result))


def same_mitre_or_parent(left: str, right: str) -> bool:
    left = normalize_technique(left)
    right = normalize_technique(right)
    if not left or not right:
        return False
    if left == right:
        return True
    # Chỉ cho parent/sub-technique cùng họ, ví dụ T1016 <-> T1016.001.
    return left.split(".")[0] == right.split(".")[0]


def is_strong_keyword(value: str) -> bool:
    k = str(value or "").lower().strip()
    if not k:
        return False
    if k in STOPWORDS or k in NOISE_KEYWORDS:
        return False
    if len(k) < 4:
        return False
    # Phrase/lệnh cụ thể thường đáng tin hơn từ đơn.
    if " " in k or "\\" in k or "/" in k or ".exe" in k or "-" in k:
        return True
    # Từ đơn vẫn được giữ nếu đủ đặc trưng.
    return k in {
        "ipconfig", "netsh", "route", "arp", "nbtstat", "systeminfo", "hostname",
        "tasklist", "whoami", "qwinsta", "mimikatz", "procdump", "lsass",
        "minidump", "rundll32", "comsvcs", "reg", "schtasks", "wmic",
        "encodedcommand", "invoke-expression", "iex", "powershell", "pwsh",
    }


def is_strong_target(value: str) -> bool:
    t = str(value or "").lower().strip()
    if not t or t in NOISE_TARGETS:
        return False
    if len(t) < 6:
        return False
    return any(h in t for h in TARGET_HINTS)


def normalize_behavior_rule(rule: Dict[str, Any]) -> Dict[str, Any]:
    keywords = [str(x or "").lower().strip() for x in normalize_list(rule.get("keywords"))]
    targets = [str(x or "").lower().strip() for x in normalize_list(rule.get("targets"))]
    return {
        "behavior_id": str(rule.get("behavior_id") or "").strip(),
        "behavior_name": str(rule.get("behavior_name") or "").strip(),
        "mitre_techniques": [normalize_technique(x) for x in normalize_list(rule.get("mitre_techniques"))],
        "event_ids": [str(x).strip() for x in normalize_list(rule.get("event_ids"))],
        "processes": [basename_lower(x) for x in normalize_list(rule.get("processes")) if basename_lower(x)],
        "keywords": [k for k in keywords if is_strong_keyword(k)],
        "targets": [t for t in targets if is_strong_target(t)],
    }


def load_behavior_rules(path: str = "behavior_rules.json") -> List[Dict[str, Any]]:
    p = Path(path)
    if not p.exists():
        return []
    data = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
    if isinstance(data, dict):
        data = data.get("rules") or data.get("behaviors") or []
    if not isinstance(data, list):
        return []
    rules: List[Dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        rule = normalize_behavior_rule(item)
        if rule["behavior_id"]:
            rules.append(rule)
    return rules


_BEHAVIOR_RULE_CACHE: Optional[List[Dict[str, Any]]] = None


def get_default_behavior_rules() -> List[Dict[str, Any]]:
    global _BEHAVIOR_RULE_CACHE
    if _BEHAVIOR_RULE_CACHE is not None:
        return _BEHAVIOR_RULE_CACHE
    candidates = [
        os.getenv("BEHAVIOR_RULES", ""),
        "behavior_rules.json",
        "data/behavior_rules.json",
        str(Path(__file__).resolve().parent / "behavior_rules.json"),
    ]
    for candidate in candidates:
        if not candidate:
            continue
        rules = load_behavior_rules(candidate)
        if rules:
            _BEHAVIOR_RULE_CACHE = rules
            return rules
    _BEHAVIOR_RULE_CACHE = []
    return _BEHAVIOR_RULE_CACHE


def get_rule_mitre_ids(alert: Dict[str, Any]) -> List[str]:
    raw = alert.get("rule_mitre_ids")
    if raw is None:
        rule = alert.get("rule") or {}
        mitre = rule.get("mitre") if isinstance(rule, dict) else {}
        if isinstance(mitre, dict):
            raw = mitre.get("id") or mitre.get("technique") or []
        else:
            raw = []
    return [normalize_technique(x) for x in normalize_list(raw)]


def build_openaev_text(openaev_item: Dict[str, Any], mitre_db: Dict[str, Dict[str, Any]]) -> str:
    technique = normalize_technique(openaev_item.get("technique"))
    atomic_cmds = atomic_commands_for(technique, mitre_db)
    parts = [
        openaev_item.get("title", ""),
        openaev_item.get("command", ""),
        openaev_item.get("attack_type", ""),
        openaev_item.get("mitre_raw", ""),
        "\n".join(atomic_cmds),
    ]
    return "\n".join(str(x or "") for x in parts).lower()


def build_alert_text(alert: Dict[str, Any]) -> str:
    # Không dump toàn bộ eventdata nếu không cần, vì rất dễ làm prompt/report phình to.
    parts = [
        alert.get("commandLine"),
        alert.get("image"),
        alert.get("parentImage"),
        alert.get("targetObject"),
        alert.get("details"),
        alert.get("rule_description"),
        alert.get("full_log"),
    ]
    return "\n".join(str(x or "") for x in parts).lower()


def match_rule_to_openaev(
    openaev_item: Dict[str, Any],
    rule: Dict[str, Any],
    mitre_db: Dict[str, Dict[str, Any]],
) -> Tuple[bool, Dict[str, Any]]:
    """
    OpenAEV là ground truth.

    Chống nhiễu:
    - MITRE exact/parent là bằng chứng mạnh nhất.
    - Nếu không có MITRE thì mới fallback sang process/keyword/target.
    - Target không bao giờ được match một mình, vì target kiểu "system" gây nhiễu rất nặng.
    """
    technique = normalize_technique(openaev_item.get("technique"))
    text = build_openaev_text(openaev_item, mitre_db)

    matched_mitre = [tid for tid in rule["mitre_techniques"] if same_mitre_or_parent(technique, tid)]
    matched_processes = [p for p in rule["processes"] if p and p in text]
    matched_keywords = [k for k in rule["keywords"] if k and k in text]
    matched_targets = [t for t in rule["targets"] if t and t in text]

    if matched_mitre:
        matched = True
    else:
        # Fallback chỉ dùng khi rule không có MITRE hoặc OpenAEV thiếu technique.
        matched = bool(
            (not rule["mitre_techniques"] or not technique)
            and (
                matched_processes
                or len(matched_keywords) >= 2
                or (matched_keywords and matched_targets)
            )
        )

    detail = {
        "behavior_id": rule["behavior_id"],
        "behavior_name": rule["behavior_name"],
        "matched_mitre": matched_mitre,
        "matched_processes": matched_processes[:10],
        "matched_keywords": matched_keywords[:10],
        "matched_targets": matched_targets[:10],
    }
    return matched, detail


def match_rule_to_wazuh(alert: Dict[str, Any], rule: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
    """
    Wazuh là observed evidence.

    Chống nhiễu:
    - Không cho keyword chung match một mình.
    - Không cho target chung match một mình.
    - Ưu tiên MITRE, process exact, event_id + process, event_id + keyword đặc trưng.
    """
    event_id = str(alert.get("event_id") or "")
    image = basename_lower(alert.get("image"))
    parent = basename_lower(alert.get("parentImage"))
    target = str(alert.get("targetObject") or "").lower()
    cmd = str(alert.get("commandLine") or "").lower()
    text = build_alert_text(alert)
    wazuh_mitre_ids = get_rule_mitre_ids(alert)

    matched_event_ids = [eid for eid in rule["event_ids"] if eid and eid == event_id]

    matched_processes = []
    for p in rule["processes"]:
        if not p:
            continue
        if p == image or p == parent or p in cmd:
            matched_processes.append(p)
    matched_processes = list(dict.fromkeys(matched_processes))

    matched_targets = [t for t in rule["targets"] if t and (t in target or t in cmd)]

    matched_mitre: List[str] = []
    for expected_tid in rule["mitre_techniques"]:
        for observed_tid in wazuh_mitre_ids:
            if same_mitre_or_parent(expected_tid, observed_tid):
                matched_mitre.append(observed_tid)
    matched_mitre = list(dict.fromkeys(matched_mitre))

    matched_keywords = [k for k in rule["keywords"] if k and k in text]

    has_event = bool(matched_event_ids)
    has_process = bool(matched_processes)
    has_target = bool(matched_targets)
    has_keyword = bool(matched_keywords)
    has_mitre = bool(matched_mitre)

    if rule["behavior_id"] == "process_execution":
        # Đây là behavior nền, chỉ dùng để ghi nhận, không nên làm mọi technique đều khớp cao.
        matched = has_event and bool(image)
    else:
        matched = bool(
            has_mitre
            or (has_event and has_process)
            or (has_event and has_target)
            or (has_process and has_keyword)
            or (has_event and has_keyword and len(matched_keywords) >= 2)
        )

    detail = {
        "behavior_id": rule["behavior_id"],
        "behavior_name": rule["behavior_name"],
        "matched_event_ids": matched_event_ids,
        "matched_processes": matched_processes[:10],
        "matched_keywords": matched_keywords[:10],
        "matched_targets": matched_targets[:10],
        "matched_mitre": matched_mitre,
    }
    return matched, detail


def infer_openaev_behavior(
    openaev_item: Dict[str, Any],
    mitre_db: Dict[str, Dict[str, Any]],
    behavior_rules: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    if behavior_rules is None:
        behavior_rules = get_default_behavior_rules()

    technique = normalize_technique(openaev_item.get("technique"))
    text = build_openaev_text(openaev_item, mitre_db)

    behaviors: Set[str] = set()
    expected_processes: Set[str] = set()
    expected_targets: Set[str] = set()
    expected_keywords: Set[str] = set(tokenize(text))
    matched_rules: List[Dict[str, Any]] = []

    for raw_rule in behavior_rules:
        rule = normalize_behavior_rule(raw_rule)
        matched, detail = match_rule_to_openaev(openaev_item, rule, mitre_db)
        if not matched:
            continue
        behaviors.add(rule["behavior_id"])
        expected_processes.update(rule["processes"])
        expected_targets.update(rule["targets"])
        expected_keywords.update(rule["keywords"])
        matched_rules.append(detail)

    return {
        "technique": technique,
        "behaviors": sorted(behaviors),
        "expected_processes": sorted(expected_processes),
        "expected_targets": sorted(expected_targets),
        "expected_keywords": sorted(expected_keywords)[:80],
        "matched_rules": matched_rules[:10],
    }


def infer_wazuh_behavior(
    alert: Dict[str, Any],
    behavior_rules: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    if behavior_rules is None:
        behavior_rules = get_default_behavior_rules()

    event_id = str(alert.get("event_id") or "")
    image = basename_lower(alert.get("image"))
    parent = basename_lower(alert.get("parentImage"))
    target = str(alert.get("targetObject") or "").lower()

    behaviors: Set[str] = set()
    artifacts: Set[str] = set()
    matched_rules: List[Dict[str, Any]] = []

    if image:
        artifacts.add(image)
    if parent:
        artifacts.add(parent)

    for raw_rule in behavior_rules:
        rule = normalize_behavior_rule(raw_rule)
        matched, detail = match_rule_to_wazuh(alert, rule)
        if not matched:
            continue
        behaviors.add(rule["behavior_id"])
        artifacts.update(detail.get("matched_processes") or [])
        matched_rules.append(detail)

    return {
        "behaviors": sorted(behaviors),
        "process": image,
        "parent_process": parent,
        "target": target,
        "event_id": event_id,
        "artifacts": sorted(artifacts),
        "matched_rules": matched_rules[:10],
    }
