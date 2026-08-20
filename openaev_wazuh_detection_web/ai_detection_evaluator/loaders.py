from typing import Any, Dict, List, Optional

from .utils import get_path, load_json_any, normalize_technique, safe_int


def load_mitre_db(path: str) -> Dict[str, Dict[str, Any]]:
    data = load_json_any(path)
    db: Dict[str, Dict[str, Any]] = {}

    if isinstance(data, dict):
        iterator = data.items()
    elif isinstance(data, list):
        iterator = [(x.get("attack_technique") or x.get("technique") or x.get("id"), x) for x in data if isinstance(x, dict)]
    else:
        iterator = []

    for tid, item in iterator:
        tid = normalize_technique(tid or item.get("attack_technique"))
        if not tid:
            continue
        db[tid] = {
            "id": tid,
            "parent": tid.split(".")[0],
            "name": item.get("display_name") or item.get("name") or "",
            "atomic_tests": item.get("atomic_tests") or [],
            "is_subtechnique": "." in tid,
        }
    return db


def get_mitre_info(technique: str, mitre_db: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    tid = normalize_technique(technique)
    return mitre_db.get(tid) or mitre_db.get(tid.split(".")[0]) or {
        "id": tid,
        "parent": tid.split(".")[0],
        "name": "",
        "atomic_tests": [],
        "is_subtechnique": "." in tid,
    }


def extract_wazuh_mitre_ids(alert: Dict[str, Any]) -> List[str]:
    mitre = get_path(alert, "rule.mitre") or {}
    raw = mitre.get("id", []) if isinstance(mitre, dict) else mitre
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        raw = []
    return [normalize_technique(x) for x in raw if x]


def normalize_alert(raw: Dict[str, Any]) -> Dict[str, Any]:
    eventdata = get_path(raw, "data.win.eventdata", {}) or {}
    system = get_path(raw, "data.win.system", {}) or {}
    message = system.get("message") or raw.get("full_log") or ""

    command_line = (
        eventdata.get("commandLine")
        or eventdata.get("processCommandLine")
        or eventdata.get("CommandLine")
        or ""
    )

    return {
        "timestamp": raw.get("timestamp"),
        "agent": get_path(raw, "agent.name"),
        "agent_ip": get_path(raw, "agent.ip"),
        "rule_id": get_path(raw, "rule.id"),
        "rule_description": get_path(raw, "rule.description"),
        "rule_level": safe_int(get_path(raw, "rule.level"), 0),
        "rule_mitre_ids": extract_wazuh_mitre_ids(raw),
        "event_id": system.get("eventID"),
        "provider": system.get("providerName"),
        "channel": system.get("channel"),
        "computer": system.get("computer"),
        "commandLine": command_line,
        "image": eventdata.get("image") or eventdata.get("newProcessName"),
        "parentImage": eventdata.get("parentImage") or eventdata.get("parentProcessName"),
        "targetObject": eventdata.get("targetObject"),
        "details": eventdata.get("details"),
        "user": eventdata.get("user") or eventdata.get("subjectUserName"),
        "eventdata": eventdata,
        "full_log": raw.get("full_log") or message,
    }


def load_wazuh_alerts(path: str, limit: Optional[int] = None) -> List[Dict[str, Any]]:
    data = load_json_any(path)
    if isinstance(data, dict):
        data = data.get("alerts") or data.get("data") or data.get("hits", {}).get("hits") or [data]
    alerts = [normalize_alert(x.get("_source", x)) for x in data if isinstance(x, dict)]
    return alerts[-limit:] if limit else alerts


def _openaev_scenario_injects_to_logs(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Chuyển JSON export scenario của OpenAEV về cấu trúc openaev_log cũ.

    Hàm này chỉ thích nghi định dạng đầu vào; các bước infer behavior, gom evidence
    và scoring phía sau vẫn nhận đúng các trường cũ và không bị thay đổi logic.
    """
    result: List[Dict[str, Any]] = []

    for inject in data.get("scenario_injects") or []:
        if not isinstance(inject, dict) or inject.get("inject_enabled") is False:
            continue

        contract = inject.get("inject_injector_contract") or {}
        if not isinstance(contract, dict):
            contract = {}

        payload = contract.get("injector_contract_payload") or {}
        if not isinstance(payload, dict):
            payload = {}

        attack_patterns = contract.get("injector_contract_attack_patterns") or []
        if not isinstance(attack_patterns, list):
            attack_patterns = []

        # Một inject thông thường có một technique. Nếu OpenAEV xuất nhiều
        # attack pattern, tách thành nhiều item để giữ cơ chế chấm theo technique.
        valid_patterns = [x for x in attack_patterns if isinstance(x, dict)]
        if not valid_patterns:
            valid_patterns = [{}]

        command = payload.get("command_content") or inject.get("inject_title") or ""
        executor = payload.get("command_executor") or ""
        platforms = payload.get("payload_platforms") or contract.get("injector_contract_platforms") or []
        if isinstance(platforms, str):
            platforms = [platforms]

        for pattern in valid_patterns:
            technique = normalize_technique(pattern.get("attack_pattern_external_id"))
            if not technique:
                # Không tạo ground truth khi inject không có MITRE technique.
                continue

            phases = pattern.get("attack_pattern_kill_chain_phases") or []
            if not isinstance(phases, list):
                phases = []
            phase_names = [
                str(x.get("phase_shortname") or x.get("phase_name") or "").strip().lower()
                for x in phases if isinstance(x, dict)
            ]
            phase_names = [x for x in phase_names if x]
            attack_type = phase_names[0] if phase_names else ""

            mitre_parts = [
                f"technique:{technique}",
                f"executor:{executor}" if executor else "",
                "source:atomic-red-team" if payload.get("payload_collector_type") == "openaev_atomic_red_team" else "source:openaev",
            ]
            mitre_parts.extend(f"platform:{str(x).lower()}" for x in platforms if x)
            mitre_parts.extend(f"tactic:{x}" for x in phase_names)

            result.append({
                "title": inject.get("inject_title") or payload.get("payload_name") or pattern.get("attack_pattern_name") or "",
                "command": command,
                "attack_type": attack_type,
                "technique": technique,
                "mitre_raw": ", ".join(x for x in mitre_parts if x),
            })

    return result


def load_openaev_logs(path: str) -> List[Dict[str, Any]]:
    data = load_json_any(path)

    # Định dạng export scenario mới của OpenAEV.
    if isinstance(data, dict) and isinstance(data.get("scenario_injects"), list):
        return _openaev_scenario_injects_to_logs(data)

    # Giữ tương thích hoàn toàn với openaev_log dạng cũ.
    if isinstance(data, dict):
        data = data.get("logs") or data.get("items") or [data]
    return [x for x in data if isinstance(x, dict)]
