from typing import Any, Dict, List, Set

from .behavior import infer_openaev_behavior, infer_wazuh_behavior, same_mitre_or_parent
from .utils import normalize_technique

# Process kiểu shell rất dễ gây nhiễu. Chỉ dùng các process này khi có thêm keyword/behavior/target.
GENERIC_PROCESSES = {"cmd.exe", "conhost.exe"}


def _as_set(value: Any) -> Set[str]:
    if value is None:
        return set()
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return set()
    return {str(x).lower().strip() for x in value if str(x or "").strip()}


def _same_family_values(expected_technique: str, observed_ids: Set[str]) -> Set[str]:
    result: Set[str] = set()
    for observed in observed_ids:
        if same_mitre_or_parent(expected_technique, observed):
            result.add(normalize_technique(observed))
    return result


def _extract_rule_matches(wazuh_behavior: Dict[str, Any]) -> Dict[str, Set[str]]:
    """
    Gộp toàn bộ matched_mitre/process/keyword/target từ các behavior rule đã match với alert.
    """
    matched_mitre: Set[str] = set()
    matched_processes: Set[str] = set()
    matched_keywords: Set[str] = set()
    matched_targets: Set[str] = set()
    matched_event_ids: Set[str] = set()

    for rule in wazuh_behavior.get("matched_rules", []) or []:
        matched_mitre.update(normalize_technique(x) for x in rule.get("matched_mitre", []) if x)
        matched_processes.update(str(x).lower().strip() for x in rule.get("matched_processes", []) if x)
        matched_keywords.update(str(x).lower().strip() for x in rule.get("matched_keywords", []) if x)
        matched_targets.update(str(x).lower().strip() for x in rule.get("matched_targets", []) if x)
        matched_event_ids.update(str(x).strip() for x in rule.get("matched_event_ids", []) if x)

    if wazuh_behavior.get("event_id"):
        matched_event_ids.add(str(wazuh_behavior.get("event_id")))

    return {
        "mitre": matched_mitre,
        "processes": matched_processes,
        "keywords": matched_keywords,
        "targets": matched_targets,
        "event_ids": matched_event_ids,
    }


def compact_alert(
    alert: Dict[str, Any],
    wazuh_behavior: Dict[str, Any],
    overlaps: Dict[str, List[str]],
    relevant_rules: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Chỉ giữ dữ liệu cần thiết cho report/AI. Không đưa nguyên alert thô để giảm nhiễu và token.
    """
    return {
        "timestamp": alert.get("timestamp"),
        "agent": alert.get("agent"),
        "computer": alert.get("computer"),
        "rule_id": alert.get("rule_id"),
        "rule_description": alert.get("rule_description"),
        "rule_level": alert.get("rule_level"),
        "event_id": wazuh_behavior.get("event_id"),
        "provider": alert.get("provider"),
        "process": wazuh_behavior.get("process"),
        "parent_process": wazuh_behavior.get("parent_process"),
        "target": wazuh_behavior.get("target"),
        "commandLine": alert.get("commandLine"),
        "image": alert.get("image"),
        "parentImage": alert.get("parentImage"),
        "targetObject": alert.get("targetObject"),
        "details": alert.get("details"),
        "user": alert.get("user"),
        # Chỉ ghi các behavior thật sự overlap với OpenAEV, không ghi toàn bộ behavior mà alert có thể match nhiễu.
        "observed_behaviors": overlaps.get("behaviors", []),
        "artifacts": wazuh_behavior.get("artifacts", []),
        "overlap": overlaps,
        "matched_rules": relevant_rules[:5],
    }


# def build_evidence_for_item(
#     openaev_item: Dict[str, Any],
#     wazuh_alerts: List[Dict[str, Any]],
#     mitre_db: Dict[str, Dict[str, Any]],
#     max_evidence: int = 8,
# ) -> Dict[str, Any]:
#     """
#     OpenAEV = ground truth / expected behavior.
#     Wazuh = observed evidence.

#     Hàm này gom các alert Wazuh có liên quan đến 1 technique OpenAEV thành một summary duy nhất.
#     AI chỉ nên đọc summary này, không đọc toàn bộ alerts.json.
#     """
#     technique = normalize_technique(openaev_item.get("technique"))
#     expected = infer_openaev_behavior(openaev_item, mitre_db)

#     expected_behaviors = _as_set(expected.get("behaviors"))
#     expected_processes = _as_set(expected.get("expected_processes"))
#     expected_keywords = _as_set(expected.get("expected_keywords"))
#     expected_targets = _as_set(expected.get("expected_targets"))

#     observed_behaviors: Set[str] = set()
#     observed_processes: Set[str] = set()
#     observed_keywords: Set[str] = set()
#     observed_targets: Set[str] = set()
#     observed_mitre: Set[str] = set()
#     observed_event_ids: Set[str] = set()

#     matched_alerts: List[Dict[str, Any]] = []

#     for alert in wazuh_alerts:
#         wazuh_behavior = infer_wazuh_behavior(alert)
#         rule_matches = _extract_rule_matches(wazuh_behavior)

#         alert_behaviors = _as_set(wazuh_behavior.get("behaviors"))
#         alert_artifacts = _as_set(wazuh_behavior.get("artifacts"))
#         alert_mitre = rule_matches["mitre"] | _as_set(alert.get("rule_mitre_ids"))
#         alert_processes = rule_matches["processes"] | alert_artifacts
#         alert_keywords = rule_matches["keywords"]
#         alert_targets = rule_matches["targets"]
#         alert_event_ids = rule_matches["event_ids"]

#         behavior_overlap = expected_behaviors & alert_behaviors
#         mitre_overlap = _same_family_values(technique, alert_mitre)
#         process_overlap = expected_processes & alert_processes
#         keyword_overlap = expected_keywords & alert_keywords
#         target_overlap = expected_targets & alert_targets

#         non_generic_process_overlap = {p for p in process_overlap if p not in GENERIC_PROCESSES}
#         has_strong_signal = bool(
#             behavior_overlap
#             or mitre_overlap
#             or target_overlap
#         )
#         # Không cho keyword/process chung match một mình.
#         is_relevant =has_strong_signal and bool(
#             mitre_overlap
#             or behavior_overlap
#             or target_overlap
#             or non_generic_process_overlap
#             or (process_overlap and keyword_overlap)
#             # keyword chỉ hỗ trợ, không quyết định
#             or (len(keyword_overlap) >= 3 and behavior_overlap)
#         )
#         if not is_relevant:
#             continue


#         overlaps = {
#             "behaviors": sorted(behavior_overlap),
#             "mitre": sorted(mitre_overlap),
#             "processes": sorted(process_overlap),
#             "keywords": sorted(keyword_overlap),
#             "targets": sorted(target_overlap),
#             "event_ids": sorted(alert_event_ids),
#         }

#         relevant_rules: List[Dict[str, Any]] = []
#         for rule in wazuh_behavior.get("matched_rules", []) or []:
#             rid = str(rule.get("behavior_id") or "")
#             rule_mitre = {normalize_technique(x) for x in rule.get("matched_mitre", []) if x}
#             rule_processes = {str(x).lower().strip() for x in rule.get("matched_processes", []) if x}
#             rule_keywords = {str(x).lower().strip() for x in rule.get("matched_keywords", []) if x}
#             rule_targets = {str(x).lower().strip() for x in rule.get("matched_targets", []) if x}
#             if (
#                 rid in behavior_overlap
#                 or _same_family_values(technique, rule_mitre)
#                 or (rule_processes & non_generic_process_overlap)
#                 or (rule_keywords & keyword_overlap)
#                 or (rule_targets & target_overlap)
#             ):
#                 relevant_rules.append(rule)

#         # Chỉ tổng hợp phần đã overlap với OpenAEV để report không phình và không gây hiểu nhầm.
#         observed_behaviors.update(behavior_overlap)
#         # Process shell cha như cmd.exe có thể xuất hiện ở rất nhiều technique, nên chỉ tổng hợp process đặc trưng.
#         if non_generic_process_overlap:
#             observed_processes.update(non_generic_process_overlap)
#         observed_keywords.update(keyword_overlap)
#         observed_targets.update(target_overlap)
#         observed_mitre.update(mitre_overlap)
#         observed_event_ids.update(alert_event_ids)

#         matched_alerts.append(compact_alert(alert, wazuh_behavior, overlaps, relevant_rules))

#     def alert_strength(row: Dict[str, Any]) -> int:
#         overlap = row.get("overlap", {}) or {}
#         return (
#             len(overlap.get("mitre", [])) * 40
#             + len(overlap.get("behaviors", [])) * 30
#             + len(overlap.get("processes", [])) * 15
#             + len(overlap.get("targets", [])) * 15
#             + min(len(overlap.get("keywords", [])) * 5, 20)
#             + min(int(row.get("rule_level") or 0), 10)
#         )

#     matched_alerts = sorted(matched_alerts, key=alert_strength, reverse=True)

#     return {
#         "technique": technique,
#         "title": openaev_item.get("title"),
#         "command": openaev_item.get("command"),
#         "attack_type": openaev_item.get("attack_type"),
#         "expected": {
#             "behaviors": sorted(expected_behaviors),
#             "processes": sorted(expected_processes),
#             "keywords": sorted(expected_keywords)[:50],
#             "targets": sorted(expected_targets),
#             "matched_rules": expected.get("matched_rules", [])[:10],
#         },
#         "observed": {
#             "matched_alert_count": len(matched_alerts),
#             "behaviors": sorted(observed_behaviors),
#             "mitre": sorted(observed_mitre),
#             "processes": sorted(observed_processes),
#             "keywords": sorted(observed_keywords)[:50],
#             "targets": sorted(observed_targets),
#             "event_ids": sorted(observed_event_ids),
#         },
#         "evidence": matched_alerts[:max_evidence],
#     }


from typing import Any, Dict, List, Set


def build_evidence_for_item(
    openaev_item: Dict[str, Any],
    wazuh_alerts: List[Dict[str, Any]],
    mitre_db: Dict[str, Dict[str, Any]],
    max_evidence: int = 8,
) -> Dict[str, Any]:

    technique = normalize_technique(openaev_item.get("technique"))
    expected = infer_openaev_behavior(openaev_item, mitre_db)

    # ===== EXPECTED =====
    expected_behaviors = _as_set(expected.get("behaviors"))
    expected_processes = _as_set(expected.get("expected_processes"))
    expected_keywords = _as_set(expected.get("expected_keywords"))
    expected_targets = _as_set(expected.get("expected_targets"))

    # ===== OBSERVED (OVERLAP ONLY - dùng cho explain) =====
    observed_behaviors: Set[str] = set()
    observed_processes: Set[str] = set()
    observed_keywords: Set[str] = set()
    observed_targets: Set[str] = set()
    observed_mitre: Set[str] = set()
    observed_event_ids: Set[str] = set()

    # ===== OBSERVED FULL (KHÔNG FILTER - dùng cho scoring) =====
    observed_full_processes: Set[str] = set()
    observed_full_keywords: Set[str] = set()
    observed_full_targets: Set[str] = set()

    matched_alerts: List[Dict[str, Any]] = []

    for alert in wazuh_alerts:
        wazuh_behavior = infer_wazuh_behavior(alert)
        rule_matches = _extract_rule_matches(wazuh_behavior)

        alert_behaviors = _as_set(wazuh_behavior.get("behaviors"))
        alert_artifacts = _as_set(wazuh_behavior.get("artifacts"))

        alert_mitre = rule_matches["mitre"] | _as_set(alert.get("rule_mitre_ids"))
        alert_processes = rule_matches["processes"] | alert_artifacts
        alert_keywords = rule_matches["keywords"]
        alert_targets = rule_matches["targets"]
        alert_event_ids = rule_matches["event_ids"]

        # ===== OVERLAP =====
        behavior_overlap = expected_behaviors & alert_behaviors
        mitre_overlap = _same_family_values(technique, alert_mitre)
        process_overlap = expected_processes & alert_processes
        keyword_overlap = expected_keywords & alert_keywords
        target_overlap = expected_targets & alert_targets

        # ===== RELAX FILTER (KHÔNG bóp dữ liệu quá sớm) =====
        is_relevant = bool(
            behavior_overlap
            or mitre_overlap
            or process_overlap
            or target_overlap
            or keyword_overlap
        )

        if not is_relevant:
            continue

        overlaps = {
            "behaviors": sorted(behavior_overlap),
            "mitre": sorted(mitre_overlap),
            "processes": sorted(process_overlap),
            "keywords": sorted(keyword_overlap),
            "targets": sorted(target_overlap),
            "event_ids": sorted(alert_event_ids),
        }

        # ===== RULE FILTER (giữ logic cũ nhưng nới nhẹ) =====
        relevant_rules: List[Dict[str, Any]] = []
        for rule in wazuh_behavior.get("matched_rules", []) or []:
            rid = str(rule.get("behavior_id") or "")

            rule_mitre = {normalize_technique(x) for x in rule.get("matched_mitre", []) if x}
            rule_processes = {str(x).lower().strip() for x in rule.get("matched_processes", []) if x}
            rule_keywords = {str(x).lower().strip() for x in rule.get("matched_keywords", []) if x}
            rule_targets = {str(x).lower().strip() for x in rule.get("matched_targets", []) if x}

            if (
                rid in behavior_overlap
                or _same_family_values(technique, rule_mitre)
                or (rule_processes & alert_processes)
                or (rule_keywords & alert_keywords)
                or (rule_targets & alert_targets)
            ):
                relevant_rules.append(rule)

        # ===== UPDATE OVERLAP (EXPLAIN) =====
        observed_behaviors.update(behavior_overlap)
        observed_processes.update(process_overlap)
        observed_keywords.update(keyword_overlap)
        observed_targets.update(target_overlap)
        observed_mitre.update(mitre_overlap)
        observed_event_ids.update(alert_event_ids)

        # ===== UPDATE FULL (SCORING) =====
        observed_full_processes.update(alert_processes)
        observed_full_keywords.update(alert_keywords)
        observed_full_targets.update(alert_targets)

        matched_alerts.append(
            compact_alert(alert, wazuh_behavior, overlaps, relevant_rules)
        )

    # ===== ALERT RANKING (GIỮ NHƯNG ĐỪNG OVERFIT) =====
    def alert_strength(row: Dict[str, Any]) -> int:
        overlap = row.get("overlap", {}) or {}
        return (
            len(overlap.get("mitre", [])) * 30
            + len(overlap.get("behaviors", [])) * 25
            + len(overlap.get("processes", [])) * 15
            + len(overlap.get("targets", [])) * 15
            + min(len(overlap.get("keywords", [])) * 5, 15)
            + min(int(row.get("rule_level") or 0), 10)
        )

    matched_alerts = sorted(matched_alerts, key=alert_strength, reverse=True)

    return {
        "technique": technique,
        "title": openaev_item.get("title"),
        "command": openaev_item.get("command"),
        "attack_type": openaev_item.get("attack_type"),

        # ===== EXPECTED =====
        "expected": {
            "behaviors": sorted(expected_behaviors),
            "processes": sorted(expected_processes),
            "keywords": sorted(expected_keywords)[:50],
            "targets": sorted(expected_targets),
            "matched_rules": expected.get("matched_rules", [])[:10],
        },

        # ===== OBSERVED (OVERLAP - explain) =====
        "observed": {
            "matched_alert_count": len(matched_alerts),
            "behaviors": sorted(observed_behaviors),
            "mitre": sorted(observed_mitre),
            "processes": sorted(observed_processes),
            "keywords": sorted(observed_keywords)[:50],
            "targets": sorted(observed_targets),
            "event_ids": sorted(observed_event_ids),
        },

        # ===== OBSERVED FULL (CHO SCORING) =====
        "observed_full": {
            "processes": sorted(observed_full_processes),
            "keywords": sorted(observed_full_keywords)[:100],
            "targets": sorted(observed_full_targets),
        },

        "evidence": matched_alerts[:max_evidence],
    }