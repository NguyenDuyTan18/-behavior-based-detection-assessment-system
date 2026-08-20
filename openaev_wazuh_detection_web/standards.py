from __future__ import annotations

from typing import Any, Dict, List

# Baseline nội bộ có thể chỉnh trực tiếp. Đây là lớp ánh xạ kỹ thuật cho app,
# không thay thế hoạt động đánh giá tuân thủ chính thức.
LEVEL_BASELINES: Dict[int, Dict[str, Any]] = {
    1: {
        "name": "Cấp độ 1",
        "description": "Hệ thống có phạm vi và tác động thấp",
        "control_families": ["Quản lý tài sản", "Kiểm soát truy cập cơ bản", "Ghi log cơ bản", "Sao lưu"],
        "mitre": ["T1059", "T1078", "T1082", "T1105"],
    },
    2: {
        "name": "Cấp độ 2",
        "description": "Tăng cường giám sát, xác thực và quản lý cấu hình",
        "control_families": ["Quản lý tài khoản", "Nhật ký tập trung", "Giám sát mã độc", "Quản lý bản vá", "Ứng cứu sự cố"],
        "mitre": ["T1059", "T1059.001", "T1078", "T1112", "T1105", "T1562.001", "T1547.001"],
    },
    3: {
        "name": "Cấp độ 3",
        "description": "Giám sát chuyên sâu, phân vùng và kiểm soát đặc quyền",
        "control_families": ["PAM", "Phân vùng mạng", "EDR/SIEM", "Giám sát PowerShell", "Quản lý lỗ hổng", "Diễn tập ứng cứu"],
        "mitre": ["T1003", "T1059.001", "T1021", "T1047", "T1055", "T1112", "T1547.001", "T1562.001", "T1053.005"],
    },
    4: {
        "name": "Cấp độ 4",
        "description": "Phòng thủ nhiều lớp và phát hiện hành vi nâng cao",
        "control_families": ["SOC 24/7", "Threat hunting", "Application control", "DLP", "BAS/Purple Team", "Giám sát danh tính"],
        "mitre": ["T1003", "T1055", "T1021.001", "T1021.002", "T1047", "T1218", "T1547", "T1562", "T1486", "T1490"],
    },
    5: {
        "name": "Cấp độ 5",
        "description": "Hệ thống đặc biệt quan trọng, yêu cầu khả năng chống chịu cao",
        "control_families": ["Zero Trust", "SOC nâng cao", "Threat intelligence", "Continuous validation", "Forensics readiness", "Khôi phục thảm họa"],
        "mitre": ["T1003", "T1055", "T1021", "T1218", "T1547", "T1562", "T1486", "T1490", "T1556", "T1609"],
    },
}

STANDARD_CATALOG: Dict[str, Dict[str, Any]] = {
    "VN_LEVEL": {
        "name": "Khung cấp độ ATTT Việt Nam",
        "controls": {
            "LOG": "Thu thập, lưu trữ và giám sát nhật ký",
            "IAM": "Quản lý định danh và truy cập",
            "ENDPOINT": "Bảo vệ máy trạm và máy chủ",
            "IR": "Ứng cứu sự cố",
            "CONFIG": "Quản lý cấu hình và thay đổi",
        },
    },
    "NIST_CSF_2": {
        "name": "NIST Cybersecurity Framework 2.0",
        "controls": {
            "DE.CM": "Continuous Monitoring",
            "DE.AE": "Adverse Event Analysis",
            "PR.AA": "Identity Management, Authentication and Access Control",
            "PR.PS": "Platform Security",
            "RS.AN": "Incident Analysis",
        },
    },
    "ISO_27001_2022": {
        "name": "ISO/IEC 27001:2022 Annex A",
        "controls": {
            "A.8.15": "Logging",
            "A.8.16": "Monitoring activities",
            "A.8.7": "Protection against malware",
            "A.5.24": "Incident management planning and preparation",
            "A.8.9": "Configuration management",
        },
    },
    "CIS_V8": {
        "name": "CIS Controls v8",
        "controls": {
            "C8": "Audit Log Management",
            "C10": "Malware Defenses",
            "C13": "Network Monitoring and Defense",
            "C17": "Incident Response Management",
            "C5": "Account Management",
        },
    },
}

TECHNIQUE_CONTROL_MAP: Dict[str, List[str]] = {
    "T1059": ["LOG", "ENDPOINT", "DE.CM", "DE.AE", "A.8.15", "A.8.16", "C8", "C13"],
    "T1059.001": ["LOG", "ENDPOINT", "DE.CM", "PR.PS", "A.8.15", "A.8.16", "C8", "C10"],
    "T1003": ["IAM", "ENDPOINT", "DE.AE", "PR.AA", "A.8.16", "C5", "C10"],
    "T1078": ["IAM", "LOG", "PR.AA", "DE.AE", "A.8.15", "C5", "C8"],
    "T1112": ["CONFIG", "ENDPOINT", "DE.CM", "PR.PS", "A.8.9", "C8"],
    "T1547": ["CONFIG", "ENDPOINT", "DE.CM", "PR.PS", "A.8.9", "C10"],
    "T1547.001": ["CONFIG", "ENDPOINT", "DE.CM", "PR.PS", "A.8.9", "C10"],
    "T1562": ["ENDPOINT", "IR", "DE.AE", "RS.AN", "A.8.16", "C10", "C17"],
    "T1562.001": ["ENDPOINT", "IR", "DE.AE", "RS.AN", "A.8.16", "C10", "C17"],
    "T1055": ["ENDPOINT", "LOG", "DE.CM", "DE.AE", "A.8.16", "C10", "C13"],
    "T1105": ["ENDPOINT", "LOG", "DE.CM", "PR.PS", "A.8.16", "C10", "C13"],
    "T1486": ["IR", "ENDPOINT", "DE.AE", "RS.AN", "A.5.24", "C10", "C17"],
    "T1490": ["IR", "CONFIG", "DE.AE", "RS.AN", "A.5.24", "A.8.9", "C17"],
}


def _expand_parent(technique: str) -> List[str]:
    technique = (technique or "").upper().strip()
    values = [technique]
    if "." in technique:
        values.append(technique.split(".")[0])
    return values


def map_result_to_standards(result: Dict[str, Any], level: int) -> Dict[str, Any]:
    level = max(1, min(5, int(level)))
    technique = str(result.get("technique") or "").upper()
    control_ids: List[str] = []
    for key in _expand_parent(technique):
        control_ids.extend(TECHNIQUE_CONTROL_MAP.get(key, []))
    control_ids = list(dict.fromkeys(control_ids))

    standards = []
    for standard_id, standard in STANDARD_CATALOG.items():
        matched = []
        for control_id, title in standard["controls"].items():
            if control_id in control_ids:
                matched.append({"id": control_id, "title": title})
        standards.append({"id": standard_id, "name": standard["name"], "controls": matched})

    required = technique in LEVEL_BASELINES[level]["mitre"] or technique.split(".")[0] in LEVEL_BASELINES[level]["mitre"]
    return {
        "level": level,
        "level_name": LEVEL_BASELINES[level]["name"],
        "required_by_level_baseline": required,
        "standards": standards,
    }


def level_profile(level: int) -> Dict[str, Any]:
    level = max(1, min(5, int(level)))
    return {"level": level, **LEVEL_BASELINES[level]}
