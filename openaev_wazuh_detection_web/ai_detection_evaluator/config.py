DEFAULT_OPENAEV_LOG = "openaev_log.json"
DEFAULT_WAZUH_LOG = "alerts.json"
DEFAULT_MITRE_FILE = "mitre.json"
DEFAULT_OUTPUT_JSON = "ai_report.json"
DEFAULT_OUTPUT_MD = "ai_report.md"

# Bản scoring mềm hơn: ưu tiên hành vi hơn MITRE ID.
RULE_DETECTED_THRESHOLD = 65
FINAL_DETECTED_THRESHOLD = 70

WEIGHTS = {
    "behavior": 60,   # Hành vi giống thì được điểm cao nhất
    "artifact": 30,   # commandLine/image/targetObject/keyword
    "severity": 10,   # rule.level Wazuh
}

STOPWORDS = {
    "windows", "system", "command", "commandline", "powershell", "cmd", "exe",
    "atomic", "red", "team", "test", "path", "file", "folder", "true", "false",
    "null", "none", "echo", "write", "host", "output", "select", "object",
    "source", "executor", "platform", "technique", "description", "name", "the", "and",
    "with", "from", "this", "that", "will", "must", "using", "error", "ignore",
}
