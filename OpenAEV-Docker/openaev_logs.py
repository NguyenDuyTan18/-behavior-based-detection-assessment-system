import base64
import json
import subprocess
import re

CONTAINER = "xtm-pgsql-1"
DB_USER = "ChangeMe"
DB_NAME = "openaev"


# =============================
# RUN QUERY
# =============================
def run_psql_query(query):
    cmd = [
        "docker", "exec", "-i", CONTAINER,
        "psql",
        "-U", DB_USER,
        "-d", DB_NAME,
        "-A",
        "-t",
        "-q",
        "-c", query
    ]

    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode != 0:
        print("❌ Error:", result.stderr)
        return None

    return result.stdout.strip()


# =============================
# CLEAN JSON (🔥 FIX LỖI CHÍNH)
# =============================
def clean_json_line(line):
    # loại ký tự control gây lỗi JSON
    line = re.sub(r"[\x00-\x1f]", "", line)

    # fix escape sai
    line = line.replace('\\"', '"')

    return line.strip()


# =============================
# DECODE POWERSHELL
# =============================
def decode_powershell(b64):
    try:
        return base64.b64decode(b64).decode("utf-16le")
    except:
        return None


# =============================
# EXTRACT MITRE TECHNIQUE
# =============================
def extract_technique(mitre):
    if not mitre:
        return None

    for part in mitre.lower().split(","):
        if "technique:" in part:
            return part.split(":")[1].strip()

    return None


# =============================
# GET SCENARIOS
# =============================
def get_scenarios():
    query = "SELECT DISTINCT inject_scenario FROM injects;"
    output = run_psql_query(query)

    if not output:
        return []

    return [s.strip() for s in output.split("\n") if s.strip()]


# =============================
# 🔥 MAIN LOG PARSER (FIXED)
# =============================
def get_logs_by_scenario(scenario_id):
    query = f"""
    COPY (
        SELECT row_to_json(t)
        FROM (
            SELECT 
                i.inject_title,
                i.inject_content,
                (
                    SELECT string_agg(tg.tag_name, ', ')
                    FROM injector_contract_tags ict
                    JOIN tags tg ON ict.tag_id = tg.tag_id
                    WHERE ict.injector_contract_id = i.inject_injector_contract
                ) as contract_mitre
            FROM injects i
            WHERE i.inject_scenario = '{scenario_id}'
        ) t
    ) TO STDOUT;
    """

    output = run_psql_query(query)

    if not output:
        return []

    logs = []

    for raw_line in output.split("\n"):
        if not raw_line.strip():
            continue

        try:
            line = clean_json_line(raw_line)
            data = json.loads(line)

            # =========================
            # PARSE inject_content
            # =========================
            content = {}
            if data.get("inject_content"):
                try:
                    content = json.loads(data["inject_content"])
                except:
                    pass

            # =========================
            # EXTRACT FIELDS
            # =========================
            b64 = content.get("obfuscated_code")
            registry = content.get("payload")
            registry_key = content.get("target_key_value_name")

            decoded_ps = decode_powershell(b64) if b64 else None

            # =========================
            # 🎯 BUILD COMMAND (QUAN TRỌNG CHO AI)
            # =========================
            if decoded_ps:
                command = decoded_ps
                attack_type = "execution"

            elif registry:
                command = f"reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v {registry_key} /d {registry} /f"
                attack_type = "persistence"

            else:
                command = data.get("inject_title")
                attack_type = "discovery"

            logs.append({
                "title": data.get("inject_title"),
                "command": command,
                "attack_type": attack_type,
                "technique": extract_technique(data.get("contract_mitre")),
                "mitre_raw": data.get("contract_mitre"),
            })

        except Exception as e:
            print("⚠️ Parse error:", e)
            continue

    return logs


# =============================
# MAIN
# =============================
def main():
    print("🔍 Getting scenarios...")
    scenarios = get_scenarios()

    if not scenarios:
        print("❌ No scenarios found.")
        return

    print("\n📌 Scenarios:")
    for i, sc in enumerate(scenarios):
        print(f"{i+1}. {sc}")

    choice = input("\n👉 Chọn scenario (number) hoặc 'all': ")

    # =============================
    # ALL
    # =============================
    if choice.lower() == "all":
        for sc in scenarios:
            logs = get_logs_by_scenario(sc)

            filename = f"log_{sc}.json"
            with open(filename, "w", encoding="utf-8") as f:
                json.dump(logs, f, indent=2, ensure_ascii=False)

            print(f"💾 Saved {filename}")

    # =============================
    # SINGLE SCENARIO (FIX HERE)
    # =============================
    else:
        try:
            sc = scenarios[int(choice) - 1]
            logs = get_logs_by_scenario(sc)

            filename = f"log_{sc}.json"

            # 🔥 ALWAYS SAVE FILE (FIX)
            with open(filename, "w", encoding="utf-8") as f:
                json.dump(logs, f, indent=2, ensure_ascii=False)

            print(f"💾 Saved {filename}")

            # optional: still print
            print(json.dumps(logs, indent=2, ensure_ascii=False))

        except:
            print("❌ Invalid choice")


if __name__ == "__main__":
    main()
# bản 1
