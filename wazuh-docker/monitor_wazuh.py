import json
import time
import subprocess
from datetime import datetime, timedelta, UTC

CONTAINER = "single-node-wazuh.manager-1"
CONTAINER_LOG = "/var/ossec/logs/alerts/alerts.json"
LOCAL_LOG = "alerts.json"

# ⏱ thời gian chạy (UTC chuẩn)
start_time = datetime.now(UTC)
end_time = start_time + timedelta(minutes=30)

print(f"[+] Start time: {start_time}")
print(f"[+] End time:   {end_time}")
print("[+] Monitoring logs for 30 minutes...\n")

def copy_log():
    subprocess.run([
        "docker", "cp",
        f"{CONTAINER}:{CONTAINER_LOG}",
        LOCAL_LOG
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

seen_ids = set()

while datetime.now(UTC) < end_time:
    copy_log()

    try:
        with open(LOCAL_LOG, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    log = json.loads(line)

                    log_id = log.get("id")
                    if log_id in seen_ids:
                        continue
                    seen_ids.add(log_id)

                    ts = log.get("timestamp")
                    if not ts:
                        continue

                    log_time = datetime.fromisoformat(ts.replace("Z", "+00:00"))

                    if log_time < start_time:
                        continue

                    # 🎯 lọc File Create
                    if log.get("data", {}).get("win", {}).get("system", {}).get("eventID") == "11":

                        print("\n[!] FILE CREATED DETECTED")
                        print(f"[TIME] {ts}")

                        image = log.get("data", {}).get("win", {}).get("eventdata", {}).get("Image", "")
                        target = log.get("data", {}).get("win", {}).get("eventdata", {}).get("TargetFilename", "")

                        print(f"[PROCESS] {image}")
                        print(f"[FILE] {target}")

                except:
                    continue
    except:
        pass

    time.sleep(2)

print("\n[+] Done (15 minutes reached)")