import json
import threading
from datetime import datetime, timezone

LOG_PATH = "honeypot.json"
_lock = threading.Lock()


def now_utc():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def log_event(eventid, **fields):
    event = {"timestamp": now_utc(), "eventid": eventid, **fields}
    line = json.dumps(event)
    with _lock:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")