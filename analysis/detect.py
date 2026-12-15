import sys
from collections import Counter, defaultdict, deque
from datetime import datetime

from parse_logs import find_log_files, iter_events

THRESHOLD = 5
WINDOW_SECONDS = 60

def load_failures(paths):
    """Return the failed logins we care about, oldest first."""
    failures = []
    for event in iter_events(find_log_files(paths), Counter()):
        if not str(event.get("eventid")).endswith("login.failed"):
            continue
        if not event.get("username"):
            continue
        failures.append(event)
    failures.sort(key=lambda event: str(event.get("timestamp")))
    return failures

def detect(failures):
    """Return one (time, ip) alert per burst of failed logins"""
    recent = defaultdict(deque)
    alerted = set()
    alerts = []

    for event in failures:
        ip = str(event.get("src_ip"))
        ts = datetime.fromisoformat(event["timestamp"])
        window = recent[ip]

        # 1. forget failures older than the window
        while window and (ts - window[0]).total_seconds() > WINDOW_SECONDS:
            window.popleft()
        # 2. nothing recent left, so this starts a new burst
        if not window:
            alerted.discard(ip)
        # 3. record this failure
        window.append(ts)
        # 4. alert once per burst
        if len(window) >= THRESHOLD and ip not in alerted:
            alerted.add(ip)
            alerts.append((ts, ip))

    return alerts


def main():
    failures = load_failures(sys.argv[1:])
    print(f"Failed logins loaded: {len(failures)}")
    alerts = detect(failures)
    for ts, ip in alerts:
        print(f"ALERT brute force from {ip} at {ts.isoformat()}")
    print(f"Alerts: {len(alerts)}")

if __name__ == "__main__":
    main()