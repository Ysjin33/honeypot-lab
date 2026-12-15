import json
from datetime import datetime, timedelta, timezone

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def fail(ip, seconds):
    """Print one fake failed login, this many seconds after START."""
    ts = (START + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    print(json.dumps({"timestamp": ts, "eventid": "mypot.login.failed",
                      "src_ip": ip, "username": "test"}))


# A real user: mistypes three times, tries again 30 s later
for s in (0, 3, 6, 30, 33, 36):
    fail("192.0.2.10", s)

# A patient attacker: one guess every 20 s for 5 minutes
for n in range(15):
    fail("192.0.2.20", n * 20)