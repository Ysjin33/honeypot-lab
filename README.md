# Honeypot lab (code)

Two small honeypots written in Python, plus scripts that read their logs and Cowrie's, detect password guessing and chart it. Built as a learning project in an isolated home lab.

Full write-up (network design, Cowrie setup, results, problems met): [homelab-docs](https://github.com/Ysjin33/homelab-docs/blob/main/03-honeypot.md)

## What's here

| Path | What it does |
|---|---|
| `honeypot/ssh_pot.py` | Fake SSH server (paramiko): logs every username and password, never lets anyone in |
| `honeypot/http_pot.py` | Fake router login page: logs requests and form submissions |
| `honeypot/tcp_listener.py` | Warm-up TCP listener that logs the first bytes a client sends |
| `honeypot/common.py` | Writes one JSON object per line to `honeypot.json` |
| `analysis/parse_logs.py` | Counts events, sources, credentials and commands across Cowrie and honeypot logs |
| `analysis/detect.py` | Alerts on 5 or more failed logins from one address within 60 seconds |
| `analysis/report.py` | Chart of failed logins per minute and a table of top credentials, saved to `docs/` |
| `tools/make_rule_tests.py` | Makes made-up test events for the detection rule |
| `sample_logs/rule_tests.json` | Those test events (documentation addresses, no real data) |

## Run it

Needs Python 3.11 or newer. Run everything from the project root.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install paramiko matplotlib

python honeypot/ssh_pot.py 127.0.0.1 2223     # one terminal
python honeypot/http_pot.py 127.0.0.1 8080    # another terminal

python analysis/parse_logs.py honeypot.json
python analysis/detect.py honeypot.json
```

To try the detection rule without running a honeypot:

```bash
python analysis/detect.py sample_logs/rule_tests.json
```

It raises one alert, which is deliberately a false positive: a user mistyping their password six times in under a minute.

## Limits

- Guessing slower than the threshold (for example one try every 20 seconds), or from many addresses, avoids the rule.
- The HTTP honeypot does not log empty connections or malformed requests.
- The log file has no rotation or size limit.

## Safety

For lab use. Run these only on a network you own and have isolated. The logs contain passwords in plain text, so keep them out of version control (`honeypot.json` and `logs_raw/` are ignored).
