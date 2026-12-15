import sys
from collections import Counter

import matplotlib.pyplot as plt

from detect import detect, load_failures


def plot_per_minute(failures, alerts, out_path):
    per_minute = Counter()
    for event in failures:
        minute = event["timestamp"][:16].replace("T", " ")
        per_minute[minute] += 1

    minutes = sorted(per_minute)
    counts = [per_minute[m] for m in minutes]

    alert_minutes = {ts.strftime("%Y-%m-%d %H:%M") for ts, _ in alerts}
    colours = ["tab:red" if m in alert_minutes else "tab:blue" for m in minutes]

    fig, ax = plt.subplots(figsize=(10, 5))
    ax.bar(minutes, counts, color=colours)
    ax.set_title("Failed logins per active minute (red = alert)")
    ax.set_xlabel("Minute (UTC)")
    ax.set_ylabel("Failed logins")
    ax.tick_params(axis="x", rotation=45)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)

def safe(value):
    """Stop attacker-supplied text from breaking the Markdown table."""
    return str(value).replace("|", "\\|").replace("\n", " ")


def write_credentials(failures, out_path, top=10):
    pairs = Counter()
    for event in failures:
        pairs[(str(event.get("username")), str(event.get("password")))] += 1

    lines = ["| Username | Password | Attempts |", "|---|---|---|"]
    for (user, password), count in pairs.most_common(top):
        lines.append(f"| {safe(user)} | {safe(password)} | {count} |")

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

def main():
    failures = load_failures(sys.argv[1:])
    if not failures:
        sys.exit("No failed logins found")
    out_path = "docs/failed_logins_per_minute.png"
    plot_per_minute(failures, detect(failures), out_path)
    print(f"Saved {out_path}")
    write_credentials(failures, "docs/top_credentials.md")
    print("Saved docs/top_credentials.md")

if __name__ == "__main__":
    main()