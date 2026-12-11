#!/usr/bin/env python3
"""Read Cowrie and mini-pot JSON-lines logs and print statistics.
"""
import json
import sys
from collections import Counter
from pathlib import Path


def find_log_files(args):
    """Folder -> every cowrie.json* file in it. File -> itself."""
    files = []
    for arg in args:
        p = Path(arg)
        if p.is_dir():
            files.extend(sorted(p.glob("cowrie.json*")))
        elif p.is_file():
            files.append(p)
        else:
            print(f"Warning: {arg} is not a file or folder", file=sys.stderr)
    return files


def iter_events(files, skipped):
    """Yield one dict per valid JSON line. Count bad lines in the Counter `skipped`."""
    for f in files:
        with open(f, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    skipped["empty"] += 1
                    continue
                try:
                    event = json.loads(stripped)
                except json.JSONDecodeError:
                    skipped["bad_json"] += 1
                    continue
                if not isinstance(event, dict):
                    skipped["not_object"] += 1
                    continue
                yield event


def main():
    if len(sys.argv) < 2:
        print("usage: python analysis/parse_logs.py <folder-or-file> [...]")
        sys.exit(1)

    files = find_log_files(sys.argv[1:])
    if not files:
        print("error: no log files found", file=sys.stderr)
        sys.exit(1)

    skipped = Counter()
    by_eventid = Counter()
    total = 0

    for event in iter_events(files, skipped):
        total += 1
        eventid = str(event.get("eventid") or "(missing)")
        by_eventid[eventid] += 1

    print(f"Files read: {len(files)}")
    print(f"Total events: {total}")
    print(f"Skipped lines: {sum(skipped.values())}")
    for reason, count in sorted(skipped.items()):
        print(f"  {reason}: {count}")
    print("Event counts:")
    for eventid, count in sorted(by_eventid.items()):
        print(f"{count:>5} {eventid}")


if __name__ == "__main__":
    main()