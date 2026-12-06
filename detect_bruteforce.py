"""Detect SSH brute-force attempts in an auth.log file.

Flags any source IP with >= THRESHOLD failed logins inside a sliding WINDOW,
and reports if the same IP later logged in successfully (possible compromise).
"""
import argparse
import re
from collections import defaultdict
from datetime import datetime, timedelta

FAILED = re.compile(r"^(\w{3}\s+\d+\s[\d:]{8}) \S+ sshd\[\d+\]: Failed password for (?:invalid user )?(\S+) from (\S+) port")
ACCEPTED = re.compile(r"^(\w{3}\s+\d+\s[\d:]{8}) \S+ sshd\[\d+\]: Accepted \w+ for (\S+) from (\S+) port")


def parse_time(s, year):
    try:
        return datetime.strptime(f"{year} {s}", "%Y %b %d %H:%M:%S")
    except ValueError as exc:
        raise ValueError(f"invalid timestamp {s!r} for year {year}") from exc


def analyse(path, year, threshold, window_minutes):
    # Reject invalid ranges before they reach the rolling-window scan.
    if threshold < 1:
        raise ValueError("threshold must be at least 1")
    if window_minutes < 0:
        raise ValueError("window must be zero or greater")

    fails = defaultdict(list)      # ip -> [(time, user)]
    accepts = defaultdict(list)    # ip -> [(time, user)]
    with open(path) as f:
        for line_number, line in enumerate(f, 1):
            m = FAILED.match(line)
            events = fails if m else accepts
            if not m:
                m = ACCEPTED.match(line)
            if m:
                try:
                    event_time = parse_time(m.group(1), year)
                except ValueError as exc:
                    # Include the source location to make malformed log entries easy to find.
                    raise ValueError(f"{path}:{line_number}: {exc}") from exc
                events[m.group(3)].append((event_time, m.group(2)))

    window = timedelta(minutes=window_minutes)
    findings = []
    for ip, events in fails.items():
        events.sort()
        best, first_hit = 0, None
        j = 0
        for i, (t, _) in enumerate(events):
            while t - events[j][0] > window:
                j += 1
            count = i - j + 1
            if count > best:
                best = count
            if count >= threshold and first_hit is None:
                first_hit = t
        if first_hit:
            later_ok = [a for a in accepts.get(ip, []) if a[0] >= first_hit]
            findings.append({
                "ip": ip,
                "total_failures": len(events),
                "peak_in_window": best,
                "users_tried": sorted({u for _, u in events}),
                "first_flagged": first_hit,
                "success_after": later_ok[0] if later_ok else None,
            })
    return sorted(findings, key=lambda x: -x["total_failures"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("logfile")
    p.add_argument("--year", type=int, default=datetime.now().year, help="auth.log has no year")
    p.add_argument("--threshold", type=int, default=10, help="failures to flag (default 10)")
    p.add_argument("--window", type=int, default=5, help="window in minutes (default 5)")
    a = p.parse_args()
    # Show expected input failures as CLI errors rather than tracebacks.
    try:
        results = analyse(a.logfile, a.year, a.threshold, a.window)
    except OSError as exc:
        p.error(f"cannot read {a.logfile}: {exc}")
    except ValueError as exc:
        p.error(str(exc))
    if not results:
        print("No brute-force activity found.")
        return
    for r in results:
        print(f"[ALERT] {r['ip']}: {r['total_failures']} failures, peak {r['peak_in_window']} in {a.window} min, "
              f"first flagged {r['first_flagged']}")
        print(f"        usernames tried: {', '.join(r['users_tried'])}")
        if r["success_after"]:
            t, u = r["success_after"]
            print(f"        [CRITICAL] successful login as '{u}' at {t} after the attack began. Investigate.")


if __name__ == "__main__":
    main()
