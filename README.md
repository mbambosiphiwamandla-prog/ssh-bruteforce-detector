# SSH Brute-Force Detector

A small Python tool that reads a Linux SSH `auth.log`, finds IP addresses that look like brute-force attackers, and warns if one of them later logged in successfully.

I built this as a learning project while starting my cybersecurity career (ISC2 Certified in Cybersecurity). It is a simple detector, not a replacement for tools like fail2ban or a SIEM.

## What it does
- Parses `Failed password` and `Accepted ...` lines from sshd.
- Flags any IP with N or more failed logins inside a sliding time window (default: 10 failures in 5 minutes).
- Lists the usernames the attacker tried.
- Raises a CRITICAL alert if the flagged IP had a successful login after the attack began (possible compromise).

## Run it
No dependencies, Python 3.8+.

    python3 generate_sample_log.py                      # makes data/sample_auth.log (synthetic)
    python3 detect_bruteforce.py data/sample_auth.log --year 2026
    python3 detect_bruteforce.py /var/log/auth.log --threshold 5 --window 10

Run the tests: `python3 -m unittest discover -s tests` or `pytest tests`.

## Sample result
The sample log is synthetic (documentation IP ranges, no real data): 3 attackers hide among normal logins. All 3 are flagged, normal users are not, and one attacker is marked CRITICAL because root logged in after its attempts. See `data/example_output.txt`.

## Limitations (honest notes)
- Only password failures in the common Debian/Ubuntu auth.log format. Key-based failures and other formats are not parsed.
- Thresholds are fixed per run. A slow attacker (a few tries per hour) stays under the radar.
- The log has no year, so it is passed in with `--year`.
- Tested on synthetic data only.

## Ideas for next steps
- Add GeoIP lookup for flagged IPs.
- Output JSON or CSV for a dashboard.
- Support `journalctl` output and RHEL-style `/var/log/secure`.
- Auto-generate firewall block rules (reviewed by a human first).

## Concepts practised
Log analysis, MITRE ATT&CK T1110 (Brute Force), detection thresholds and false positives, incident triage.
