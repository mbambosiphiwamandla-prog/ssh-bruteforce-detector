"""Generate a synthetic SSH auth.log for testing. All IPs are from documentation ranges (RFC 5737)."""
import random
from datetime import datetime, timedelta

random.seed(7)
start = datetime(2026, 11, 1, 0, 0, 0)
lines = []
users = ["root", "admin", "test", "ubuntu", "oracle", "pi"]
normal_ips = ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
attackers = ["198.51.100.23", "198.51.100.77", "203.0.113.5"]

def fmt(t, msg, pid):
    return f"{t.strftime('%b %d %H:%M:%S')} server sshd[{pid}]: {msg}"

# normal activity
for i in range(40):
    t = start + timedelta(minutes=random.randint(0, 1400))
    ip = random.choice(normal_ips)
    if random.random() < 0.1:
        lines.append((t, fmt(t, f"Failed password for alice from {ip} port {random.randint(30000,60000)} ssh2", 1000 + i)))
    lines.append((t, fmt(t, f"Accepted password for alice from {ip} port {random.randint(30000,60000)} ssh2", 1000 + i)))

# brute force bursts
for n, ip in enumerate(attackers):
    t0 = start + timedelta(hours=3 + n * 6)
    for i in range(random.randint(25, 60)):
        t = t0 + timedelta(seconds=i * random.randint(2, 6))
        u = random.choice(users)
        valid = "" if u in ("root", "admin") else "invalid user "
        lines.append((t, fmt(t, f"Failed password for {valid}{u} from {ip} port {random.randint(30000,60000)} ssh2", 2000 + n)))

# one attacker eventually succeeds
t = t0 + timedelta(minutes=5)
lines.append((t, fmt(t, f"Accepted password for root from {attackers[-1]} port 41022 ssh2", 2999)))

lines.sort(key=lambda x: x[0])
with open("data/sample_auth.log", "w") as f:
    f.write("\n".join(l for _, l in lines) + "\n")
print(f"wrote {len(lines)} lines")
