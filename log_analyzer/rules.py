"""Fast local detection rules for Linux auth logs (no AI, no network).

These rules run first. They catch the obvious patterns (brute force, root
logins, new accounts, sudo use) and give the AI step a short, high-signal
list of events instead of thousands of raw lines.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>password|publickey) for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
INVALID_USER_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
SUDO_RE = re.compile(r"sudo:\s+(?P<user>\S+) : .*COMMAND=(?P<cmd>.+)$")
USERADD_RE = re.compile(r"useradd\[\d+\]: new user: name=(?P<user>[^,\s]+)")
USERMOD_GROUP_RE = re.compile(r"usermod\[\d+\]: add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")

BRUTE_FORCE_THRESHOLD = 5
PRIVILEGED_GROUPS = {"sudo", "wheel", "admin", "root"}
RISKY_COMMAND_HINTS = ("/etc/shadow", "/etc/passwd", "chmod 777", "curl ", "wget ", "nc ", "base64 -d", "crontab")


@dataclass
class Alert:
    severity: str  # low | medium | high | critical
    rule: str
    message: str
    evidence: list[str] = field(default_factory=list)


def run_rules(lines: list[str]) -> list[Alert]:
    """Run every rule over the log lines and return alerts, most severe first."""
    alerts: list[Alert] = []
    failed_by_ip: dict[str, list[str]] = defaultdict(list)
    users_by_ip: dict[str, set[str]] = defaultdict(set)

    for line in lines:
        if m := FAILED_RE.search(line):
            failed_by_ip[m["ip"]].append(line)
            users_by_ip[m["ip"]].add(m["user"])

    # Brute force, and brute force followed by a successful login
    for ip, fails in failed_by_ip.items():
        if len(fails) < BRUTE_FORCE_THRESHOLD:
            continue
        alerts.append(Alert(
            "high", "ssh-brute-force",
            f"{len(fails)} failed SSH logins from {ip} against {len(users_by_ip[ip])} account(s)",
            fails[:3],
        ))

    for line in lines:
        if m := ACCEPTED_RE.search(line):
            ip, user = m["ip"], m["user"]
            if len(failed_by_ip.get(ip, [])) >= BRUTE_FORCE_THRESHOLD:
                alerts.append(Alert(
                    "critical", "login-after-brute-force",
                    f"Successful login as '{user}' from {ip} after repeated failures - possible compromised account",
                    [line],
                ))
            if user == "root":
                alerts.append(Alert("high", "root-ssh-login", f"Direct root SSH login from {ip}", [line]))
        elif m := USERADD_RE.search(line):
            alerts.append(Alert("medium", "new-account", f"New user account created: {m['user']}", [line]))
        elif m := USERMOD_GROUP_RE.search(line):
            if m["group"] in PRIVILEGED_GROUPS:
                alerts.append(Alert(
                    "high", "privilege-grant",
                    f"User '{m['user']}' added to privileged group '{m['group']}'",
                    [line],
                ))
        elif m := SUDO_RE.search(line):
            cmd = m["cmd"].strip()
            if any(hint in cmd for hint in RISKY_COMMAND_HINTS):
                alerts.append(Alert("high", "risky-sudo", f"'{m['user']}' ran a risky command as root: {cmd}", [line]))

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    alerts.sort(key=lambda a: order[a.severity])
    return alerts


def stats(lines: list[str]) -> dict[str, object]:
    """Quick counts that go into the report header."""
    failed = Counter(m["ip"] for line in lines if (m := FAILED_RE.search(line)))
    accepted = sum(1 for line in lines if ACCEPTED_RE.search(line))
    return {
        "lines": len(lines),
        "failed_logins": sum(failed.values()),
        "successful_logins": accepted,
        "top_failed_ips": failed.most_common(5),
    }
