# AI Log Analyzer 🛡️

An AI-assisted triage tool for Linux authentication logs (`/var/log/auth.log`, `/var/log/secure`).

It works the way a SOC analyst does:

1. **Detection rules (local, instant):** flag SSH brute force, logins after brute force, direct root logins, new accounts, privilege grants and risky `sudo` commands.
2. **AI triage (Claude):** reviews the log and the rule alerts, confirms or dismisses each one, finds what the rules missed, maps findings to **MITRE ATT&CK**, builds an attack timeline and writes remediation steps.
3. **Report:** writes everything to a clean Markdown incident report.

## Example

Running it on the included attack scenario (`sample_logs/auth_attack.log`) catches the full chain:

| Step | What happened | Rule |
|---|---|---|
| 1 | 12 failed SSH logins from `203.0.113.45` | `ssh-brute-force` |
| 2 | Successful password login as `admin` from the same IP | `login-after-brute-force` (critical) |
| 3 | `sudo cat /etc/shadow` | `risky-sudo` |
| 4 | Backdoor account `sysupdate` created and added to `sudo` | `new-account`, `privilege-grant` |
| 5 | Payload downloaded with `wget`, persistence via `crontab` | `risky-sudo` |

The AI step turns this into a verdict (`likely_compromise`), a timeline, ATT&CK mappings such as T1110 (Brute Force), T1136 (Create Account) and T1053 (Scheduled Task), and a containment checklist.

## Setup

Requires Python 3.10+.

```bash
git clone https://github.com/RodrickC2/ai-log-analyzer.git
cd ai-log-analyzer
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

For the AI step, sign in to the Anthropic API with `ant auth login`, or set `ANTHROPIC_API_KEY` (from the [Claude Console](https://platform.claude.com/)).

## Usage

```bash
# Rules + AI triage, printed to the terminal
python -m log_analyzer sample_logs/auth_attack.log

# Save the report
python -m log_analyzer /var/log/auth.log -o report.md

# Local rules only (no API call, no cost)
python -m log_analyzer sample_logs/auth_attack.log --no-ai
```

Sample output (`--no-ai`):

```
## Rule-Based Alerts
- 🔴 CRITICAL login-after-brute-force: Successful login as 'admin' from 203.0.113.45 after repeated failures - possible compromised account
- 🟠 HIGH ssh-brute-force: 12 failed SSH logins from 203.0.113.45 against 6 account(s)
- 🟠 HIGH risky-sudo: 'admin' ran a risky command as root: /usr/bin/cat /etc/shadow
- 🟠 HIGH privilege-grant: User 'sysupdate' added to privileged group 'sudo'
- 🟡 MEDIUM new-account: New user account created: sysupdate
```

## How it works

```
auth.log ──► rules.py (regex detections) ──► ai.py (Claude, structured JSON output) ──► cli.py (Markdown report)
```

- `log_analyzer/rules.py`: detection rules and stats; fully offline.
- `log_analyzer/ai.py`: sends the log and rule alerts to Claude (`claude-opus-5-5`) with a JSON schema, so the report is always well-formed. Logs too large to send whole are reduced to their security-relevant lines, and the report says so.
- `log_analyzer/cli.py`: command line interface and report rendering.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The tests use a fake client, so they make no API calls.

## Privacy note

With AI on, log contents are sent to the Anthropic API. Use `--no-ai` for logs you can't share. The sample logs are synthetic and use reserved documentation IP ranges (RFC 5737).

## Roadmap

- [ ] Windows Event Log (4625/4624/4720) support
- [ ] Firewall / web server log parsers
- [ ] Watch mode for live log tailing
- [ ] GeoIP enrichment for source IPs

## License

MIT
