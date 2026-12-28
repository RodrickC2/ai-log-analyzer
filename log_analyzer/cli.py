"""Command line entry point: python -m log_analyzer <logfile> [--no-ai] [-o report.md]"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from .rules import Alert, run_rules, stats

NO_CREDS = ("No Anthropic credentials found. Run `ant auth login` or set ANTHROPIC_API_KEY, "
            "or use --no-ai to run only the local rules.")
ICONS = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}


def render_report(path: str, lines: list[str], alerts: list[Alert], ai_report: dict | None) -> str:
    s = stats(lines)
    out = [
        f"# Log Analysis Report: `{Path(path).name}`",
        f"_Generated {datetime.now():%Y-%m-%d %H:%M}_",
        "",
        "## Overview",
        f"- Lines analyzed: **{s['lines']}**",
        f"- Failed logins: **{s['failed_logins']}**",
        f"- Successful logins: **{s['successful_logins']}**",
    ]
    if s["top_failed_ips"]:
        out.append("- Top failing IPs: " + ", ".join(f"`{ip}` ({n})" for ip, n in s["top_failed_ips"]))

    if ai_report:
        out += ["", f"## AI Verdict: **{ai_report['verdict'].replace('_', ' ').upper()}**", "", ai_report["summary"]]
        if ai_report.get("log_reduced"):
            out += ["", "> Note: the log was too large to send whole, so only security-relevant lines were analyzed."]
        out += ["", "## Findings"]
        for f in ai_report["findings"] or []:
            out += [
                "",
                f"### {ICONS.get(f['severity'], '')} [{f['severity'].upper()}] {f['title']}",
                f"**MITRE ATT&CK:** {f['mitre_technique']}",
                "",
                f["explanation"],
                "",
                "```",
                *f["evidence"],
                "```",
            ]
        if not ai_report["findings"]:
            out.append("\nNo findings.")
        if ai_report["timeline"]:
            out += ["", "## Attack Timeline", *[f"{i}. {t}" for i, t in enumerate(ai_report["timeline"], 1)]]
        if ai_report["recommendations"]:
            out += ["", "## Recommendations", *[f"- [ ] {r}" for r in ai_report["recommendations"]]]

    out += ["", "## Rule-Based Alerts"]
    if not alerts:
        out.append("No rule alerts.")
    for a in alerts:
        out.append(f"- {ICONS[a.severity]} **{a.severity.upper()}** `{a.rule}`: {a.message}")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="log_analyzer",
        description="Analyze Linux auth logs with detection rules plus Claude AI triage.",
    )
    parser.add_argument("logfile", help="path to an auth.log / secure log file")
    parser.add_argument("--no-ai", action="store_true", help="run only the local rules (no API call)")
    parser.add_argument("-o", "--output", help="write the Markdown report to this file")
    args = parser.parse_args(argv)

    try:
        lines = Path(args.logfile).read_text(errors="replace").splitlines()
    except OSError as e:
        print(f"Could not read {args.logfile}: {e}", file=sys.stderr)
        return 1

    alerts = run_rules(lines)
    ai_report = None
    if not args.no_ai:
        import anthropic

        from .ai import AnalysisRefused, analyze

        print("Asking Claude to triage the log...", file=sys.stderr)
        try:
            ai_report = analyze(lines, alerts)
        except AnalysisRefused as e:
            print(f"{e} Showing rule results only.", file=sys.stderr)
        except anthropic.AuthenticationError:
            print(NO_CREDS, file=sys.stderr)
            return 1
        except TypeError as e:
            # Raised by the SDK before any request when no credentials are configured.
            if "authentication" not in str(e):
                raise
            print(NO_CREDS, file=sys.stderr)
            return 1
        except anthropic.APIConnectionError:
            print("Could not reach the Anthropic API. Check your connection, or use --no-ai.", file=sys.stderr)
            return 1
        except anthropic.APIStatusError as e:
            print(f"Anthropic API error ({e.status_code}): {e.message}", file=sys.stderr)
            return 1

    report = render_report(args.logfile, lines, alerts, ai_report)
    if args.output:
        Path(args.output).write_text(report)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(report)
    return 0
