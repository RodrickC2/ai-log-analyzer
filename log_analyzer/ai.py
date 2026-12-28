"""AI triage step: Claude reviews the log and the rule alerts like a SOC analyst."""

from __future__ import annotations

import json

import anthropic

from .rules import Alert

MODEL = "claude-opus-5-5"
# Logs bigger than this are not sent whole; only the security-relevant lines go.
MAX_LOG_CHARS = 400_000

SYSTEM_PROMPT = """You are a Tier 2 SOC analyst reviewing Linux authentication logs for a defender.
You get the raw log (or its security-relevant lines) and alerts from simple detection rules.
Your job:
- Confirm or dismiss each rule alert, and find anything the rules missed.
- Build a short timeline of what an attacker (if any) did, in order.
- Map findings to MITRE ATT&CK technique IDs where one clearly fits.
- Give concrete containment and hardening steps a junior admin can follow.
Only report what the log supports. Quote the exact log lines you rely on as evidence.
If the log looks benign, say so plainly instead of inventing threats."""

REPORT_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["benign", "suspicious", "likely_compromise"]},
        "summary": {"type": "string"},
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
                    "title": {"type": "string"},
                    "explanation": {"type": "string"},
                    "mitre_technique": {"type": "string"},
                    "evidence": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["severity", "title", "explanation", "mitre_technique", "evidence"],
                "additionalProperties": False,
            },
        },
        "timeline": {"type": "array", "items": {"type": "string"}},
        "recommendations": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["verdict", "summary", "findings", "timeline", "recommendations"],
    "additionalProperties": False,
}


class AnalysisRefused(RuntimeError):
    """Claude declined the request (stop_reason == 'refusal')."""


def build_prompt(lines: list[str], alerts: list[Alert]) -> tuple[str, bool]:
    """Return the user prompt and whether the log had to be reduced."""
    full_log = "\n".join(lines)
    reduced = len(full_log) > MAX_LOG_CHARS
    if reduced:
        keep = {line for a in alerts for line in a.evidence}
        keywords = ("Failed", "Accepted", "Invalid user", "sudo", "useradd", "usermod", "session opened")
        relevant = [l for l in lines if l in keep or any(k in l for k in keywords)]
        log_text = "\n".join(relevant)[:MAX_LOG_CHARS]
        log_label = f"SECURITY-RELEVANT LINES ({len(relevant)} of {len(lines)} lines; full log too large)"
    else:
        log_text = full_log
        log_label = f"FULL LOG ({len(lines)} lines)"

    alert_text = "\n".join(f"- [{a.severity}] {a.rule}: {a.message}" for a in alerts) or "- none"
    prompt = f"RULE ALERTS:\n{alert_text}\n\n{log_label}:\n<log>\n{log_text}\n</log>"
    return prompt, reduced


def analyze(lines: list[str], alerts: list[Alert], client: anthropic.Anthropic | None = None) -> dict:
    """Send the log to Claude and return the structured report as a dict."""
    client = client or anthropic.Anthropic()
    prompt, reduced = build_prompt(lines, alerts)

    with client.beta.messages.stream(
        model=MODEL,
        max_tokens=32000,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": prompt}],
        output_config={"effort": "high", "format": {"type": "json_schema", "schema": REPORT_SCHEMA}},
        # If a safety classifier declines, retry on a fallback model automatically.
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
    ) as stream:
        response = stream.get_final_message()

    if response.stop_reason == "refusal":
        raise AnalysisRefused("Claude declined to analyze this log.")
    if response.stop_reason == "max_tokens":
        raise RuntimeError("The report was cut off (max_tokens). Try a smaller log.")

    text = next(b.text for b in response.content if b.type == "text")
    report = json.loads(text)
    report["log_reduced"] = reduced
    return report
