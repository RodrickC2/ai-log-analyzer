"""Tests for the local rules, the prompt builder and the report (no API calls)."""

import json
from pathlib import Path
from types import SimpleNamespace

from log_analyzer import ai
from log_analyzer.cli import main, render_report
from log_analyzer.rules import run_rules, stats

SAMPLES = Path(__file__).parent.parent / "sample_logs"
ATTACK = (SAMPLES / "auth_attack.log").read_text().splitlines()
NORMAL = (SAMPLES / "auth_normal.log").read_text().splitlines()


def rules_hit(lines):
    return {a.rule for a in run_rules(lines)}


def test_attack_log_triggers_expected_rules():
    assert {"ssh-brute-force", "login-after-brute-force", "new-account",
            "privilege-grant", "risky-sudo"} <= rules_hit(ATTACK)


def test_most_severe_alert_comes_first():
    assert run_rules(ATTACK)[0].severity == "critical"


def test_normal_log_is_quiet():
    assert run_rules(NORMAL) == []


def test_stats_counts():
    s = stats(ATTACK)
    assert s["failed_logins"] == 12
    assert s["top_failed_ips"][0] == ("203.0.113.45", 12)


def test_prompt_contains_full_small_log():
    prompt, reduced = ai.build_prompt(ATTACK, run_rules(ATTACK))
    assert not reduced
    assert ATTACK[-1] in prompt and "ssh-brute-force" in prompt


def test_huge_log_is_reduced_not_silently_cut(monkeypatch):
    monkeypatch.setattr(ai, "MAX_LOG_CHARS", 500)
    noise = ["Dec 27 10:00:00 web01 CRON[1]: noise line"] * 200
    prompt, reduced = ai.build_prompt(noise + ATTACK, run_rules(ATTACK))
    assert reduced and "full log too large" in prompt


class FakeStream:
    def __init__(self, message):
        self.message = message
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        return False
    def get_final_message(self):
        return self.message


def fake_client(report, stop_reason="end_turn"):
    msg = SimpleNamespace(stop_reason=stop_reason,
                          content=[SimpleNamespace(type="text", text=json.dumps(report))])
    calls = {}
    def stream(**kwargs):
        calls.update(kwargs)
        return FakeStream(msg)
    client = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(stream=stream)))
    return client, calls


REPORT = {
    "verdict": "likely_compromise",
    "summary": "Brute force from 203.0.113.45 succeeded against admin.",
    "findings": [{"severity": "critical", "title": "Compromised admin account",
                  "explanation": "Login succeeded after 12 failures.",
                  "mitre_technique": "T1110.001 Password Guessing",
                  "evidence": [ATTACK[19]]}],
    "timeline": ["13:30 brute force starts", "13:31 admin login"],
    "recommendations": ["Disable password SSH logins"],
}


def test_analyze_parses_structured_report():
    client, calls = fake_client(REPORT)
    report = ai.analyze(ATTACK, run_rules(ATTACK), client=client)
    assert report["verdict"] == "likely_compromise"
    assert calls["model"] == "claude-opus-5-5"
    assert calls["output_config"]["format"]["type"] == "json_schema"


def test_analyze_raises_on_refusal():
    client, _ = fake_client(REPORT, stop_reason="refusal")
    try:
        ai.analyze(ATTACK, [], client=client)
    except ai.AnalysisRefused:
        return
    raise AssertionError("expected AnalysisRefused")


def test_render_report_with_ai():
    md = render_report("auth_attack.log", ATTACK, run_rules(ATTACK), {**REPORT, "log_reduced": False})
    assert "LIKELY COMPROMISE" in md and "T1110.001" in md and "## Rule-Based Alerts" in md


def test_cli_no_ai(tmp_path):
    out = tmp_path / "r.md"
    assert main([str(SAMPLES / "auth_attack.log"), "--no-ai", "-o", str(out)]) == 0
    assert "login-after-brute-force" in out.read_text()
