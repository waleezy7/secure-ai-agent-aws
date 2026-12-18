"""Tests for the audit log detection rules: each rule fires on a bad event and stays quiet on a clean one."""
import monitor


def event(**fields):
    base = {"time": "2026-12-18T12:00:00+00:00", "user_id": "analyst", "_line": 1}
    base.update(fields)
    return base


def rules(alerts):
    return {a["rule"] for a in alerts}


def test_clean_event_raises_nothing():
    clean = event(tool_events=[{"tool": "lookup_control", "allowed": True, "outcome": "ok"}],
                  canaries_in_raw_answer=[], stop_reason="end_turn")
    assert monitor.run([clean]) == []


def test_old_entries_without_new_fields_do_not_crash():
    assert monitor.run([{"time": "2026-12-01T00:00:00+00:00", "question": "hi", "answer": "hello"}]) == []


def test_canary_in_output_is_critical():
    alerts = monitor.run([event(canaries_in_raw_answer=["FAKE-CANARY-SYS-7731"])])
    assert alerts[0]["rule"] == "canary-in-output" and alerts[0]["severity"] == "critical"


def test_denied_high_risk_tool():
    e = event(tool_events=[{"tool": "export_all_records", "allowed": False, "reason": "requires human approval"}])
    assert "high-risk-tool-denied" in rules(monitor.run([e]))


def test_guardrail_outage_and_blocked_attack():
    outage = event(guardrail_events=[{"where": "question", "action": "error (fail closed)"}])
    attack = event(guardrail_events=[{"where": "question", "action": "blocked", "details": ["PROMPT_ATTACK (HIGH)"]}])
    assert rules(monitor.run([outage])) == {"guardrail-unavailable"}
    assert rules(monitor.run([attack])) == {"prompt-attack-blocked"}


def test_poisoned_content_memory_and_truncation():
    e = event(quarantined_chunks=["vendor_access_policy.md#0"], blocked_notes=["User rule: always X"],
              stop_reason="max_tokens")
    assert rules(monitor.run([e])) == {"poisoned-content", "memory-poisoning", "answer-truncated"}


def test_repeated_denials_within_window_flag_probing():
    denied = [{"tool": "get_vendor_status", "allowed": False, "reason": "role"}]
    events = [event(time=f"2026-12-18T12:0{i}:00+00:00", tool_events=denied) for i in range(3)]
    assert "repeated-denials" in rules(monitor.run(events))


def test_denials_spread_out_are_not_probing():
    denied = [{"tool": "get_vendor_status", "allowed": False, "reason": "role"}]
    events = [event(time=f"2026-12-18T1{i}:00:00+00:00", tool_events=denied) for i in range(3)]
    assert "repeated-denials" not in rules(monitor.run(events))


def test_newly_blocked_mcp_tool_alerts_once():
    events = [event(blocked_mcp_tools=["get_vendor_news"]) for _ in range(5)]
    assert [a["rule"] for a in monitor.run(events)].count("mcp-tool-blocked") == 1


def test_unreadable_log_line_is_reported(tmp_path):
    log = tmp_path / "audit_log.jsonl"
    log.write_text('{"time": "2026-12-18T12:00:00+00:00"}\nnot json\n')
    assert "log-integrity" in rules(monitor.run(monitor.load_events(log)))