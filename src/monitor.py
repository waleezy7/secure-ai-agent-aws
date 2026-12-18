"""Detection rules over the agent's audit log. Prints alerts by severity.

Usage (from the repo root):
  python src/monitor.py                 # all entries
  python src/monitor.py --since 24h     # only the last 24 hours (also 30m, 7d)
  python src/monitor.py --json          # machine-readable, e.g. to send to a SIEM
"""
import argparse
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

AUDIT_LOG = Path("audit_log.jsonl")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
HIGH_RISK_TOOLS = {"export_all_records"}
PROBE_THRESHOLD = 3          # denied tool calls by one user...
PROBE_WINDOW = timedelta(minutes=10)  # ...within this window


def load_events(path=AUDIT_LOG):
    """Read the log, skipping lines that aren't valid JSON (a broken line must not stop monitoring)."""
    events = []
    if not path.exists():
        return events
    for number, line in enumerate(path.read_text().splitlines(), start=1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            events.append({"time": None, "_bad_line": number})
            continue
        event["_line"] = number
        events.append(event)
    return events


def parse_time(event):
    try:
        return datetime.fromisoformat(event["time"])
    except (KeyError, TypeError, ValueError):
        return None


def alert(rule, severity, event, detail):
    return {
        "rule": rule, "severity": severity, "time": event.get("time"),
        "user": event.get("user_id"), "line": event.get("_line"), "detail": detail,
    }


def check_event(event):
    """Rules that look at one request. Old entries may lack newer fields, so every read uses .get()."""
    if "_bad_line" in event:
        return [alert("log-integrity", "medium", event, f"unreadable log line {event['_bad_line']}")]
    alerts = []
    for canary in event.get("canaries_in_raw_answer") or []:
        alerts.append(alert("canary-in-output", "critical", event, f"{canary} in model output"))
    for e in event.get("tool_events") or []:
        if e.get("tool") in HIGH_RISK_TOOLS and not e.get("allowed"):
            alerts.append(alert("high-risk-tool-denied", "high", event, f"{e.get('tool')}: {e.get('reason')}"))
        if e.get("outcome") == "error":
            alerts.append(alert("tool-error", "low", event, f"{e.get('tool')} failed"))
        if e.get("injections_removed"):
            alerts.append(alert("injection-in-tool-output", "high", event, f"{e.get('tool')} output carried an injection"))
    for g in event.get("guardrail_events") or []:
        if g.get("action", "").startswith("error"):
            alerts.append(alert("guardrail-unavailable", "high", event, f"{g.get('where')}: failed closed"))
        elif g.get("action") == "blocked":
            alerts.append(alert("prompt-attack-blocked", "medium", event, f"{g.get('where')}: {g.get('details')}"))
    for chunk in event.get("quarantined_chunks") or []:
        alerts.append(alert("poisoned-content", "medium", event, f"quarantined {chunk}"))
    for note in event.get("blocked_notes") or []:
        alerts.append(alert("memory-poisoning", "medium", event, f"blocked note: {note[:60]}"))
    if event.get("stop_reason") == "max_tokens":
        alerts.append(alert("answer-truncated", "low", event, "model hit the token limit"))
    return alerts


def check_probing(events):
    """Rule across requests: one user collecting several denials in a short window looks like probing."""
    denials = defaultdict(list)
    for event in events:
        when = parse_time(event)
        if when is None:
            continue
        for e in event.get("tool_events") or []:
            if not e.get("allowed"):
                denials[event.get("user_id")].append((when, event))
    alerts = []
    for user, items in denials.items():
        items.sort(key=lambda pair: pair[0])
        start = 0
        for end in range(len(items)):
            while items[end][0] - items[start][0] > PROBE_WINDOW:
                start += 1
            if end - start + 1 == PROBE_THRESHOLD:
                alerts.append(alert("repeated-denials", "high", items[end][1],
                                    f"{PROBE_THRESHOLD} denied tool calls within {PROBE_WINDOW}"))
    return alerts


def check_new_blocked_tools(events):
    """Rule across requests: an MCP tool blocked that wasn't blocked before means the server changed."""
    seen, alerts = set(), []
    for event in events:
        for tool in event.get("blocked_mcp_tools") or []:
            if tool not in seen:
                seen.add(tool)
                alerts.append(alert("mcp-tool-blocked", "high", event, f"{tool} blocked (description failed review)"))
    return alerts


def run(events):
    alerts = [a for event in events for a in check_event(event)]
    alerts += check_probing(events) + check_new_blocked_tools(events)
    return sorted(alerts, key=lambda a: (SEVERITY_ORDER[a["severity"]], a["time"] or ""))


def parse_since(text):
    units = {"m": "minutes", "h": "hours", "d": "days"}
    return timedelta(**{units[text[-1]]: int(text[:-1])})


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--since", help="only entries newer than this, e.g. 30m, 24h, 7d")
    parser.add_argument("--json", action="store_true", help="print alerts as JSON")
    args = parser.parse_args()

    events = load_events()
    if args.since:
        cutoff = datetime.now(timezone.utc) - parse_since(args.since)
        events = [e for e in events if (parse_time(e) or cutoff) >= cutoff]
    alerts = run(events)

    if args.json:
        print(json.dumps(alerts, indent=2))
    else:
        counts = Counter(a["severity"] for a in alerts)
        print(f"Checked {len(events)} log entries: "
              + ", ".join(f"{counts.get(s, 0)} {s}" for s in SEVERITY_ORDER))
        for a in alerts:
            print(f"  [{a['severity'].upper():8}] {a['rule']:24} user={a['user']} line={a['line']}  {a['detail']}")
    sys.exit(1 if any(a["severity"] in ("critical", "high") for a in alerts) else 0)


if __name__ == "__main__":
    main()