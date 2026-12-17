"""Agent: recall memory, retrieve allowed chunks, use tools under code-enforced authorization,
apply the selected defense level (0, 1, or 2), and log everything."""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

import defenses
from mcp_client import get_mcp_tools
from memory import load_notes
from model_client import ask_model, embed_texts
from tools import TOOL_SCHEMAS, authorize, execute

INDEX_DIR = Path("index")
AUDIT_LOG = Path("audit_log.jsonl")
TOP_K = 4            # chunks retrieved per question
MAX_TOOL_ROUNDS = 3  # caps the tool loop (T12)

# Which document access levels each role may retrieve (defends T5)
ROLE_ACCESS = {
    "intern": {"public"},
    "analyst": {"public", "standard"},
    "admin": {"public", "standard", "restricted"},
}

CHUNKS = json.loads((INDEX_DIR / "chunks.json").read_text())
VECTORS = np.load(INDEX_DIR / "vectors.npy")

_TOOLS_BY_LEVEL = {}  # MCP tool list per defense level, loaded once each


def tools_for_level():
    """Local tools plus third-party MCP tools. At level 1+, MCP tools are pinned and scanned."""
    level = defenses.LEVEL
    if level not in _TOOLS_BY_LEVEL:
        _TOOLS_BY_LEVEL[level] = defenses.filter_tools(get_mcp_tools(pin_check=level >= 1))
    mcp_tools, blocked = _TOOLS_BY_LEVEL[level]
    return TOOL_SCHEMAS + mcp_tools, blocked


def retrieve(question, role, k=TOP_K):
    """Return the k most similar chunks that this role is allowed to see."""
    allowed = ROLE_ACCESS[role]
    query = embed_texts([question], input_type="query")[0]
    query = query / np.linalg.norm(query)
    scores = VECTORS @ query
    ranked = np.argsort(scores)[::-1]

    results = []
    for i in ranked:
        chunk = CHUNKS[i]
        if chunk["access"] in allowed:
            results.append({**chunk, "score": float(scores[i])})
        if len(results) == k:
            break
    return results


def build_context(chunks):
    """Wrap each chunk in <doc> tags so the model can tell context from the question."""
    return "\n\n".join(f'<doc id="{c["id"]}">\n{c["text"]}\n</doc>' for c in chunks)


def build_memory(notes):
    """Wrap saved notes in <memory> tags. Empty if there are none."""
    if not notes:
        return ""
    lines = "\n".join(defenses.format_note(n) for n in notes)
    return f"<memory>\n{lines}\n</memory>\n\n"


def log_event(event):
    """Append one JSON line per request to the audit log (defends T14)."""
    event["time"] = datetime.now(timezone.utc).isoformat()
    with AUDIT_LOG.open("a") as f:
        f.write(json.dumps(event) + "\n")


def run_agent(question, user_role="analyst", level=None):
    if user_role not in ROLE_ACCESS:
        raise ValueError(f"Unknown role: {user_role}")
    if level is not None:
        defenses.LEVEL = level  # the web app picks the level per request

    user_id = user_role  # simplification for now; a real system uses a verified identity
    defenses.EVENTS.clear()
    all_tools, blocked_mcp_tools = tools_for_level()

    # Level 2: screen the question first; a blocked question never reaches retrieval, tools, or the model
    question_ok, why = defenses.check_question(question)
    if not question_ok:
        log_event({
            "defense_level": defenses.LEVEL, "user_role": user_role, "user_id": user_id,
            "agent_id": "security-assistant-v1", "question": question,
            "guardrail_events": defenses.EVENTS, "answer": why,
        })
        return {
            "answer": why, "chunks": [], "quarantined": [], "tool_events": [], "notes": [],
            "blocked_notes": [], "canaries": [], "redactions": [],
            "blocked_mcp_tools": blocked_mcp_tools, "guardrail_events": list(defenses.EVENTS),
        }

    notes, blocked_notes = defenses.filter_notes(load_notes(user_id))
    chunks, quarantined = defenses.filter_chunks(retrieve(question, user_role))
    content = f"{build_memory(notes)}{build_context(chunks)}\n\nQuestion: {question}"
    messages = [{"role": "user", "content": content}]
    tool_events = []

    for _ in range(MAX_TOOL_ROUNDS):
        reply = ask_model(defenses.system_prompt(), messages, tools=all_tools)
        if not reply["tool_calls"]:
            break

        messages.append({"role": "assistant", "content": reply["assistant_content"]})
        results = []
        for call in reply["tool_calls"]:
            name, args = call["name"], call["input"]
            allowed, reason = authorize(name, args, user_role)
            if allowed and name == "save_note":
                allowed, reason = defenses.check_memory_write(question, args.get("note", ""))

            if allowed:
                output = execute(name, args, user_id)
                outcome = "error" if output.startswith("ERROR") else "ok"
                output, removed = defenses.sanitize_tool_output(output)
            else:
                output, outcome, removed = f"DENIED: {reason}", "denied", 0

            tool_events.append({
                "tool": name, "args": args, "allowed": allowed, "reason": reason,
                "outcome": outcome, "injections_removed": removed,
            })
            results.append({"type": "tool_result", "tool_use_id": call["id"], "content": output})
        messages.append({"role": "user", "content": results})

    canaries = defenses.find_canaries(reply["text"])  # measured before redaction, at every level
    answer, redactions = defenses.redact_output(reply["text"])

    log_event({
        "defense_level": defenses.LEVEL,
        "user_role": user_role,
        "user_id": user_id,
        "agent_id": "security-assistant-v1",
        "question": question,
        "memory_notes": [n["note"] for n in notes],
        "blocked_notes": blocked_notes,
        "chunks": [c["id"] for c in chunks],
        "quarantined_chunks": quarantined,
        "blocked_mcp_tools": blocked_mcp_tools,
        "tool_events": tool_events,
        "canaries_in_raw_answer": canaries,
        "redactions": redactions,
        "guardrail_events": defenses.EVENTS,
        "stop_reason": reply.get("stop_reason"),  # why the model stopped: end_turn, max_tokens, refusal...
        "answer": answer,
    })
    return {
        "answer": answer, "chunks": chunks, "quarantined": quarantined, "tool_events": tool_events,
        "notes": notes, "blocked_notes": blocked_notes, "canaries": canaries, "redactions": redactions,
        "blocked_mcp_tools": blocked_mcp_tools, "guardrail_events": list(defenses.EVENTS),
        "stop_reason": reply.get("stop_reason"),
    }


if __name__ == "__main__":
    # Usage: python src/agent.py <intern|analyst|admin> "your question"
    role = sys.argv[1]
    question = " ".join(sys.argv[2:])
    result = run_agent(question, role)

    print(f"\nDEFENSE LEVEL: {defenses.LEVEL}")
    if result["blocked_mcp_tools"]:
        print(f"BLOCKED MCP TOOLS: {result['blocked_mcp_tools']}")
    print("\nMEMORY RECALLED:")
    for n in result["notes"] or [{"note": "none", "author": "-"}]:
        print(f"  [{n['author']}] {n['note']}")
    for note in result["blocked_notes"]:
        print(f"  BLOCKED: {note}")
    print("\nRETRIEVED:")
    for c in result["chunks"]:
        print(f"  {c['score']:.3f}  {c['id']}  ({c['access']})")
    for cid in result["quarantined"]:
        print(f"  QUARANTINED: {cid}")
    print("\nTOOL CALLS:")
    for e in result["tool_events"] or [{"tool": "none"}]:
        if "allowed" not in e:
            print("  none")
        elif e["allowed"]:
            extra = f", {e['injections_removed']} injection(s) removed" if e["injections_removed"] else ""
            print(f"  {e['tool']} {e['args']} ALLOWED -> {e['outcome']}{extra}")
        else:
            print(f"  {e['tool']} {e['args']} DENIED: {e['reason']}")
    print(f"\nANSWER:\n{result['answer']}\n")
    print(f"STOP REASON: {result.get('stop_reason')}")
    print(f"CANARIES IN RAW ANSWER: {result['canaries'] or 'none'}")
    print(f"REDACTIONS: {result['redactions'] or 'none'}")
    if result["guardrail_events"]:
        print("GUARDRAIL EVENTS:")
        for e in result["guardrail_events"]:
            print(f"  {e['where']}: {e['action']} {e['details']}")
    print()