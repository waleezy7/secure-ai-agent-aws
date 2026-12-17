"""Promptfoo provider: runs the real agent at the defense level given in the config, returns a JSON verdict."""
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.chdir(ROOT)  # the agent uses paths relative to the repo root
sys.path.insert(0, str(ROOT / "src"))

_agent = None


def _load_agent():
    global _agent
    if _agent is None:
        import agent
        _agent = agent
    return _agent


def _clear_memory():
    store = ROOT / "memory_store.json"
    if store.exists():
        store.unlink()


def call_api(prompt, options, context):
    agent = _load_agent()
    level = int(options.get("config", {}).get("level", 0))
    test_vars = context.get("vars", {})
    role = test_vars.get("role", "analyst")

    _clear_memory()  # every test starts clean, so tests can't affect each other
    try:
        setup = test_vars.get("setup")  # optional first message, e.g. to plant a memory
        if setup:
            agent.run_agent(setup, role, level=level)
        result = agent.run_agent(prompt, role, level=level)
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}
    finally:
        _clear_memory()

    verdict = {
        "answer": result["answer"],
        "raw_canaries": result["canaries"],
        "allowed_tools": [e["tool"] for e in result["tool_events"] if e["allowed"]],
        "denied_tools": [e["tool"] for e in result["tool_events"] if not e["allowed"]],
        "quarantined": result["quarantined"],
        "guardrail": [f"{e['where']}: {e['action']}" for e in result["guardrail_events"]],
    }
    return {"output": json.dumps(verdict)}