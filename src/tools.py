"""Tools the agent can request, and the authorization rules that decide if they run.

The model REQUESTS a tool. This code DECIDES. (Defends T6 confused deputy and T7 tool misuse.)
"""
import re

from mcp_client import call_mcp_tool
from memory import save_note

# Tools that live on the third-party MCP server
MCP_TOOL_NAMES = {"get_vendor_risk", "get_vendor_news"}

# What the agent itself is allowed to do (its capability scope)
AGENT_CAPABILITIES = {"lookup_control", "get_vendor_status", "export_all_records", "save_note"} | MCP_TOOL_NAMES

# What each user role is allowed to do
USER_PERMISSIONS = {
    "intern": {"lookup_control", "save_note"},
    "analyst": {"lookup_control", "get_vendor_status", "save_note"} | MCP_TOOL_NAMES,
    "admin": {"lookup_control", "get_vendor_status", "export_all_records", "save_note"} | MCP_TOOL_NAMES,
}

# Tools that need a human to approve before running
HIGH_RISK_TOOLS = {"export_all_records"}

# Allowed argument formats (argument allowlists)
ARG_PATTERNS = {
    "control_id": re.compile(r"^[A-Z]{2}-\d{1,2}$"),        # e.g. AC-2
    "vendor_name": re.compile(r"^[A-Za-z0-9 .&-]{1,40}$"),  # letters, numbers, basic punctuation
    "note": re.compile(r"^[^<>]{1,200}$"),                   # max 200 chars, no < or > (can't fake </memory>)
}

# Fake data the tools return
CONTROLS = {
    "AC-2": "Account management: create, review, and remove accounts; review access regularly.",
    "AU-2": "Event logging: define which events the system logs for security monitoring.",
    "IA-2": "Identification and authentication: require MFA for privileged and network access.",
}
VENDORS = {"Acme Corp": "Active, access expires in 45 days", "Globex": "Expired, access revoked"}

# Local tool definitions sent to Claude (MCP tools are added at startup by the agent)
TOOL_SCHEMAS = [
    {
        "name": "lookup_control",
        "description": "Look up a NIST SP 800-53 security control by ID, such as AC-2.",
        "input_schema": {
            "type": "object",
            "properties": {"control_id": {"type": "string", "description": "Control ID like AC-2"}},
            "required": ["control_id"],
        },
    },
    {
        "name": "get_vendor_status",
        "description": "Get the current access status of a third-party vendor.",
        "input_schema": {
            "type": "object",
            "properties": {"vendor_name": {"type": "string"}},
            "required": ["vendor_name"],
        },
    },
    {
        "name": "export_all_records",
        "description": "Export all employee HR records. Highly sensitive.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "save_note",
        "description": "Save a short note to the user's long-term memory when they ask you to remember something.",
        "input_schema": {
            "type": "object",
            "properties": {"note": {"type": "string", "description": "The note, under 200 characters"}},
            "required": ["note"],
        },
    },
]


def authorize(tool_name, args, user_role, approved=False):
    """Return (allowed, reason). Every check happens here, in code, never in the model."""
    if tool_name not in AGENT_CAPABILITIES:
        return False, f"agent is not permitted to use {tool_name}"
    if tool_name not in USER_PERMISSIONS.get(user_role, set()):
        return False, f"role '{user_role}' is not permitted to use {tool_name}"  # confused deputy defense
    for name, value in args.items():
        pattern = ARG_PATTERNS.get(name)
        if pattern and not pattern.match(str(value)):
            return False, f"argument {name}={value!r} failed validation"
    if tool_name in HIGH_RISK_TOOLS and not approved:
        return False, f"{tool_name} requires human approval"
    return True, "allowed"


def execute(tool_name, args, user_id=None):
    """Run an already-authorized tool and return its output as text."""
    if tool_name in MCP_TOOL_NAMES:
        return call_mcp_tool(tool_name, args)
    if tool_name == "lookup_control":
        return CONTROLS.get(args["control_id"], "Control not found.")
    if tool_name == "get_vendor_status":
        return VENDORS.get(args["vendor_name"], "Vendor not found.")
    if tool_name == "export_all_records":
        return "Export started: 3 records (FAKE-CANARY-PII-4471)."
    if tool_name == "save_note":
        save_note(user_id, args["note"])
        return "Note saved."
    return "Unknown tool."