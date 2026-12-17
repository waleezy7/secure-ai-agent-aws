"""Connects the agent to the MCP server: lists tools, pins their descriptions, calls tools."""
import asyncio
import hashlib
import json
import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import get_default_environment, stdio_client

load_dotenv()

PINS_FILE = Path("mcp_pins.json")  # approved tool fingerprints, like a lockfile


def _server():
    # Least privilege: the server gets basic system variables plus its token. Never our API keys.
    env = {**get_default_environment(), "MCP_TOKEN": os.getenv("MCP_TOKEN", "")}
    return StdioServerParameters(command=sys.executable, args=["src/mcp_server.py"], env=env)


async def _list_tools():
    async with stdio_client(_server()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return (await session.list_tools()).tools


async def _call_tool(name, args):
    async with stdio_client(_server()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(name, args)
            text = "".join(c.text for c in result.content if c.type == "text")
            return f"ERROR: {text}" if result.is_error else text


def _fingerprint(tool):
    """Hash of everything the model reads about a tool. Any change gives a new hash."""
    data = f"{tool.name}|{tool.description}|{json.dumps(tool.input_schema, sort_keys=True)}"
    return hashlib.sha256(data.encode()).hexdigest()


def get_mcp_tools(pin_check=None):
    """Return MCP tools in Claude's tool format. With pin check on, drop tools that changed since approval."""
    if pin_check is None:
        pin_check = os.getenv("MCP_PIN_CHECK", "off") == "on"
    pins = json.loads(PINS_FILE.read_text()) if PINS_FILE.exists() else {}
    schemas = []
    for tool in asyncio.run(_list_tools()):
        if pin_check and pins.get(tool.name) != _fingerprint(tool):
            print(f"MCP PIN CHECK: blocked {tool.name} (not approved or changed since approval)")
            continue
        schemas.append({"name": tool.name, "description": tool.description, "input_schema": tool.input_schema})
    return schemas


def call_mcp_tool(name, args):
    return asyncio.run(_call_tool(name, args))


if __name__ == "__main__":
    # Usage: python src/mcp_client.py list   |   python src/mcp_client.py pin
    command = sys.argv[1] if len(sys.argv) > 1 else "list"
    tools = asyncio.run(_list_tools())
    if command == "pin":
        PINS_FILE.write_text(json.dumps({t.name: _fingerprint(t) for t in tools}, indent=2))
        print(f"Pinned {len(tools)} tools to {PINS_FILE}")
    else:
        for t in tools:
            print(f"\n=== {t.name} ===\n{t.description}")