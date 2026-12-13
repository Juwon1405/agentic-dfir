"""MCP stdio server entrypoint for dfir-mcp.

Run with:
    python3 -m dfir_mcp.server_stdio

This wraps the internal function registry (_REGISTRY) in the standard
MCP protocol so external agents — Claude Code, Claude Desktop, our own
dfir_agent --mode live — can discover and call forensic tools over
stdio JSON-RPC without knowing anything about Python internals.

Design note: the MCP protocol itself is the attack surface. Any function
not registered via @tool() cannot be reached over this transport.
That property is asserted by tests/test_live_mcp.py.
"""
from __future__ import annotations

import asyncio

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, TextContent, Tool

from . import __version__, list_tools
from ._transport import invoke

# MCP Server instance. Name is what shows up to clients.
app = Server("dfir-mcp", version=__version__)


@app.list_tools()
async def handle_list_tools() -> list[Tool]:
    """Advertise every registered forensic function to the MCP client.

    The client sees exactly the functions we register — nothing more,
    nothing less. This is the architectural guardrail over the wire.
    """
    out = []
    for spec in list_tools():
        out.append(Tool(
            name=spec["name"],
            description=spec["description"],
            inputSchema=spec["inputSchema"],
        ))
    return out


# Validate through the same registry as direct callers. The SDK's default
# validation messages can include verbatim argument values.
@app.call_tool(validate_input=False)
async def handle_call_tool(name: str, arguments: dict) -> CallToolResult:
    text, failed = invoke(name, arguments)
    return CallToolResult(
        content=[TextContent(type="text", text=text)], isError=failed
    )


async def main():
    async with stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options(),
        )


if __name__ == "__main__":
    asyncio.run(main())
