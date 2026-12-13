from __future__ import annotations

import asyncio

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, TextContent, Tool

from . import __version__, list_tools
from ._transport import invoke

app = Server("dfir-mcp", version=__version__)


@app.list_tools()
async def handle_list_tools() -> list[Tool]:
    out = []
    for spec in list_tools():
        out.append(Tool(
            name=spec["name"],
            description=spec["description"],
            inputSchema=spec["inputSchema"],
        ))
    return out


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
