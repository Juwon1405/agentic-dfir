"""dfir-mcp stdio server — speaks JSON-RPC 2.0 per the MCP spec.

Launch from Claude Code with:

    claude mcp add agentic-dfir python3 -m dfir_mcp.server

The server exposes exactly the set of tools registered via @tool. Nothing
else is reachable. The investigation controller uses the SDK entry point in
server_stdio.py. This compatibility server uses the same registry.
"""
from __future__ import annotations

import json
import sys

from . import __version__, list_tools
from ._transport import invoke

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "dfir-mcp", "version": __version__}

def _send(msg: dict) -> None:
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def _error(req_id, code, message):
    _send({"jsonrpc": "2.0", "id": req_id,
           "error": {"code": code, "message": message}})


def _handle(req: dict) -> None:
    if not isinstance(req, dict) or not isinstance(req.get("method"), str):
        _error(None, -32600, "invalid request")
        return
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params", {})
    if not isinstance(params, dict):
        _error(req_id, -32602, "expected an object for params")
        return

    if method == "initialize":
        _send({
            "jsonrpc": "2.0", "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        })
    elif method == "tools/list":
        _send({"jsonrpc": "2.0", "id": req_id,
               "result": {"tools": list_tools()}})
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(args, dict):
            _error(req_id, -32602, "invalid tool parameters")
            return
        if not any(t["name"] == name for t in list_tools()):
            _error(req_id, -32601, "ToolNotFound")
            return
        text, failed = invoke(name, args)
        _send({"jsonrpc": "2.0", "id": req_id, "result": {
            "content": [{"type": "text", "text": text}],
            "isError": failed,
        }})
    elif method in ("notifications/initialized", "notifications/cancelled"):
        pass  # notifications have no id
    else:
        _error(req_id, -32601, "method not found")


def main() -> int:
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError:
            _error(None, -32700, "parse error")
            continue
        _handle(req)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
