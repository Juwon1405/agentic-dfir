"""Shared JSON encoding and error handling for both MCP transports."""

import json

from . import call_tool


def invoke(name: str, arguments: dict) -> tuple[str, bool]:
    """Keep tool failures distinct from a successful empty search."""
    try:
        if not isinstance(arguments, dict):
            raise TypeError("Expected object")
        result = call_tool(name, arguments)
        failed = bool(result.get("error"))
        return json.dumps(result, default=str, allow_nan=False, indent=2), failed
    except Exception as exc:  # noqa: BLE001 - sanitize transport errors
        # Parser exceptions may include input data or local filesystem paths.
        return json.dumps({"error": type(exc).__name__}), True
