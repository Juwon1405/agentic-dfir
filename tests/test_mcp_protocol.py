"""Verify both transports with synthetic inputs and no external binaries."""

import asyncio
import json

import pytest

import dfir_mcp
from dfir_mcp import server, server_stdio


def legacy(request, capsys):
    server._handle(request)
    return json.loads(capsys.readouterr().out)


def test_discovery_is_detached_and_matches_the_compatibility_server(capsys):
    registry = dfir_mcp.list_tools()
    tools = legacy({"method": "tools/list", "id": 1}, capsys)["result"]["tools"]
    assert tools == registry
    registry[0]["inputSchema"]["properties"].clear()
    assert dfir_mcp.list_tools() == tools


def test_compatibility_server_rejects_malformed_arguments(capsys):
    method = {"id": 7, "method": "tools/call"}
    for value in [[], "", False, 0, None]:
        params = {"name": "parse_linux_cron_jobs", "arguments": value}
        error = legacy({**method, "params": params}, capsys)["error"]
        assert error["code"] == -32602
        assert legacy({**method, "params": value}, capsys)["error"]["code"] == -32602
    assert legacy([], capsys)["error"]["code"] == -32600
    assert legacy({"method": "initialize"}, capsys)["result"]["serverInfo"] == {
        "name": "dfir-mcp",
        "version": dfir_mcp.__version__,
    }


@pytest.mark.parametrize("number", [float("inf"), float("-inf"), float("nan")])
def test_nonfinite_input_is_rejected(number):
    with pytest.raises(ValueError, match="finite"):
        dfir_mcp.call_tool(
            "analyze_web_access_log",
            {"access_log": "events", "error_ratio_threshold": number},
        )


def test_protocol_failures_do_not_echo_exception_data(capsys):
    name = "parse_jsonl_events"
    for arguments, error in [
        ({"log_path": "../synthetic-marker"}, "PathTraversalAttempt"),
        ({"log_path": "ok", "synthetic-marker": True}, "TypeError"),
    ]:
        sdk = asyncio.run(server_stdio.handle_call_tool(name, arguments))
        params = {"name": name, "arguments": arguments}
        wire = legacy({"id": 2, "method": "tools/call", "params": params}, capsys)
        assert sdk.isError and wire["result"]["isError"]
        message = wire["result"]["content"][0]["text"]
        assert message == sdk.content[0].text
        assert json.loads(message) == {"error": error}
        assert "synthetic-marker" not in message
