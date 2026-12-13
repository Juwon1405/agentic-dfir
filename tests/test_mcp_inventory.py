"""Verify public MCP metadata, argument handling, and native stdio dispatch offline."""

import asyncio
import inspect
import json
import os
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
SOURCES = [str(ROOT / package / "src") for package in ("dfir_mcp", "dfir_corr")]
sys.path[:0] = SOURCES

import dfir_mcp

STRING_ARRAYS = {
    ("correlate_timeline", "rules"),
    ("parse_auditd_log", "syscall_filter"),
    ("parse_fsevents", "flag_filter"),
    ("grep_shell_history_for_c2", "extra_patterns"),
    ("sift_evtxecmd_filter_eids", "event_ids"),
}


def _minimal(name, schema):
    arguments = {}
    for key in schema.get("required", []):
        kind = schema["properties"][key]["type"]
        arguments[key] = {"array": [], "string": "not-present"}[kind]
    if name == "parse_jsonl_events":
        arguments["log_path"] = "events.jsonl"
    return arguments


@pytest.mark.parametrize("name", sorted(dfir_mcp._REGISTRY))
def test_registered_signature_and_validation(name):
    tool = dfir_mcp._REGISTRY[name]
    schema = tool.schema
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    signature = inspect.signature(tool.handler)
    params = signature.parameters
    props = schema.get("properties", {})
    assert name == tool.name == tool.handler.__name__
    assert tool.description.strip()
    assert schema["type"] == "object"
    assert schema.get("additionalProperties") is False
    assert props.keys() == params.keys()
    assert set(schema.get("required", [])) == {
        key for key, param in params.items() if param.default is inspect.Parameter.empty
    }

    minimal = _minimal(name, schema)
    validator.validate(minimal)
    validated = dfir_mcp._validate_arguments(name, schema, minimal)
    signature.bind(**validated)
    for key, prop in props.items():
        default = params[key].default
        if default is inspect.Parameter.empty:
            assert "default" not in prop
            missing = {k: v for k, v in minimal.items() if k != key}
            assert not validator.is_valid(missing)
            with pytest.raises(TypeError):
                dfir_mcp._validate_arguments(name, schema, missing)
        elif default is None:
            assert key not in validated and "default" not in prop
        else:
            assert type(prop["default"]) is type(default)
            assert prop["default"] == validated[key] == default
            validator.validate({**minimal, key: default})

        invalid: list[object] = [None]
        if prop["type"] in {"integer", "number"}:
            invalid.append(False)
        if prop["type"] == "array":
            expects_text = (name, key) in STRING_ARRAYS
            assert prop["items"]["type"] == ("string" if expects_text else "object")
            sample = "text" if expects_text else {}
            arguments = {**minimal, key: [sample]}
            validator.validate(arguments)
            signature.bind(**dfir_mcp._validate_arguments(name, schema, arguments))
            invalid.append([sample, {} if expects_text else "text"])
        if "minimum" in prop:
            invalid.append(prop["minimum"] - 1)
        if "maximum" in prop:
            invalid.append(prop["maximum"] + 1)
        if "enum" in prop:
            invalid.append("unknown-option")
        for value in invalid:
            arguments = {**minimal, key: value}
            assert not validator.is_valid(arguments)
            with pytest.raises((TypeError, ValueError)):
                dfir_mcp._validate_arguments(name, schema, arguments)

    extra = {**minimal, "unexpected_field": False}
    assert not validator.is_valid(extra)
    with pytest.raises(TypeError):
        dfir_mcp._validate_arguments(name, schema, extra)


def test_sdk_inventory_and_native_dispatch(tmp_path):
    """Exercise the wire protocol without invoking external programs."""
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "events.jsonl").write_bytes(b'{"action":"session-ended"}\n')
    derived = tmp_path / "derived"
    derived.mkdir()
    params = StdioServerParameters(
        command=sys.executable,
        args=["-B", "-m", "dfir_mcp.server_stdio"],
        cwd=tmp_path,
        env={
            "PYTHONPATH": os.pathsep.join(SOURCES),
            "DFIR_EVIDENCE_ROOT": str(evidence),
            "DFIR_DERIVED_ROOT": str(derived),
        },
    )

    async def check_tools():
        async with (
            stdio_client(params) as (reader, writer),
            ClientSession(reader, writer) as session,
        ):
            handshake = await session.initialize()
            assert handshake.serverInfo.name == "dfir-mcp"
            assert handshake.serverInfo.version == dfir_mcp.__version__
            response = await session.list_tools()
            assert response.nextCursor is None
            names = [tool.name for tool in response.tools]
            assert len(names) == len(set(names)) == len(dfir_mcp._REGISTRY)
            assert set(names) == dfir_mcp._REGISTRY.keys()
            for tool in response.tools:
                name = tool.name
                spec = dfir_mcp._REGISTRY[name]
                assert tool.description == spec.description
                assert tool.inputSchema == spec.schema
                if name.startswith("sift_"):
                    continue
                args = _minimal(name, tool.inputSchema)
                result = await session.call_tool(name, args)
                assert len(result.content) == 1
                payload = json.loads(result.content[0].text)
                assert isinstance(payload, dict), name
                # Missing optional artifacts are normal for this synthetic tree.
                error = payload.get("error")
                assert result.isError == bool(error), (name, payload)
                if error:
                    assert error in {"file_not_found", "directory_not_found"} or (
                        "not found at " in error and "not-present" in error
                    ), (name, payload)
                if name == "parse_linux_cron_jobs":
                    reported = Path(payload["source"]["evidence_root"])
                    assert reported == evidence.resolve()
                    assert payload["total"] == 0
                if name == "parse_jsonl_events":
                    assert payload["events"][0]["line"] == 1

    asyncio.run(asyncio.wait_for(check_tools(), timeout=60))


def test_playbook_routes_resolve_to_registered_tools():
    import yaml

    for path in sorted((ROOT / "dfir_playbook").glob("senior-analyst-v*.yaml")):
        policy = yaml.safe_load(path.read_bytes())
        calls = {
            name
            for phase in policy["sequence"]
            for name in phase.get("mcp_calls") or []
        }
        calls.update(row["call"] for row in policy.get("next_call_decisions", []))
        assert calls
        assert not calls.difference(dfir_mcp._REGISTRY), path.name
        if path.name == "senior-analyst-v3.yaml":
            assert {"parse_jsonl_events", "match_sigma_rules"} <= calls
