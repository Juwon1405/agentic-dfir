from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys

import pytest

from dfir_agent import trace


def messages(kind, contents, session="s-private"):
    return {
        "sessionId": session,
        "type": kind,
        "message": {"role": kind, "content": contents},
    }


def call():
    return {
        "type": "tool_use",
        "id": "id-private",
        "name": "name-private",
        "input": {"query": "private"},
    }


def result(**extra):
    return {
        "type": "tool_result",
        "tool_use_id": "id-private",
        "content": "output-private",
        **extra,
    }


def response(kind, **extra):
    payload = {"type": kind, "call_id": "id-private"}
    if kind == "function_call":
        payload.update(name="name-private", arguments='{"query":"private"}')
    elif kind == "function_call_output":
        payload["output"] = "output-private"
    payload.update(extra)
    return payload


def prepare(tmp_path, *records):
    path = tmp_path.resolve() / "path-private.jsonl"
    path.write_bytes(b"".join(json.dumps(r).encode() + b"\r\n" for r in records))
    return path


def test_assistant_text_tool_and_error_do_not_prove_execution(tmp_path):
    text = {"type": "text", "text": "I succeeded. private"}
    p = prepare(
        tmp_path,
        messages("assistant", [text, call()]),
        messages("user", [result(is_error=True)]),
    )
    run = subprocess.run(
        [sys.executable, "-m", "dfir_agent.trace", str(p)],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(run.stdout)
    assert "private" not in run.stdout + run.stderr
    assert data["counts"] == {"said": 1, "requested": 1, "returned": 0, "error": 1}
    assert data["execution_verified"] is False
    assert data["source"]["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()
    said, request, error = data["events"]
    assert said["line"] == 1 and said["block"] == 1
    assert request["line"] == 1 and request["block"] == 2
    assert (
        request["line_sha256"]
        == hashlib.sha256(p.read_bytes().splitlines(keepends=True)[0]).hexdigest()
    )
    assert request["partner"] == error["event"] and error["partner"] == request["event"]
    assert error["pairing"] == "paired" and error["kind"] == "error"
    assert "pairing" not in said


def test_wrapped_and_direct_responses(tmp_path):
    phrase = {
        "type": "message",
        "role": "assistant",
        "content": [{"type": "output_text", "text": "private"}],
    }
    p = prepare(
        tmp_path,
        phrase,
        {"type": "response_item", "payload": response("function_call")},
        response("function_call_output"),
        response("function_call_output", call_id="2", status="failed"),
    )
    data = trace.assess(p)
    assert "private" not in json.dumps(data)
    assert data["counts"] == dict.fromkeys(trace.KINDS, 1)
    assert all(x["format"] == "responses" for x in data["events"])
    assert data["pairing_counts"]["paired"] == 2
    assert data["events"][-1]["pairing"] == "unpaired"


@pytest.mark.parametrize(
    ("seq", "expected"),
    [
        ("rrc", "ambiguous"),
        ("ccr", "ambiguous"),
        ("crr", "ambiguous"),
        ("crc", "ambiguous"),
        ("rc", "out_of_order"),
        ("c", "unpaired"),
        ("r", "unpaired"),
    ],
)
def test_duplicate_or_missing_endpoints(tmp_path, seq, expected):
    rows = {"c": messages("assistant", [call()]), "r": messages("user", [result()])}
    data = trace.assess(prepare(tmp_path, *(rows[c] for c in seq)))
    assert data["pairing_counts"][expected] == len(seq)
    assert not any("partner" in e for e in data["events"])


def test_sessions_and_formats_cannot_cross(tmp_path):
    path = prepare(
        tmp_path,
        messages("assistant", [call()], "a"),
        messages("user", [result()], "b"),
        dict(response("function_call_output"), session_id="a"),
        response("function_call"),
        response("function_call_output"),
        messages("assistant", [call()], "b"),
    )
    data = trace.assess(path)
    assert [e["pairing"] for e in data["events"]] == [
        "unpaired",
        "out_of_order",
        "unpaired",
        "unscoped",
        "unscoped",
        "out_of_order",
    ]


def test_multiple_sessions_can_reuse_one_id(tmp_path):
    path = prepare(
        tmp_path,
        messages("assistant", [call()], "a"),
        messages("assistant", [call()], "b"),
        messages("user", [result()], "b"),
        messages("user", [result()], "a"),
    )
    assert [e["partner"] for e in trace.assess(path)["events"]] == [4, 3, 2, 1]


def test_partial_coverage_and_malformed_shape(tmp_path):
    p = prepare(
        tmp_path,
        {"role": "user", "content": [{"type": "text", "text": "private"}]},
        messages("assistant", [call(), None, {}]),
        messages("user", [result()]),
        messages("user", [result(is_error=1)]),
        {"type": "response_item", "payload": []},
        response("function_call", role="user"),
        dict(messages("assistant", [call()]), session_id="x"),
        1,
    )
    with p.open("ab") as stream:
        stream.write(b'{"x":1,"x":2}\n\xff\n{\nNaN\n')
    data = trace.assess(p)
    assert data["coverage"] == {
        "lines": 12,
        "invalid_json": 4,
        "unsupported": 6,
        "mixed": 1,
        "recognized": 1,
        "unsupported_blocks": 4,
    }
    assert data["pairing_counts"]["ambiguous"] == 2
    assert "private" not in json.dumps(data)


@pytest.mark.parametrize(
    "limit", ["MAX_BYTES", "MAX_LINE_BYTES", "MAX_LINES", "MAX_BLOCKS"]
)
def test_limits_stop_without_partial_report(tmp_path, monkeypatch, capsys, limit):
    monkeypatch.setattr(trace, limit, 1)
    p = prepare(tmp_path, messages("assistant", [call()]), messages("user", [result()]))
    assert trace.main([str(p)]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "private" not in captured.err


def test_non_regular_inputs_and_symlink_parents(tmp_path, capsys):
    d = tmp_path.resolve()
    p = prepare(tmp_path)
    leaf = d / "leaf-private"
    leaf.symlink_to(p)
    parent = d / "parent-private"
    parent.symlink_to(d, target_is_directory=True)
    fifo = d / "fifo-private"
    os.mkfifo(fifo)
    for item in [
        d,
        leaf,
        parent / p.name,
        fifo,
        d / "absent-private",
        d / ".." / d.name / p.name,
    ]:
        assert trace.main([str(item)]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "private" not in captured.err


def test_no_supported_events_remains_explicit(tmp_path):
    data = trace.assess(prepare(tmp_path, {"unknown": "private"}))
    assert data["coverage"]["unsupported"] == 1 and not data["events"]
    assert data["execution_verified"] is False
    assert trace.main([]) == 2
    assert trace.main(["--help"]) == 0


def test_session_markers_prevent_implicit_pairing(tmp_path):
    path = prepare(
        tmp_path,
        {"type": "session_meta", "payload": {"id": "first-private"}},
        response("function_call"),
        {"type": "session_meta", "payload": {"id": "second-private"}},
        response("function_call_output"),
    )
    data = trace.assess(path)
    assert data["pairing_counts"]["unscoped"] == 2
    assert data["coverage"]["unsupported"] == 2
    assert "private" not in json.dumps(data)
