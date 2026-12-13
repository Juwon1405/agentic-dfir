"""Synthetic exports for the offline event preview."""

import hashlib
import json

import pytest

import dfir_mcp


@pytest.fixture
def preview(tmp_path, monkeypatch):
    monkeypatch.setattr(dfir_mcp, "EVIDENCE_ROOT", tmp_path)

    def run(data, **kwargs):
        path = tmp_path / "events.jsonl"
        path.write_bytes(data)
        out = dfir_mcp.call_tool(
            "parse_jsonl_events", {"log_path": path.name, **kwargs}
        )
        assert path.read_bytes() == data
        return out

    return run


def test_line_references_include_crlf_and_rejections(preview):
    raw = (
        b'{"Event":{"System":{"EventID":42,"Computer":"demo"}},"message":"private"}\r\n'
    )
    data = b"[]\n" + raw + b'{"event":{"code":7}}'
    out = preview(data, limit=1)
    assert out["source"] == {
        "path": "events.jsonl",
        "bytes_hashed": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    assert out["first_rejections"] == [{"line": 1, "reason": "non_object"}]
    assert out["lines_examined"] == 2
    assert out["stop_reason"] == "event_limit"
    assert out["events"] == [
        {
            "line": 2,
            "line_sha256": hashlib.sha256(raw).hexdigest(),
            "fields": {"Event.System.EventID": 42, "Event.System.Computer": "demo"},
        }
    ]
    assert "private" not in json.dumps(out)
    last = preview(data, start_line=out["next_start_line"])
    assert last["events"][0]["line"] == 3
    assert last["events"][0]["fields"] == {"event.code": 7}
    assert last["stop_reason"] == "eof"


def test_bad_lines_do_not_erase_later_records(preview):
    lines = [
        b"",
        b"\xff",
        b"{",
        b'{"level":NaN}',
        b'{"level":1e999}',
        b'{"x":1,"x":2}',
        b"[" * 3000,
        b'{"host":"\\ud800"}',
        b"x" * 65536,
    ]
    out = preview(b"\n".join(lines + [b'{"action":"ok"}']))
    assert out["rejected"] == len(lines)
    assert len(out["first_rejections"]) == 5
    assert out["events"][0]["line"] == len(lines) + 1
    assert out["events"][0]["fields"] == {"action": "ok"}


def test_oversized_record_is_skipped_and_long_metadata_is_marked(preview):
    data = b"x" * 65536 + b"\n" + json.dumps({"host": "y" * 300}).encode()
    out = preview(data)
    assert out["first_rejections"] == [{"line": 1, "reason": "oversized"}]
    assert out["events"][0]["shortened"] == ["host"]
    assert out["events"][0]["fields"]["host"] == "y" * 120


def test_byte_limit_never_hashes_a_prefix_as_a_whole_export(preview):
    line = b'{"level":"info"}\n'
    out = preview(line + b"x" * (1 << 20))
    assert out["source"] == {
        "path": "events.jsonl",
        "bytes_hashed": len(line),
        "prefix_sha256": hashlib.sha256(line).hexdigest(),
    }
    assert out["stop_reason"] == "byte_limit"
    assert out["lines_examined"] == 1
    assert out["rejected"] == 0


def test_line_limit_and_empty_input(preview):
    out = preview(b"\n" * 4096 + b"{}")
    assert out["stop_reason"] == "line_limit"
    assert out["lines_examined"] == out["rejected"] == 4096
    assert out["events"] == []
    empty = preview(b"")
    assert empty["events"] == [] and empty["stop_reason"] == "eof"


@pytest.mark.parametrize(
    "args",
    [
        {"start_line": 0},
        {"start_line": 4097},
        {"limit": 26},
        {"limit": 0},
        {"limit": True},
        {"limit": 1.0},
        {"extra": "no"},
    ],
)
def test_limits_checked_before_reading(preview, args):
    with pytest.raises((TypeError, ValueError)):
        preview(b"{}", **args)


def test_output_limit_retains_cursor_and_prevents_partial_json(preview):
    wide = json.dumps({"hostname": "\u4e2d" * 120, "action": "\u4e2d" * 120}).encode() + b"\n"
    out = preview(wide * 25, limit=25)
    assert out["stop_reason"] == "output_limit"
    assert out["next_start_line"] == out["lines_examined"] + 1
    assert len(json.dumps(out, indent=2)) < 24_000
    more = preview(wide * 25, start_line=out["next_start_line"])
    assert more["events"][0]["line"] == out["next_start_line"]


def test_single_large_event_keeps_a_citation(preview):
    from dfir_mcp._jsonl import _FIELDS

    raw = json.dumps(dict.fromkeys(_FIELDS, "\U00010400" * 120)).encode()
    out = preview(raw)
    assert out["events"][0]["metadata_omitted"] is True
    assert out["events"][0]["line_sha256"] == hashlib.sha256(raw).hexdigest()
    assert len(json.dumps(out, indent=2)) < 24_000
