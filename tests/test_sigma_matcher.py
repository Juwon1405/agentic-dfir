"""Tests for match_sigma_rules — the consolidated Sigma pack matcher (v0.7).

These run against the real dfir_sigma/ pack and a small synthetic event log, so
they exercise rule loading, the condition evaluator, and the |contains modifier
without depending on any case's evidence.
"""

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "dfir_mcp" / "src"))

import dfir_mcp


def _run(tmp_path, events, monkeypatch):
    """Write events to a JSONL under a temp evidence root and run the matcher.

    Patch EVIDENCE_ROOT in place (no module reload — reload would un-register
    the @tool decorators from the submodules).
    """
    log = tmp_path / "events.jsonl"
    log.write_text("\n".join(json.dumps(e) for e in events))
    monkeypatch.setattr(dfir_mcp, "EVIDENCE_ROOT", tmp_path)
    return dfir_mcp.call_tool("match_sigma_rules", {"event_log_path": "events.jsonl"})


def test_pack_loads_and_reports_version(tmp_path, monkeypatch):
    r = _run(tmp_path, [{"event_type": "noop"}], monkeypatch)
    # Read the expected version from the manifest so a pack bump (v1 -> v2 -> …)
    # never breaks this test: assert the matcher reports what pack.yml declares.
    _manifest = (REPO / "dfir_sigma" / "pack.yml").read_text()
    _expected = next(
        (
            l.split(":", 1)[1].strip()
            for l in _manifest.splitlines()
            if l.startswith("version:")
        ),
        None,
    )
    assert r.get("pack_version") == _expected, r
    assert r.get("rule_count", 0) >= 4, f"pack rules not loaded: {r}"


def test_hid_keyboard_insertion_fires_t1200(tmp_path, monkeypatch):
    # A keyboard-class USB insertion (IP-KVM / BadUSB presents as HID keyboard).
    events = [
        {
            "event_type": "usb_insert",
            "device_class_guid": "{4d36e96b-e325-11ce-bfc1-08002be10318}",
            "device_description": "Generic USB Keyboard",
        },
    ]
    r = _run(tmp_path, events, monkeypatch)
    titles = {m["rule_title"] for m in r.get("matches", [])}
    assert any("HID" in t for t in titles), f"HID rule did not fire: {r}"
    tags = [t for m in r["matches"] for t in m["mitre"]]
    assert "attack.t1200" in tags, f"T1200 not tagged: {tags}"


def test_storage_usb_does_not_fire_hid_rule(tmp_path, monkeypatch):
    # A mass-storage USB insertion is NOT a keyboard — HID rule must stay silent.
    events = [
        {
            "event_type": "usb_insert",
            "device_class_guid": "{36fc9e60-c465-11cf-8056-444553540000}",
            "device_description": "SanDisk Cruzer USB Device",
        },
    ]
    r = _run(tmp_path, events, monkeypatch)
    titles = {m["rule_title"] for m in r.get("matches", [])}
    assert not any("HID" in t for t in titles), (
        f"HID rule fired on storage device (false positive): {titles}"
    )


def test_suspicious_scheduled_task_fires(tmp_path, monkeypatch):
    events = [
        {
            "event_type": "task_registration",
            "task_command": "powershell.exe",
            "task_arguments": "-enc SQBFAFgA",
        },
    ]
    r = _run(tmp_path, events, monkeypatch)
    tags = [t for m in r.get("matches", []) for t in m["mitre"]]
    assert "attack.t1053.005" in tags, f"scheduled-task rule did not fire: {r}"


def test_kerberoasting_rc4_tgs_fires(tmp_path, monkeypatch):
    events = [
        {
            "EventID": 4769,
            "TicketEncryptionType": "0x17",
            "ServiceName": "MSSQLSvc/sql01.example.org",
        },
    ]
    r = _run(tmp_path, events, monkeypatch)
    tags = [t for m in r.get("matches", []) for t in m["mitre"]]
    assert "attack.t1558.003" in tags, f"kerberoasting rule did not fire: {r}"


def test_missing_log_returns_clean_error(tmp_path, monkeypatch):
    monkeypatch.setattr(dfir_mcp, "EVIDENCE_ROOT", tmp_path)
    r = dfir_mcp.call_tool("match_sigma_rules", {"event_log_path": "nope.jsonl"})
    assert r.get("error") == "file_not_found", r


def _scan(tmp_path, monkeypatch, data, name="events.jsonl", **options):
    path = tmp_path / name
    path.write_bytes(data)
    monkeypatch.setattr(dfir_mcp, "EVIDENCE_ROOT", tmp_path)
    result = dfir_mcp.call_tool(
        "match_sigma_rules", {"event_log_path": name, **options}
    )
    assert path.read_bytes() == data
    return result


def test_preview_reference_checks_original_line(tmp_path, monkeypatch):
    data = b'{"EventID":1102}\r\n{"EventID":4769,"TicketEncryptionType":"0x17","note":"omit"}\r\n'
    _scan(tmp_path, monkeypatch, data)
    preview = dfir_mcp.call_tool("parse_jsonl_events", {"log_path": "events.jsonl"})
    record = preview["events"][1]
    assert "TicketEncryptionType" not in record["fields"]
    reference = {"line": record["line"], "line_sha256": record["line_sha256"]}
    out = _scan(tmp_path, monkeypatch, data, **reference, include_event=False)
    assert out["event_count"] == out["match_count"] == 1
    assert out["stop_reason"] == "selected_line" and not out["complete"]
    hit = out["matches"][0]
    assert hit["line"] == 2 and hit["line_sha256"] == record["line_sha256"]
    assert "attack.t1558.003" in hit["mitre"]
    assert "event" not in hit and "omit" not in json.dumps(out)
    changed = _scan(tmp_path, monkeypatch, data.rstrip(), **reference)
    assert changed["error"] == "line_digest_mismatch" and "matches" not in changed


def test_paired_reference_constraints(tmp_path, monkeypatch):
    for params in (
        {"line": 1},
        {"line_sha256": "a" * 64},
    ):
        assert (
            _scan(tmp_path, monkeypatch, b"{}", **params)["error"]
            == "invalid_line_reference"
        )
    with pytest.raises(ValueError, match="invalid format"):
        _scan(tmp_path, monkeypatch, b"{}", line=1, line_sha256="bad")
    missing = _scan(tmp_path, monkeypatch, b"{}", line=2, line_sha256="a" * 64)
    assert missing["error"] == "line_not_found"


def test_nested_id_and_ambiguous_or_invalid_records(tmp_path, monkeypatch):
    raw = (
        b'{"EventID":1,"Event":{"System":{"EventID":1102}}}\n'
        b'{"EventID":0,"EventID":1102}\n\xff\n{}\n'
        b'{"Event":{"System":{"EventID":1102}}}'
    )
    r = _scan(tmp_path, monkeypatch, raw)
    assert r["rejected"] == 3 and not r["complete"]
    assert r["event_count"] == 2
    assert r["match_count"] == 1 and r["matches"][0]["line"] == 5
    assert "EventID" not in r["unobserved_fields"]
    assert "TicketEncryptionType" in r["unobserved_fields"]


def test_array_has_distinct_coordinates_and_preserves_legacy_event(
    tmp_path, monkeypatch
):
    import hashlib

    raw = b'[null, {"EventID":4720}]'
    r = _scan(tmp_path, monkeypatch, raw, "test.json")
    assert r["array_sha256"] == hashlib.sha256(raw).hexdigest()
    assert r["rejected"] == 1
    hit = r["matches"][0]
    assert hit["event"] == {"EventID": 4720} and hit["array_index"] == 1
    assert "line" not in hit and "line_sha256" not in hit
    assert (
        _scan(tmp_path, monkeypatch, b'[{"EventID":4720}')["error"] == "invalid_array"
    )


def test_unsupported_rules_cannot_produce_partial_boolean_hits(tmp_path, monkeypatch):
    pack = tmp_path / "pack"
    rules = pack / "rules"
    rules.mkdir(parents=True)
    (pack / "pack.yml").write_text("version: synthetic\nrules_dir: rules\n")
    monkeypatch.setenv("DFIR_SIGMA_DIR", str(pack))
    for i, condition in enumerate(
        ["s", "s extra", "(s", "s or unknown", "s!", "s and", "s)"]
    ):
        (rules / f"sample{i}.yml").write_text(
            json.dumps(
                {
                    "title": condition,
                    "detection": {"s": {"EventID": 1102}, "condition": condition},
                }
            )
        )
    (rules / "bad.yml").write_text("detection: [")
    (rules / "modifier.yml").write_text(
        "detection:\n  s:\n    EventID|bad: 1102\n  condition: s\n"
    )
    r = _scan(tmp_path, monkeypatch, b'{"EventID":1102}')
    assert r["rule_count"] == 1 and len(r["skipped_rules"]) == 8
    assert not r["complete"] and r["match_count"] == 1
    assert r["matches"][0]["rule_title"] == "s"


def test_scan_limits_and_large_outputs_are_explicit(tmp_path, monkeypatch):
    raw = b'{"EventID":1102}\n'
    r = _scan(tmp_path, monkeypatch, raw * 2, limit=1)
    assert not r["complete"] and r["stop_reason"] == "event_limit"
    r = _scan(tmp_path, monkeypatch, raw + b"x" * (1 << 20))
    assert r["stop_reason"] == "byte_limit" and r["event_count"] == 1
    r = _scan(tmp_path, monkeypatch, raw * 200)
    assert r["match_count"] == 200 and r["matches_truncated"]
    assert len(json.dumps(r, indent=2)) < 24000
    r = _scan(
        tmp_path,
        monkeypatch,
        json.dumps({"EventID": 1102, "text": "x" * 30000}).encode(),
    )
    assert r["matches"][0]["event_omitted"] and "event" not in r["matches"][0]


def test_rejects_path_escape_and_nonpositive_limit(tmp_path, monkeypatch):

    monkeypatch.setattr(dfir_mcp, "EVIDENCE_ROOT", tmp_path)
    with pytest.raises(dfir_mcp.PathTraversalAttempt):
        dfir_mcp.call_tool("match_sigma_rules", {"event_log_path": "../outside.jsonl"})
    with pytest.raises(ValueError):
        dfir_mcp.call_tool(
            "match_sigma_rules", {"event_log_path": "events.jsonl", "limit": 0}
        )
