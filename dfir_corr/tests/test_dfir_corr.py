from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import dfir_corr



def test_correlate_events_flags_ip_kvm_before_logon():
    usb = [{"ts": "2026-04-29T14:20:00", "is_ip_kvm": True,
            "device": "VendorX KVM"}]
    logon = [{"ts": "2026-04-29T14:22:30", "user": "alice", "type": 2}]
    r = dfir_corr.correlate_events("h_001", usb, logon, proximity_seconds=600)
    assert r["hypothesis_id"] == "h_001"
    assert r["usb_event_count"] == 1
    assert r["logon_event_count"] == 1
    assert len(r["contradictions"]) == 1
    c = r["contradictions"][0]
    assert c["rule"] == "ip_kvm_precedes_logon"
    assert c["status"] == "UNRESOLVED"
    assert c["delta_seconds"] == 150


def test_correlate_events_ignores_non_ip_kvm_usb():
    usb = [{"ts": "2026-04-29T14:20:00", "is_ip_kvm": False,
            "device": "SanDisk USB drive"}]
    logon = [{"ts": "2026-04-29T14:22:30", "user": "alice"}]
    r = dfir_corr.correlate_events("h_002", usb, logon)
    assert r["contradictions"] == []


def test_correlate_events_respects_proximity_window():
    usb = [{"ts": "2026-04-29T14:00:00", "is_ip_kvm": True}]
    logon = [{"ts": "2026-04-29T14:30:00", "user": "bob"}]
    r = dfir_corr.correlate_events("h_003", usb, logon, proximity_seconds=600)
    assert r["contradictions"] == []


def test_correlate_events_handles_malformed_timestamps():
    usb = [{"ts": "not-a-date", "is_ip_kvm": True}]
    logon = [{"ts": "2026-04-29T14:22:30"}]
    r = dfir_corr.correlate_events("h_004", usb, logon)
    assert r["contradictions"] == []



def test_correlate_timeline_empty_input():
    r = dfir_corr.correlate_timeline([])
    assert r["normalized_event_count"] == 0
    assert r["correlations"] == []
    assert r["contradictions"] == []


def test_correlate_timeline_finds_cross_source_actor_match():
    events = [
        {"ts": "2026-04-29T14:23:09", "source": "evtx_security",
         "actor": "alice", "type": "logon_4624"},
        {"ts": "2026-04-29T14:23:12", "source": "mft_journal",
         "actor": "alice", "type": "file_create",
         "target": "C:/Users/alice/Documents/payload.dll"},
    ]
    r = dfir_corr.correlate_timeline(events, window_seconds=60)
    assert r["normalized_event_count"] == 2
    assert len(r["correlations"]) >= 1
    assert len(r["contradictions"]) >= 1
    c = r["contradictions"][0]
    assert c["actor"] == "alice"
    assert c["status"] == "UNRESOLVED"


def test_correlate_timeline_no_match_outside_window():
    events = [
        {"ts": "2026-04-29T14:00:00", "source": "a", "actor": "x",
         "type": "t1"},
        {"ts": "2026-04-29T14:30:00", "source": "b", "actor": "x",
         "type": "t2"},
    ]
    r = dfir_corr.correlate_timeline(events, window_seconds=60)
    assert r["correlations"] == []
    assert r["contradictions"] == []



def test_correlate_download_to_execution_corroborates_match():
    downloads = [{"ts": "2026-04-29T10:00:00",
                  "path": "C:/Users/alice/Downloads/invoice.exe"}]
    executions = [{"ts": "2026-04-29T10:05:00",
                   "image": "C:/Users/alice/Downloads/invoice.exe"}]
    r = dfir_corr.correlate_download_to_execution(downloads, executions)
    assert r["execution_count"] == 1
    assert len(r["corroborated"]) == 1
    assert r["corroborated"][0]["status"] == "CORROBORATED"
    assert r["corroborated"][0]["delta_seconds"] == 300
    assert r["revision_required"] is False


def test_correlate_download_to_execution_flags_uncorroborated():
    downloads = []
    executions = [{"ts": "2026-04-29T10:05:00",
                   "image": "C:/Windows/System32/cmd.exe"}]
    r = dfir_corr.correlate_download_to_execution(downloads, executions)
    assert len(r["uncorroborated"]) == 1
    u = r["uncorroborated"][0]
    assert "no matching download" in u["status"]
    assert r["revision_required"] is True


def test_correlate_download_to_execution_basename_match():
    downloads = [{"ts": "2026-04-29T10:00:00",
                  "path": "C:/Users/alice/Downloads/dropper.exe"}]
    executions = [{"ts": "2026-04-29T10:05:00",
                   "image": "C:/Temp/dropper.exe"}]
    r = dfir_corr.correlate_download_to_execution(downloads, executions)
    assert len(r["corroborated"]) == 1



def test_load_rules_returns_built_in_pack():
    r = dfir_corr.load_rules()
    assert "rules" in r
    assert isinstance(r["rules"], list)
    names = [rule.get("name") for rule in r["rules"]]
    assert "ip_kvm_precedes_logon" in names


def test_load_rules_handles_missing_file():
    r = dfir_corr.load_rules(Path("/nonexistent/path/rules.yaml"))
    assert r["rules"] == []



def test_dfir_corr_version_is_wellformed():
    v = dfir_corr.__version__
    assert v and v != "0.0.0+unknown"
    core = v.split("+")[0].split(".")
    assert len(core) >= 3 and all(p.isdigit() for p in core[:3])


def test_public_api_surface_is_complete():
    expected = {
        "correlate_events",
        "correlate_timeline",
        "correlate_download_to_execution",
        "load_rules",
        "__version__",
    }
    assert expected.issubset(set(dfir_corr.__all__))


if __name__ == "__main__":
    import pytest
    sys.exit(pytest.main([__file__, "-v"]))
