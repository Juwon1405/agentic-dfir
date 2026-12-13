from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
for p in ["dfir_audit/src", "dfir_mcp/src", "dfir_agent/src"]:
    sys.path.insert(0, str(REPO / p))
os.environ.setdefault("DFIR_EVIDENCE_ROOT",
                       str(REPO / "tests" / "fixtures" / "evidence"))


def test_short_max_iterations_does_not_crash_report():
    if "dfir_mcp" in sys.modules:
        del sys.modules["dfir_mcp"]
    from dfir_agent import main
    with tempfile.TemporaryDirectory() as td:
        rc = main(["--case", "short-iter-test", "--out", td,
                   "--mode", "deterministic",
                   "--max-iterations", "1"])
        report_path = Path(td) / "report.json"
        assert report_path.exists(), \
            "report.json missing — agent likely crashed before writing"
        report = json.loads(report_path.read_text())
        assert "primary_hypothesis" in report
        assert "alternative_hypothesis" in report
        assert (report["primary_hypothesis"] is None
                or isinstance(report["primary_hypothesis"], dict))




def test_zone_identifier_full_suffix_strip(tmp_path, monkeypatch):
    if "dfir_mcp" in sys.modules:
        del sys.modules["dfir_mcp"]
    monkeypatch.setenv("DFIR_EVIDENCE_ROOT", str(tmp_path))
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    (downloads / "malware.exe").write_bytes(b"MZ\x90\x00")
    (downloads / "malware.exe.Zone.Identifier").write_text(
        "[ZoneTransfer]\nZoneId=3\nHostUrl=https://attacker.example/p.exe\n",
        encoding="utf-8")
    from dfir_mcp import call_tool
    result = call_tool("analyze_downloads",
                       {"downloads_source": "downloads",
                        "mode": "zone_identifier"})
    items = result.get("items", [])
    assert items, "expected at least one zone_identifier item"
    target = items[0]["target_path"]
    assert not target.endswith(".Zone"), \
        f"Zone.Identifier strip bug returned: {target!r}"
    assert target.endswith("malware.exe"), \
        f"target_path should point at malware.exe, got {target!r}"


def test_lsass_mask_bitwise_uppercase_and_full_access(tmp_path, monkeypatch):
    if "dfir_mcp" in sys.modules:
        del sys.modules["dfir_mcp"]
    monkeypatch.setenv("DFIR_EVIDENCE_ROOT", str(tmp_path))
    ev = tmp_path / "sysmon.json"
    ev.write_text(json.dumps([
        {"EventID": 10,
         "TargetImage": "C:/Windows/System32/lsass.exe",
         "GrantedAccess": "0X1010",
         "TimeCreated": "2026-04-29T10:00:00Z",
         "SourceImage": "C:/tmp/dump1.exe",
         "SourceProcessId": 1234},
        {"EventID": 10,
         "TargetImage": "C:/Windows/System32/lsass.exe",
         "GrantedAccess": "0x1F0FFF",
         "TimeCreated": "2026-04-29T10:01:00Z",
         "SourceImage": "C:/tmp/dump2.exe",
         "SourceProcessId": 1235},
        {"EventID": 10,
         "TargetImage": "C:/Windows/System32/lsass.exe",
         "GrantedAccess": "0x143A",
         "TimeCreated": "2026-04-29T10:02:00Z",
         "SourceImage": "C:/tmp/dump3.exe",
         "SourceProcessId": 1236},
    ]), encoding="utf-8")
    from dfir_mcp import call_tool
    result = call_tool("detect_credential_access",
                       {"sysmon_events_json": "sysmon.json"})
    findings = result.get("findings", [])
    lsass_findings = [f for f in findings
                       if f.get("sub_technique", "").startswith("lsass_access")]
    assert len(lsass_findings) == 3, \
        f"bitwise LSASS check should detect all 3 dangerous masks, got {len(lsass_findings)}: {findings}"


def test_cron_hourly_emits_full_file_not_arbitrary_line(tmp_path, monkeypatch):
    for mod in ("dfir_mcp", "dfir_mcp._v04_expansion",
                 "dfir_mcp._v05_supply_chain", "dfir_mcp._v06_macos_linux"):
        sys.modules.pop(mod, None)
    monkeypatch.setenv("DFIR_EVIDENCE_ROOT", str(tmp_path))
    cron_hourly = tmp_path / "etc" / "cron.hourly"
    cron_hourly.mkdir(parents=True)
    script = cron_hourly / "0anacron"
    script.write_text(
        "#!/bin/sh\n"
        "# This is the anacron run script — multiple meaningful lines\n"
        "test -e /var/run/anacron.lock && exit 0\n"
        "/usr/sbin/anacron -s\n"
        "exit 0\n",
        encoding="utf-8")
    script.chmod(0o755)
    from dfir_mcp import call_tool
    result = call_tool("parse_linux_cron_jobs", {"evidence_root": "."})
    jobs = [j for j in result.get("jobs", []) if j.get("kind") == "system_hourly"]
    assert jobs, f"expected one system_hourly entry, got {result}"
    job = jobs[0]
    assert job["command"].startswith("<executable script:"), \
        f"command should be a marker, got {job['command']!r}"
    assert "first_lines" in job and isinstance(job["first_lines"], list)
    assert "line_count" in job and job["line_count"] >= 4
    assert job.get("sha256")


def test_audit_chain_resume_with_large_entries(tmp_path):
    if "dfir_audit" in sys.modules:
        del sys.modules["dfir_audit"]
    from dfir_audit import AuditLogger
    audit_path = tmp_path / "audit.jsonl"

    big_input = {"data": "x" * 10000, "more": list(range(500))}
    logger_a = AuditLogger(audit_path)
    h1 = logger_a.log(tool_name="dummy_tool", inputs=big_input,
                       output={"ok": True}, iteration=1,
                       token_count_in=42, token_count_out=7,
                       finding_ids=None)
    assert audit_path.stat().st_size > 4096, \
        f"expected entry > 4KB, got {audit_path.stat().st_size}"

    logger_b = AuditLogger(audit_path)
    h2 = logger_b.log(tool_name="next_tool", inputs={"x": 1},
                       output={"ok": True}, iteration=2,
                       token_count_in=10, token_count_out=5,
                       finding_ids=None)

    ok, msg = AuditLogger.verify(audit_path)
    assert ok is True, \
        f"chain verification failed across large-entry resume: {msg}"

    assert h2 != h1


if __name__ == "__main__":
    test_short_max_iterations_does_not_crash_report()
    print("test_short_max_iterations_does_not_crash_report OK")
    import pytest
    rc = pytest.main([__file__, "-v", "--tb=short"])
    sys.exit(rc)
