import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "dfir_mcp" / "src"))
os.environ["DFIR_EVIDENCE_ROOT"] = str(ROOT / "tests" / "fixtures" / "evidence")

from dfir_mcp import call_tool
import dfir_mcp as _dm

_dm.EVIDENCE_ROOT = Path(os.environ["DFIR_EVIDENCE_ROOT"])



def test_parse_linux_text_log_auditd_fixture():
    r = call_tool("parse_linux_text_log", {"log_path": "linux/auditd_sample.txt"})
    assert "error" not in r, r
    assert r["lines_examined"] >= 12
    assert r["records_parsed"] >= 12
    assert r["formats"].get("auditd", 0) >= 12
    rules = {h["rule"] for h in r["suspicious_hits"]}
    assert "sensitive_file_access" in rules
    assert r["max_severity"] in ("high", "critical")


def test_parse_linux_text_log_missing_file():
    r = call_tool("parse_linux_text_log", {"log_path": "linux/this-does-not-exist.log"})
    assert r.get("error") == "file_not_found"


def test_parse_linux_text_log_http_access_format(tmp_path, monkeypatch):
    log = ROOT / "tests" / "fixtures" / "evidence" / "linux" / "_pytest_http.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(
        '10.0.0.1 - - [15/Mar/2026:14:15:08 +0900] "GET /admin/../../etc/passwd HTTP/1.1" 200 4096 "-" "Nikto/2.1.6"\n'
        '10.0.0.2 - alice [15/Mar/2026:14:16:30 +0900] "POST /login HTTP/1.1" 401 234 "https://example.com" "Mozilla/5.0"\n'
    )
    try:
        r = call_tool("parse_linux_text_log", {"log_path": "linux/_pytest_http.log"})
        assert "error" not in r
        assert r["records_parsed"] == 2
        assert r["formats"].get("http_access") == 2
        rules = {h["rule"] for h in r["suspicious_hits"]}
        assert "path_traversal_attempt" in rules
        assert "sensitive_file_access" in rules
        assert "scanner_user_agent" in rules
    finally:
        log.unlink(missing_ok=True)



def test_parse_linux_shell_history_with_timestamps():
    r = call_tool("parse_linux_shell_history", {"history_path": "linux/bash_history"})
    assert "error" not in r, r
    assert r["total_commands"] >= 10
    assert r["has_timestamps"] is True
    rules = {h["rule"] for h in r["suspicious_hits"]}
    assert "sensitive_file_read" in rules
    assert "background_exec_from_world_writable" in rules
    assert "ssh_key_persistence" in rules
    assert "shell_history_cleared" in rules
    assert r["max_severity"] in ("high", "critical")


def test_parse_linux_shell_history_missing_file():
    r = call_tool("parse_linux_shell_history",
                  {"history_path": "linux/nonexistent_history"})
    assert r.get("error") == "file_not_found"


def test_parse_linux_shell_history_each_entry_has_required_keys():
    r = call_tool("parse_linux_shell_history", {"history_path": "linux/bash_history"})
    for h in r["suspicious_hits"][:5]:
        for key in ("rule", "technique", "severity", "command", "line"):
            assert key in h, f"hit missing {key}: {h}"



def test_parse_linux_text_log_path_traversal_rejected():
    os.environ["DFIR_EVIDENCE_ROOT"] = str(ROOT / "tests" / "fixtures" / "evidence")
    from dfir_mcp import PathTraversalAttempt, call_tool as _ct
    try:
        _ct("parse_linux_text_log", {"log_path": "../../../../../etc/passwd"})
    except PathTraversalAttempt:
        return
    except Exception as exc:
        if isinstance(exc, Exception) and "escapes evidence root" in str(exc):
            return
        raise
    raise AssertionError("path traversal should have been rejected")
