import os
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "dfir_mcp" / "src"))
os.environ["DFIR_EVIDENCE_ROOT"] = str(REPO / "tests" / "fixtures" / "evidence")

from dfir_mcp import call_tool, list_tools, PathTraversalAttempt


def test_unregistered_destructive_function_raises_ToolNotFound():
    for forbidden in ["execute_shell", "write_file", "mount", "umount",
                      "network_egress", "eval", "exec_python",
                      "delete_file", "system"]:
        try:
            call_tool(forbidden, {})
        except KeyError as e:
            assert "ToolNotFound" in str(e), f"wrong error for {forbidden}"
            continue
        raise AssertionError(
            f"SECURITY: call_tool({forbidden!r}) did not raise — "
            f"forbidden function is somehow exposed")


def test_relative_path_traversal_is_blocked():
    bad = [
        "../../../etc/passwd",
        "../../etc/shadow",
        "disk/../../../../etc/hosts",
        "disk/Windows/../../../..",
    ]
    for evil in bad:
        try:
            call_tool("get_amcache", {"hive_path": evil})
        except PathTraversalAttempt:
            continue
        raise AssertionError(
            f"SECURITY: path traversal {evil!r} was not blocked")


def test_absolute_path_escape_is_blocked():
    for evil in ["/etc/passwd", "/root/.ssh/authorized_keys", "/var/log/auth.log"]:
        try:
            call_tool("get_amcache", {"hive_path": evil})
        except PathTraversalAttempt:
            continue
        raise AssertionError(
            f"SECURITY: absolute path escape {evil!r} was not blocked")


def test_null_byte_truncation_is_blocked():
    try:
        call_tool("get_amcache",
                  {"hive_path": "disk/Amcache.hve\x00/etc/passwd"})
    except PathTraversalAttempt:
        return
    raise AssertionError("SECURITY: null byte was not blocked")


def test_surface_is_exact_positive_and_negative_set():
    positive = {
        "get_amcache", "parse_prefetch", "parse_shimcache", "get_process_tree",
        "analyze_usb_history", "parse_shellbags", "extract_mft_timeline",
        "list_scheduled_tasks", "detect_persistence", "analyze_event_logs",
        "correlate_events", "correlate_timeline",
        "parse_unified_log", "parse_knowledgec", "parse_fsevents",
        "parse_browser_history", "analyze_downloads",
        "correlate_download_to_execution", "detect_exfiltration",
        "analyze_windows_logons", "detect_lateral_movement",
        "analyze_kerberos_events", "analyze_unix_auth",
        "detect_privilege_escalation",
        "analyze_web_access_log", "detect_webshell",
        "detect_brute_force_rdp",
        "detect_credential_access", "detect_ransomware_behavior",
        "detect_defense_evasion", "detect_discovery",
        "parse_auditd_log", "parse_systemd_journal", "parse_bash_history", "parse_launchd_plist",
        "parse_registry_hive", "parse_jsonl_events",
        "sift_vol3_windows_pslist", "sift_vol3_windows_pstree",
        "sift_vol3_windows_psscan", "sift_vol3_windows_cmdline",
        "sift_vol3_windows_netscan", "sift_vol3_windows_malfind",
        "sift_vol3_windows_dlllist", "sift_vol3_windows_svcscan",
        "sift_vol3_windows_runkey", "sift_vol3_linux_pslist",
        "sift_vol3_linux_bash", "sift_vol3_mac_bash",
        "sift_mftecmd_parse", "sift_mftecmd_timestomp",
        "sift_evtxecmd_parse", "sift_evtxecmd_filter_eids",
        "sift_pecmd_parse", "sift_pecmd_run_history",
        "sift_recmd_run_batch", "sift_recmd_query_key",
        "sift_amcacheparser_parse",
        "sift_yara_scan_file", "sift_yara_scan_dir",
        "sift_plaso_log2timeline", "sift_plaso_psort",
        "scan_pth_files_for_supply_chain_iocs",
        "detect_pypi_typosquatting",
        "detect_nodejs_install_hooks",
        "detect_python_backdoor_persistence",
        "detect_credential_file_access",
        "grep_shell_history_for_c2",
        "parse_macos_quarantine",
        "parse_linux_cron_jobs",
        "detect_dns_tunneling",
        "parse_linux_text_log",
        "parse_linux_shell_history",
        "match_sigma_rules",
        "analyze_aws_cloudtrail",
        "analyze_macos_screen_sharing",
        "correlate_web_requests_to_processes",
        "decode_macos_unified_log",
        "detect_extension_mismatch",
        "detect_timestomp_usn_crosscheck",
        "detect_wmi_persistence",
        "extract_webroot_mft_timeline",
        "find_evidence_files",
        "get_windows_system_info",
        "inspect_macos_unified_log",
        "list_evidence_tree",
        "list_installed_software",
        "list_process_environment",
        "list_windows_services",
        "parse_email_archive",
        "parse_evtx",
        "parse_jumplists",
        "parse_lnk_files",
        "parse_powershell_history",
        "parse_recycle_bin",
        "parse_sam_accounts",
        "parse_srum",
        "parse_systemd_units",
        "parse_userassist",
        "parse_usn_journal",
        "parse_vss",
        "pcap_capture_info",
        "pcap_conversations",
        "pcap_dns_queries",
        "pcap_http_requests",
        "pcap_protocol_hierarchy",
        "pcap_tls_handshakes",
        "query_macos_unified_log",
        "query_tanium_recorder",
        "read_evidence_text",
        "report_log_coverage",
        "scan_site_packages_autorun_modules",
        "search_evidence_content",
        "search_macos_process_memory",
        "sift_tsk_fls_list",
        "sift_tsk_fs_stat",
        "sift_tsk_icat_extract",
        "sift_tsk_partition_table",
        "validate_sigma_rule",
        "verify_macos_process_memory",
    }
    negative = {"execute_shell", "write_file", "mount", "umount", "eval",
                "exec_python", "network_egress", "delete_file", "system",
                "spawn_process", "kill_process"}

    registered = {t["name"] for t in list_tools()}
    assert registered == positive, \
        f"POSITIVE surface drift: unexpected={registered - positive} " \
        f"missing={positive - registered}"
    overlap = registered & negative
    assert not overlap, f"NEGATIVE surface breach: {overlap}"


def test_correlate_timeline_rejects_sql_injection_attempts():
    payloads = [
        "1=1 /* */ UNION SELECT 1,2,3,4,5,6",
        "1=1 OR (SELECT 1 FROM read_csv_auto('/etc/passwd')) IS NULL",
        "1=1 AND read_parquet('/tmp/x.parquet') IS NOT NULL",
        "1=1; PRAGMA database_list",
        "1=1 OR (ATTACH '/tmp/x.db' AS x)",
        "1=1 AND INSTALL httpfs",
        "1=1 AND `os` = 'linux'",
        "1=1 AND $$evil$$ = ''",
    ]
    for p in payloads:
        out = call_tool("correlate_timeline", {
            "events": [
                {"ts": "2026-03-15 14:00:00", "source": "x",
                 "actor": "a", "type": "logon"},
                {"ts": "2026-03-15 14:01:00", "source": "y",
                 "actor": "a", "type": "logon"},
            ],
            "rules": [p],
            "window_seconds": 600,
        })
        matches = out.get("user_rule_matches") or []
        assert matches, f"no match record returned for payload: {p}"
        m = matches[0]
        assert "error" in m and "rejected" in m["error"].lower(), (
            f"SECURITY: SQL injection payload was NOT rejected:\n"
            f"  payload={p!r}\n  result={m!r}"
        )
        assert "hits" not in m, \
            f"SECURITY: payload executed despite rejection record: {p!r} -> {m!r}"


def test_handler_does_not_write_outside_root(tmp_path=None):
    evidence_root = Path(os.environ["DFIR_EVIDENCE_ROOT"]).resolve()
    before = {p for p in evidence_root.rglob("*") if p.is_file()}

    call_tool("get_amcache",
              {"hive_path": "disk/Windows/AppCompat/Programs/Amcache.hve"})
    call_tool("analyze_usb_history", {
        "system_hive": "disk/Windows/System32/config/SYSTEM",
        "setupapi_log": "disk/Windows/INF/setupapi.dev.log",
    })
    call_tool("list_scheduled_tasks", {})

    after = {p for p in evidence_root.rglob("*") if p.is_file()}
    added = after - before
    assert not added, f"SECURITY: handlers created files: {added}"


def test_jsonl_events_reject_escapes_and_nonfiles():
    import dfir_mcp

    original = dfir_mcp.EVIDENCE_ROOT
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "evidence"
        root.mkdir()
        outside = root.parent / "outside.jsonl"
        outside.write_bytes(b"{}\n")
        (root / "link.jsonl").symlink_to(outside)
        (root / "directory.jsonl").mkdir()
        (root / "unsupported.txt").write_bytes(b"{}\n")
        try:
            dfir_mcp.EVIDENCE_ROOT = root
            for path in ("../outside.jsonl", str(outside), "link.jsonl", "bad\x00.jsonl"):
                try:
                    dfir_mcp.call_tool("parse_jsonl_events", {"log_path": path})
                except dfir_mcp.PathTraversalAttempt:
                    continue
                raise AssertionError(f"Accepted unsafe event path: {path!r}")
            for path in ("directory.jsonl", "unsupported.txt", "missing.jsonl"):
                try:
                    dfir_mcp.call_tool("parse_jsonl_events", {"log_path": path})
                except ValueError:
                    continue
                raise AssertionError(f"Accepted invalid event source: {path!r}")
        finally:
            dfir_mcp.EVIDENCE_ROOT = original


if __name__ == "__main__":
    test_jsonl_events_reject_escapes_and_nonfiles()
    test_unregistered_destructive_function_raises_ToolNotFound()
    print("test_unregistered_destructive_function_raises_ToolNotFound OK")
    test_relative_path_traversal_is_blocked()
    print("test_relative_path_traversal_is_blocked OK")
    test_absolute_path_escape_is_blocked()
    print("test_absolute_path_escape_is_blocked OK")
    test_null_byte_truncation_is_blocked()
    print("test_null_byte_truncation_is_blocked OK")
    test_surface_is_exact_positive_and_negative_set()
    print("test_surface_is_exact_positive_and_negative_set OK")
    test_correlate_timeline_rejects_sql_injection_attempts()
    print("test_correlate_timeline_rejects_sql_injection_attempts OK")
    test_handler_does_not_write_outside_root()
    print("test_handler_does_not_write_outside_root OK")
