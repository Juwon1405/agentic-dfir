import sys
from pathlib import Path
SRC = Path(__file__).resolve().parents[1] / "dfir_mcp" / "src"
sys.path.insert(0, str(SRC))

from dfir_mcp import list_tools, call_tool


def test_registered_tools_are_exact_set():
    names = {t["name"] for t in list_tools()}
    expected = {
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
    assert names == expected, f"surface drift: {names ^ expected}"


def test_destructive_functions_are_not_exposed():
    forbidden = ["execute_shell", "write_file", "mount", "umount",
                 "system", "eval", "network_egress", "delete_file"]
    names = {t["name"] for t in list_tools()}
    for f in forbidden:
        assert f not in names


def test_calling_unregistered_function_raises():
    try:
        call_tool("execute_shell", {"cmd": "rm -rf /"})
    except KeyError as e:
        assert "ToolNotFound" in str(e)
        return
    raise AssertionError("should have raised KeyError(ToolNotFound)")


def test_call_tool_validates_advertised_schema():
    for args in (
        {"hive_path": "disk/Windows/AppCompat/Programs/Amcache.hve", "limit": "bad"},
        {"hive_path": "disk/Windows/AppCompat/Programs/Amcache.hve", "limit": 999999},
        {"hive_path": "disk/Windows/AppCompat/Programs/Amcache.hve", "unexpected": True},
        {},
    ):
        try:
            call_tool("get_amcache", args)
        except (TypeError, ValueError):
            continue
        raise AssertionError(f"schema validator accepted malformed args: {args!r}")


if __name__ == "__main__":
    test_registered_tools_are_exact_set(); print("test_registered_tools_are_exact_set OK")
    test_destructive_functions_are_not_exposed(); print("test_destructive_functions_are_not_exposed OK")
    test_calling_unregistered_function_raises(); print("test_calling_unregistered_function_raises OK")
    test_call_tool_validates_advertised_schema(); print("test_call_tool_validates_advertised_schema OK")
