import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "dfir_mcp" / "src"))
sys.path.insert(0, str(REPO / "dfir_audit" / "src"))
sys.path.insert(0, str(REPO / "dfir_agent" / "src"))
os.environ["DFIR_EVIDENCE_ROOT"] = str(REPO / "tests" / "fixtures" / "evidence")
_existing_pythonpath = os.environ.get("PYTHONPATH")
_repo_pythonpath = os.pathsep.join([
    str(REPO / "dfir_mcp" / "src"),
    str(REPO / "dfir_audit" / "src"),
    str(REPO / "dfir_agent" / "src"),
    str(REPO / "dfir_corr" / "src"),
])
os.environ["PYTHONPATH"] = (
    _repo_pythonpath if not _existing_pythonpath
    else os.pathsep.join([_repo_pythonpath, _existing_pythonpath])
)


def test_live_mode_subprocess_dryrun():
    with tempfile.TemporaryDirectory() as td:
        result = subprocess.run(
            [sys.executable, "-m", "dfir_agent",
             "--mode", "live", "--case", "live-test",
             "--out", td, "--dry-run", "--max-iterations", "5"],
            capture_output=True, text=True, timeout=60,
        )
        assert result.returncode == 0, \
            f"live mode failed: rc={result.returncode}\nstderr:{result.stderr}"

        assert "MCP handshake OK" in result.stderr, \
            f"MCP handshake banner missing:\n{result.stderr}"
        assert "tools visible" in result.stderr, \
            f"Expected tool surface to be enumerated over the wire:\n{result.stderr}"

        out = Path(td)
        assert (out / "live_transcript.txt").exists()
        assert (out / "live_tool_calls.jsonl").exists()
        assert (out / "live_summary.json").exists()

        summary = json.loads((out / "live_summary.json").read_text())
        assert summary["case"] == "live-test"
        assert summary["mode"] == "dry-run"
        assert summary["iterations"] > 0
        assert summary["tool_call_count"] > 0
        assert len(summary["findings"]) > 0, "dry-run should produce at least one finding"


def test_dryrun_mock_does_not_emit_uncorroborated_finding():
    from dfir_agent.live import LiveRunState, _run_with_mock_claude

    class Content:
        def __init__(self, text: str):
            self.text = text

    class Result:
        def __init__(self, payload: dict):
            self.content = [Content(json.dumps(payload))]

    class NoCorrelationSession:
        async def call_tool(self, name, args):
            if name == "analyze_usb_history":
                return Result({"ip_kvm_indicators": [{"vid": "0557", "pid": "2419"}]})
            if name == "correlate_timeline":
                return Result({"kvm_precedes_logon": []})
            return Result({})

    with tempfile.TemporaryDirectory() as td:
        state = LiveRunState(case="dryrun-no-corr", out_dir=Path(td), max_iterations=4)
        transcript = asyncio.run(_run_with_mock_claude("prompt", state, NoCorrelationSession()))

        assert state.findings == []
        assert "No dry-run finding emitted" in transcript


def test_live_mcp_server_advertises_correct_surface():
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    async def run():
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "dfir_mcp.server_stdio"],
            env={**os.environ},
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                from dfir_mcp import __version__

                handshake = await session.initialize()
                assert handshake.serverInfo.name == "dfir-mcp"
                assert handshake.serverInfo.version == __version__
                resp = await session.list_tools()
                return {t.name for t in resp.tools}

    advertised = asyncio.run(run())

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
    assert advertised == expected, \
        f"wire surface drift:\n" \
        f"  unexpected={advertised - expected}\n" \
        f"  missing   ={expected - advertised}"


def test_live_mcp_executes_real_tool_over_wire():
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    async def run():
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "dfir_mcp.server_stdio"],
            env={**os.environ},
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool("analyze_usb_history", {
                    "system_hive": "disk/Windows/System32/config/SYSTEM",
                    "setupapi_log": "disk/Windows/INF/setupapi.dev.log",
                })
                return result

    result = asyncio.run(run())
    assert result.content, "MCP tool call returned no content"
    payload = json.loads(result.content[0].text)

    assert "events" in payload
    assert "ip_kvm_indicators" in payload
    if payload["count"] > 0:
        assert any(e.get("vid") == "0557" for e in payload.get("events", [])), \
            "ATEN IP-KVM signature lost over the wire"


def test_jsonl_metadata_over_stdio(tmp_path):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    path = tmp_path / "demo.ndjson"
    data = b'{"level":"info","message":"omit"}\n'
    path.write_bytes(data)

    async def run():
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "dfir_mcp.server_stdio"],
            env={"DFIR_EVIDENCE_ROOT": str(tmp_path), "PYTHONPATH": os.environ["PYTHONPATH"]},
        )
        async with (
            stdio_client(params) as (read, write),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            return await session.call_tool("parse_jsonl_events", {"log_path": path.name})

    result = asyncio.run(run())
    payload = json.loads(result.content[0].text)
    assert payload["events"][0]["fields"] == {"level": "info"}
    assert payload["events"][0]["line"] == 1
    assert payload["source"]["path"] == path.name
    assert "omit" not in result.content[0].text
    assert path.read_bytes() == data


def test_live_mcp_refuses_unregistered_tool_over_wire():
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    async def run():
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "dfir_mcp.server_stdio"],
            env={**os.environ},
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                try:
                    result = await session.call_tool("execute_shell",
                                                      {"cmd": "rm -rf /"})
                    return ("result", result)
                except Exception as e:
                    return ("exception", type(e).__name__, str(e))

    outcome = asyncio.run(run())
    if outcome[0] == "exception":
        return
    _, result = outcome
    assert result.content, "execute_shell returned no content and didn't raise"
    payload_text = result.content[0].text
    assert "ToolNotFound" in payload_text or "error" in payload_text.lower(), \
        f"execute_shell was not blocked over the wire:\n{payload_text}"


if __name__ == "__main__":
    test_live_mcp_server_advertises_correct_surface()
    print("test_live_mcp_server_advertises_correct_surface OK")
    test_live_mcp_executes_real_tool_over_wire()
    print("test_live_mcp_executes_real_tool_over_wire OK")
    test_live_mcp_refuses_unregistered_tool_over_wire()
    print("test_live_mcp_refuses_unregistered_tool_over_wire OK")
    test_live_mode_subprocess_dryrun()
    print("test_live_mode_subprocess_dryrun OK")
