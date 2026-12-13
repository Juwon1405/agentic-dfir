import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "dfir_mcp" / "src"))
os.environ["DFIR_EVIDENCE_ROOT"] = str(REPO / "tests" / "fixtures" / "evidence")

from dfir_mcp import call_tool, list_tools
from dfir_mcp import sift_adapters
from dfir_mcp.sift_adapters._common import (
    SiftToolFailedError,
    SiftToolNotFoundError,
    safe_evidence_input,
)
from dfir_mcp.sift_adapters.plaso import _safe_derived_path
from dfir_mcp import PathTraversalAttempt


EXPECTED_SIFT_TOOLS = {
    "sift_vol3_windows_pslist",
    "sift_vol3_windows_pstree",
    "sift_vol3_windows_psscan",
    "sift_vol3_windows_cmdline",
    "sift_vol3_windows_netscan",
    "sift_vol3_windows_malfind",
    "sift_vol3_windows_dlllist",
    "sift_vol3_windows_svcscan",
    "sift_vol3_windows_runkey",
    "sift_vol3_linux_pslist",
    "sift_vol3_linux_bash",
    "sift_vol3_mac_bash",
    "sift_mftecmd_parse",
    "sift_mftecmd_timestomp",
    "sift_evtxecmd_parse",
    "sift_evtxecmd_filter_eids",
    "sift_pecmd_parse",
    "sift_pecmd_run_history",
    "sift_recmd_run_batch",
    "sift_recmd_query_key",
    "sift_amcacheparser_parse",
    "sift_yara_scan_file",
    "sift_yara_scan_dir",
    "sift_plaso_log2timeline",
    "sift_plaso_psort",
    "sift_tsk_fls_list",
    "sift_tsk_fs_stat",
    "sift_tsk_icat_extract",
    "sift_tsk_partition_table",
}


def test_all_sift_adapters_registered():
    registered = {t["name"] for t in list_tools()}
    missing = EXPECTED_SIFT_TOOLS - registered
    assert not missing, f"Adapters not registered: {sorted(missing)}"


def test_sift_adapters_dont_clobber_native_tools():
    registered = [t["name"] for t in list_tools()]
    assert len(registered) == len(set(registered))
    sift_count = sum(1 for n in registered if n.startswith("sift_"))
    assert sift_count == len(EXPECTED_SIFT_TOOLS)


def test_each_sift_adapter_has_valid_schema():
    for tool_def in list_tools():
        if not tool_def["name"].startswith("sift_"):
            continue
        schema = tool_def["inputSchema"]
        assert isinstance(schema, dict), f"{tool_def['name']}: schema not dict"
        assert schema.get("type") == "object", f"{tool_def['name']}: type != object"
        assert "properties" in schema, f"{tool_def['name']}: missing properties"
        for prop_name, prop_def in schema["properties"].items():
            assert isinstance(prop_def, dict)
            assert "type" in prop_def, f"{tool_def['name']}.{prop_name}: missing type"


def test_path_traversal_blocked_in_sift_adapters():
    for malicious in ["../etc/passwd", "/etc/shadow", "..\\..\\Windows\\System32"]:
        try:
            safe_evidence_input(malicious)
            raise AssertionError(f"safe_evidence_input accepted {malicious!r}")
        except PathTraversalAttempt:
            pass
        except FileNotFoundError:
            pass


def test_null_byte_blocked_in_sift_adapters():
    try:
        safe_evidence_input("evidence\x00../etc/passwd")
        raise AssertionError("null byte path accepted")
    except PathTraversalAttempt:
        pass


def test_plaso_storage_uses_derived_root_not_evidence_root(tmp_path):
    old = os.environ.get("DFIR_DERIVED_ROOT")
    os.environ["DFIR_DERIVED_ROOT"] = str(tmp_path / "derived")
    try:
        out = _safe_derived_path("case-01/timeline.plaso")
        assert out == (tmp_path / "derived" / "case-01" / "timeline.plaso").resolve()
        assert not str(out).startswith(str((REPO / "tests" / "fixtures" / "evidence").resolve()))

        for bad in ("../timeline.plaso", "/tmp/outside.plaso"):
            try:
                _safe_derived_path(bad)
                raise AssertionError(f"derived path accepted unsafe value: {bad!r}")
            except PathTraversalAttempt:
                pass
    finally:
        if old is None:
            os.environ.pop("DFIR_DERIVED_ROOT", None)
        else:
            os.environ["DFIR_DERIVED_ROOT"] = old


def test_missing_tool_raises_clean_error():
    original = os.environ.get("DFIR_VOLATILITY3_BIN")
    os.environ["DFIR_VOLATILITY3_BIN"] = "/nonexistent/vol-binary-XYZ"
    try:
        sample_evtx = REPO / "tests" / "fixtures" / "evidence"
        try:
            call_tool("sift_vol3_windows_pslist",
                      {"image_path": "memory/sample.raw"})
        except SiftToolNotFoundError as e:
            assert "DFIR_VOLATILITY3_BIN" in str(e) or "executable" in str(e)
        except (PathTraversalAttempt, FileNotFoundError):
            pass
    finally:
        if original is None:
            os.environ.pop("DFIR_VOLATILITY3_BIN", None)
        else:
            os.environ["DFIR_VOLATILITY3_BIN"] = original


def test_sift_adapter_count_matches_documentation():
    registered = [t["name"] for t in list_tools() if t["name"].startswith("sift_")]
    assert len(registered) == 29, (
        f"external adapter count drifted to {len(registered)}. "
        f"Update README.md, CHANGELOG.md, and Wiki accordingly. "
        f"Tools: {sorted(registered)}"
    )


def test_total_tool_count_native_plus_sift():
    all_tools = [t["name"] for t in list_tools()]
    native = [t for t in all_tools if not t.startswith(("sift_","pcap_"))]
    assert len(native) == 85, f"Native tool count drifted to {len(native)} (expected 85)"


if __name__ == "__main__":
    test_all_sift_adapters_registered()
    test_sift_adapters_dont_clobber_native_tools()
    test_each_sift_adapter_has_valid_schema()
    test_path_traversal_blocked_in_sift_adapters()
    test_null_byte_blocked_in_sift_adapters()
    test_missing_tool_raises_clean_error()
    test_sift_adapter_count_matches_documentation()
    test_total_tool_count_native_plus_sift()
    print("✓ All external adapter tests passed")
