"""Dispatch each public external adapter without looking up or running real tools."""

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import Mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dfir_mcp" / "src"))

from dfir_mcp.sift_adapters import _common

import dfir_mcp

PLUGINS = {
    "windows_pslist": "windows.pslist.PsList",
    "windows_pstree": "windows.pstree.PsTree",
    "windows_psscan": "windows.psscan.PsScan",
    "windows_cmdline": "windows.cmdline.CmdLine",
    "windows_netscan": "windows.netscan.NetScan",
    "windows_malfind": "windows.malfind.Malfind",
    "windows_dlllist": "windows.dlllist.DllList",
    "windows_svcscan": "windows.svcscan.SvcScan",
    "windows_runkey": "windows.registry.printkey.PrintKey",
    "linux_pslist": "linux.pslist.PsList",
    "linux_bash": "linux.bash.Bash",
    "mac_bash": "mac.bash.Bash",
}

BINARIES = {
    **{f"sift_vol3_{name}": "vol" for name in PLUGINS},
    "sift_mftecmd_parse": "MFTECmd",
    "sift_mftecmd_timestomp": "MFTECmd",
    "sift_evtxecmd_parse": "EvtxECmd",
    "sift_evtxecmd_filter_eids": "EvtxECmd",
    "sift_pecmd_parse": "PECmd",
    "sift_pecmd_run_history": "PECmd",
    "sift_recmd_run_batch": "RECmd",
    "sift_recmd_query_key": "RECmd",
    "sift_amcacheparser_parse": "AmcacheParser",
    "sift_yara_scan_file": "yara",
    "sift_yara_scan_dir": "yara",
    "sift_plaso_log2timeline": "log2timeline.py",
    "sift_plaso_psort": "psort.py",
}

SAMPLE = b"synthetic fixture\n"
CSV = "EventId,ExecutableName,RunCount\n100,example,2\n"


def test_all_registered_sift_tools_have_dispatch_cases():
    names = {t["name"] for t in dfir_mcp.list_tools() if t["name"].startswith("sift_")}
    assert names == BINARIES.keys()


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    evidence = tmp_path / "evidence"
    derived = tmp_path / "derived"
    work = tmp_path / "work"
    for folder in (evidence, derived, work):
        folder.mkdir()
    (evidence / "sample.bin").write_bytes(SAMPLE)
    (evidence / "example.yar").write_bytes(SAMPLE)
    (derived / "input.plaso").write_bytes(SAMPLE)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(tempfile, "tempdir", str(work))
    monkeypatch.setattr(dfir_mcp, "EVIDENCE_ROOT", evidence)
    monkeypatch.setenv("DFIR_EVIDENCE_ROOT", str(evidence))
    monkeypatch.setenv("DFIR_DERIVED_ROOT", str(derived))
    for key in list(os.environ):
        if key.startswith("DFIR_") and key.endswith("_BIN"):
            monkeypatch.delenv(key)
    monkeypatch.setattr(_common, "_repo_bin_dirs", list)
    monkeypatch.setattr(shutil, "which", lambda binary: None)
    monkeypatch.setattr(
        subprocess, "Popen", lambda *a, **kw: pytest.fail("real process")
    )
    yield tmp_path
    assert not list(work.iterdir())
    assert {p.name: p.read_bytes() for p in evidence.iterdir()} == {
        "sample.bin": SAMPLE,
        "example.yar": SAMPLE,
    }
    assert (derived / "input.plaso").read_bytes() == SAMPLE


def _arguments(name):
    values = {
        "target_dir": ".",
        "rules_path": "example.yar",
        "key_path": "Software\\Example",
        "storage_path": "input.plaso",
        "output_storage_path": "output.plaso",
    }
    required = dfir_mcp._REGISTRY[name].schema["required"]
    args: dict[str, object] = {k: values.get(k, "sample.bin") for k in required}
    if name == "sift_evtxecmd_filter_eids":
        args["event_ids"] = ["100"]
    return args


@pytest.mark.parametrize("name", BINARIES)
def test_missing_binary(name, sandbox):
    with pytest.raises(_common.SiftToolNotFoundError) as exc:
        dfir_mcp.call_tool(name, _arguments(name))
    assert repr(BINARIES[name]) in str(exc.value)
    assert not (sandbox / "derived" / "output.plaso").exists()


@pytest.mark.parametrize("name", BINARIES)
def test_synthetic_output(name, sandbox, monkeypatch):
    binary = BINARIES[name]
    monkeypatch.setattr(shutil, "which", lambda program: program)

    def simulate(cmd, **kwargs):
        assert isinstance(cmd, list) and cmd[0] == binary
        assert kwargs["timeout"] > 0 and not kwargs.get("shell")
        stdout = CSV
        output = None
        if "--csv" in cmd:
            directory = Path(cmd[cmd.index("--csv") + 1])
            filename = (
                cmd[cmd.index("--csvf") + 1]
                if "--csvf" in cmd
                else "ProgramEntries.csv"
            )
            output = directory / filename
        elif binary == "psort.py":
            output = Path(cmd[cmd.index("-w") + 1])
        elif binary == "log2timeline.py":
            storage = Path(cmd[cmd.index("--storage_file") + 1])
            assert storage == sandbox / "derived" / "output.plaso"
            storage.write_bytes(SAMPLE)
        elif binary == "yara":
            stdout = "Example sample.bin\n"
        if output:
            assert output.resolve().is_relative_to(sandbox / "work")
            output.write_text(CSV, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout, "")

    runner = Mock(side_effect=simulate)
    monkeypatch.setattr(subprocess, "run", runner)
    result = dfir_mcp.call_tool(name, _arguments(name))
    runner.assert_called_once()
    cmd = runner.call_args.args[0]
    meta = result["metadata"]
    assert "error" not in result and "error" not in meta
    if binary == "vol":
        assert meta["plugin"] == PLUGINS[name.removeprefix("sift_vol3_")]
        assert meta["plugin"] in cmd
        assert meta["image_sha256"] == hashlib.sha256(SAMPLE).hexdigest()
        assert meta["row_count"] == 1
    elif binary == "yara":
        assert ("-r" in cmd) == name.endswith("_dir")
        assert result["matches"] == [{"rule": "Example", "path": "sample.bin"}]
    elif binary == "log2timeline.py":
        assert meta["storage_sha256"] == hashlib.sha256(SAMPLE).hexdigest()
    elif name == "sift_recmd_query_key":
        assert result["raw_output"] == CSV
    elif name == "sift_mftecmd_timestomp":
        assert meta["rows_scanned"] == 1 and result["findings"] == []
    elif name == "sift_amcacheparser_parse":
        assert result["amcache_records"]["programs"][0]["ExecutableName"] == "example"
    elif name == "sift_pecmd_run_history":
        assert result["run_history"][0]["run_count"] == 2
    else:
        (rows,) = (v for k, v in result.items() if k != "metadata")
        assert [row["EventId"] for row in rows] == ["100"]
