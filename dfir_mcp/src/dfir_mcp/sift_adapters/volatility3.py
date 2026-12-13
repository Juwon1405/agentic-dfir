from __future__ import annotations

import csv
import io
from typing import Any

from dfir_mcp import tool

from ._common import (
    SubprocessResult,
    _sha256,
    _which,
    run_tool,
    safe_evidence_input,
)

VOL_TIMEOUT_SECONDS = 1200


def _vol_bin() -> str:
    return _which("vol", env_var="DFIR_VOLATILITY3_BIN")


def _run_vol_plugin(
    image_path: str,
    plugin: str,
    extra_args: list[str] | None = None,
    timeout: int = VOL_TIMEOUT_SECONDS,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    sample = safe_evidence_input(image_path)
    sample_sha = _sha256(sample)

    cmd = [
        _vol_bin(),
        "-q",
        "-r", "csv",
        "-f", str(sample),
        plugin,
    ]
    if extra_args:
        cmd.extend(extra_args)

    result: SubprocessResult = run_tool(cmd, timeout=timeout)

    rows: list[dict[str, Any]] = []
    if result.stdout.strip():
        try:
            reader = csv.DictReader(io.StringIO(result.stdout))
            rows = [dict(r) for r in reader]
        except csv.Error:
            rows = [{"line": line} for line in result.stdout.splitlines() if line.strip()]

    metadata = {
        "plugin": plugin,
        "image_path": image_path,
        "image_sha256": sample_sha,
        "row_count": len(rows),
        "duration_ms": result.duration_ms,
        "tool": "volatility3",
    }
    return rows, metadata



@tool(
    name="sift_vol3_windows_pslist",
    description=(
        "List active processes from a Windows memory image (Volatility 3 "
        "windows.pslist.PsList plugin). Returns PID, PPID, ImageFileName, "
        "Offset(V), Threads, Handles, SessionId, Wow64, CreateTime, ExitTime."
    ),
    schema={
        "type": "object",
        "properties": {
            "image_path": {"type": "string", "description": "Path to .raw / .vmem / .dmp memory image"},
        },
        "required": ["image_path"],
    },
)
def sift_vol3_windows_pslist(image_path: str) -> dict[str, Any]:
    rows, meta = _run_vol_plugin(image_path, "windows.pslist.PsList")
    return {"processes": rows, "metadata": meta}


@tool(
    name="sift_vol3_windows_pstree",
    description=(
        "Process tree (parent → child) from Windows memory image. Use this "
        "before pslist if you suspect injection / unusual parent chains "
        "(e.g. cmd.exe parented by WINWORD.EXE)."
    ),
    schema={
        "type": "object",
        "properties": {"image_path": {"type": "string"}},
        "required": ["image_path"],
    },
)
def sift_vol3_windows_pstree(image_path: str) -> dict[str, Any]:
    rows, meta = _run_vol_plugin(image_path, "windows.pstree.PsTree")
    return {"process_tree": rows, "metadata": meta}


@tool(
    name="sift_vol3_windows_psscan",
    description=(
        "Pool-tag scan for hidden processes (DKOM / unlinked _EPROCESS). "
        "Diff against pslist — anything in psscan but NOT pslist is "
        "high-confidence rootkit signal."
    ),
    schema={
        "type": "object",
        "properties": {"image_path": {"type": "string"}},
        "required": ["image_path"],
    },
)
def sift_vol3_windows_psscan(image_path: str) -> dict[str, Any]:
    rows, meta = _run_vol_plugin(image_path, "windows.psscan.PsScan")
    return {"processes": rows, "metadata": meta}


@tool(
    name="sift_vol3_windows_cmdline",
    description=(
        "Per-process command line. Critical for surfacing -EncodedCommand "
        "PowerShell, comsvcs.dll MiniDump (LSASS), and other LotL signatures."
    ),
    schema={
        "type": "object",
        "properties": {"image_path": {"type": "string"}},
        "required": ["image_path"],
    },
)
def sift_vol3_windows_cmdline(image_path: str) -> dict[str, Any]:
    rows, meta = _run_vol_plugin(image_path, "windows.cmdline.CmdLine")
    return {"command_lines": rows, "metadata": meta}


@tool(
    name="sift_vol3_windows_netscan",
    description=(
        "Active TCP/UDP connections, sockets, listeners. Cross-reference "
        "ForeignAddr with threat intel for C2 / exfil detection."
    ),
    schema={
        "type": "object",
        "properties": {"image_path": {"type": "string"}},
        "required": ["image_path"],
    },
)
def sift_vol3_windows_netscan(image_path: str) -> dict[str, Any]:
    rows, meta = _run_vol_plugin(image_path, "windows.netscan.NetScan")
    return {"connections": rows, "metadata": meta}


@tool(
    name="sift_vol3_windows_malfind",
    description=(
        "Find RWX (read+write+execute) memory regions — process injection / "
        "reflective DLL signal. Each finding includes hex dump start. Look "
        "for MZ headers in injected regions."
    ),
    schema={
        "type": "object",
        "properties": {"image_path": {"type": "string"}},
        "required": ["image_path"],
    },
)
def sift_vol3_windows_malfind(image_path: str) -> dict[str, Any]:
    rows, meta = _run_vol_plugin(image_path, "windows.malfind.Malfind")
    return {"injected_regions": rows, "metadata": meta}


@tool(
    name="sift_vol3_windows_dlllist",
    description=(
        "Loaded DLLs per process. Filter by --pid for a specific process. "
        "Suspicious: DLLs in %TEMP%, %APPDATA%, or unsigned in system processes."
    ),
    schema={
        "type": "object",
        "properties": {
            "image_path": {"type": "string"},
            "pid": {"type": "integer", "description": "Filter to specific PID"},
        },
        "required": ["image_path"],
    },
)
def sift_vol3_windows_dlllist(image_path: str, pid: int | None = None) -> dict[str, Any]:
    extra = ["--pid", str(pid)] if pid is not None else None
    rows, meta = _run_vol_plugin(image_path, "windows.dlllist.DllList", extra)
    return {"dlls": rows, "metadata": meta}


@tool(
    name="sift_vol3_windows_svcscan",
    description=(
        "Windows services in memory. Persistence + lateral movement signal. "
        "Look for random 8-char service names (PsExec) or paths in non-standard locations."
    ),
    schema={
        "type": "object",
        "properties": {"image_path": {"type": "string"}},
        "required": ["image_path"],
    },
)
def sift_vol3_windows_svcscan(image_path: str) -> dict[str, Any]:
    rows, meta = _run_vol_plugin(image_path, "windows.svcscan.SvcScan")
    return {"services": rows, "metadata": meta}


@tool(
    name="sift_vol3_windows_runkey",
    description=(
        "Read the Run / RunOnce registry keys from memory hives. Persistence "
        "via Software\\Microsoft\\Windows\\CurrentVersion\\Run is one of the "
        "top 5 Windows persistence mechanisms."
    ),
    schema={
        "type": "object",
        "properties": {
            "image_path": {"type": "string"},
            "key": {
                "type": "string",
                "default": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "description": "Registry key path",
            },
        },
        "required": ["image_path"],
    },
)
def sift_vol3_windows_runkey(
    image_path: str,
    key: str = r"Software\Microsoft\Windows\CurrentVersion\Run",
) -> dict[str, Any]:
    extra = ["--key", key]
    rows, meta = _run_vol_plugin(
        image_path, "windows.registry.printkey.PrintKey", extra
    )
    meta["registry_key"] = key
    return {"registry_values": rows, "metadata": meta}



@tool(
    name="sift_vol3_linux_pslist",
    description="List active Linux processes from a memory image.",
    schema={
        "type": "object",
        "properties": {"image_path": {"type": "string"}},
        "required": ["image_path"],
    },
)
def sift_vol3_linux_pslist(image_path: str) -> dict[str, Any]:
    rows, meta = _run_vol_plugin(image_path, "linux.pslist.PsList")
    return {"processes": rows, "metadata": meta}


@tool(
    name="sift_vol3_linux_bash",
    description=(
        "Recover bash history from a Linux memory image. Catches attackers "
        "who deleted ~/.bash_history — the in-memory copy survives."
    ),
    schema={
        "type": "object",
        "properties": {"image_path": {"type": "string"}},
        "required": ["image_path"],
    },
)
def sift_vol3_linux_bash(image_path: str) -> dict[str, Any]:
    rows, meta = _run_vol_plugin(image_path, "linux.bash.Bash")
    return {"bash_history": rows, "metadata": meta}



@tool(
    name="sift_vol3_mac_bash",
    description=(
        "Recover bash history from a macOS memory image. Same in-memory "
        "recovery technique as Linux — catches deleted ~/.bash_history."
    ),
    schema={
        "type": "object",
        "properties": {"image_path": {"type": "string"}},
        "required": ["image_path"],
    },
)
def sift_vol3_mac_bash(image_path: str) -> dict[str, Any]:
    rows, meta = _run_vol_plugin(image_path, "mac.bash.Bash")
    return {"bash_history": rows, "metadata": meta}
