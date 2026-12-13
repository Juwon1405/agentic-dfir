from __future__ import annotations

import csv
from typing import Any

from dfir_mcp import tool

from ._common import (
    _sha256,
    _tempdir,
    _which,
    run_tool,
    safe_evidence_input,
)

EVTXECMD_TIMEOUT_SECONDS = 1800


def _evtxecmd_bin() -> str:
    return _which("EvtxECmd", env_var="DFIR_EVTXECMD_BIN")


def _run_evtxecmd(evtx_path: str, csv_filename: str = "evtx.csv",
                  max_rows: int | None = None,
                  row_filter=None) -> dict[str, Any]:
    sample = safe_evidence_input(evtx_path)
    sample_sha = _sha256(sample) if sample.is_file() else None

    with _tempdir(prefix="dfir-evtxecmd-") as workdir:
        out_csv = workdir / csv_filename
        flag = "-d" if sample.is_dir() else "-f"
        cmd = [
            _evtxecmd_bin(),
            flag, str(sample),
            "--csv", str(workdir),
            "--csvf", csv_filename,
        ]
        result = run_tool(cmd, timeout=EVTXECMD_TIMEOUT_SECONDS,
                          capture_files=[out_csv])

        if not out_csv.is_file():
            return {
                "rows": [],
                "total_scanned": 0,
                "truncated": False,
                "stderr_tail": result.stderr[-500:],
                "duration_ms": result.duration_ms,
                "csv_sha256": None,
                "evtx_sha256": sample_sha,
            }

        rows: list[dict[str, Any]] = []
        total_scanned = 0
        truncated = False
        with out_csv.open("r", encoding="utf-8", errors="replace") as fh:
            reader = csv.DictReader(fh)
            for r in reader:
                total_scanned += 1
                if row_filter is not None and not row_filter(r):
                    continue
                if max_rows is None or len(rows) < max_rows:
                    rows.append(dict(r))
                elif max_rows is not None:
                    truncated = True
                    if row_filter is None:
                        break

        return {
            "rows": rows,
            "total_scanned": total_scanned,
            "truncated": truncated,
            "duration_ms": result.duration_ms,
            "csv_sha256": result.output_files.get(str(out_csv)),
            "evtx_sha256": sample_sha,
        }


@tool(
    name="sift_evtxecmd_parse",
    description=(
        "Parse Windows EVTX file(s) via EvtxECmd. Accepts a single .evtx file "
        "or a directory. Returns structured event rows with TimeCreated, "
        "EventID, Channel, Computer, EventData, etc."
    ),
    schema={
        "type": "object",
        "properties": {
            "evtx_path": {
                "type": "string",
                "description": "Path to .evtx file or directory of .evtx files",
            },
            "limit": {
                "type": "integer", "default": 10000,
                "description": "Max events to return",
            },
        },
        "required": ["evtx_path"],
    },
)
def sift_evtxecmd_parse(evtx_path: str, limit: int = 10000) -> dict[str, Any]:
    parsed = _run_evtxecmd(evtx_path, max_rows=limit)
    rows = parsed["rows"]
    return {
        "events": rows,
        "metadata": {
            "tool": "evtxecmd",
            "evtx_path": evtx_path,
            "evtx_sha256": parsed.get("evtx_sha256"),
            "csv_sha256": parsed.get("csv_sha256"),
            "events_returned": len(rows),
            "events_total": parsed.get("total_scanned", len(rows)),
            "truncated": parsed.get("truncated", False),
            "limit": limit,
            "duration_ms": parsed["duration_ms"],
        },
    }


_DEFAULT_HEAVY_HITTERS = [
    "4624", "4625", "4634", "4647", "4648", "4672", "4688",
    "4697", "4698", "4702", "4720", "4732", "4769", "5140", "5145",
    "1", "3", "11", "13",
    "4104",
]


@tool(
    name="sift_evtxecmd_filter_eids",
    description=(
        "Parse EVTX file(s) and filter to specific Event IDs. By default "
        "selects common logon, process, service and script events including "
        "4624/4625/4648/4672/4688/4697 etc. + Sysmon 1/3/11/13 + PowerShell 4104."
    ),
    schema={
        "type": "object",
        "properties": {
            "evtx_path": {"type": "string"},
            "event_ids": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Event IDs to keep (string form). Empty = use defaults.",
            },
            "limit": {"type": "integer", "default": 10000},
        },
        "required": ["evtx_path"],
    },
)
def sift_evtxecmd_filter_eids(
    evtx_path: str,
    event_ids: list[str] | None = None,
    limit: int = 10000,
) -> dict[str, Any]:
    keep_eids = set(event_ids) if event_ids else set(_DEFAULT_HEAVY_HITTERS)

    def _keep(row: dict) -> bool:
        eid = str(row.get("EventId") or row.get("EventID") or "").strip()
        return eid in keep_eids

    parsed = _run_evtxecmd(evtx_path, max_rows=limit, row_filter=_keep)
    filtered = parsed["rows"]

    return {
        "events": filtered,
        "metadata": {
            "tool": "evtxecmd",
            "evtx_path": evtx_path,
            "evtx_sha256": parsed.get("evtx_sha256"),
            "filter_eids": sorted(keep_eids),
            "events_total": parsed.get("total_scanned", len(filtered)),
            "events_after_filter": len(filtered),
            "truncated": parsed.get("truncated", False),
            "limit": limit,
            "duration_ms": parsed["duration_ms"],
        },
    }
