#!/usr/bin/env python3
"""
check_sift_tools.py — report which external tools are available on this host.

The adapters call external programs. Use this report to check binary
resolution before an investigation. The health check summarizes availability.
This command lists each binary and honors the same environment overrides as
the adapters. A resolved path does not establish that a tool can process a
particular input.

Usage
-----
  python3 scripts/check_sift_tools.py            # table + summary
  python3 scripts/check_sift_tools.py --json     # machine-readable
  python3 scripts/check_sift_tools.py --strict   # exit 1 if any tool missing

Missing binaries are informational by default. With --strict, a missing
binary sets the exit code to 1.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
for pkg in ("dfir_audit", "dfir_mcp", "dfir_agent", "dfir_corr"):
    p = str(REPO / pkg / "src")
    if p not in sys.path:
        sys.path.insert(0, p)

TOOLS = [
    ("YARA",          "yara",            "DFIR_YARA_BIN",          "yara",
     "sift_yara_scan_file, sift_yara_scan_dir"),
    ("Volatility 3",  "vol",             "DFIR_VOLATILITY3_BIN",   "volatility3",
     "sift_vol3_* (12 memory tools)"),
    ("Plaso log2timeline", "log2timeline.py", "DFIR_LOG2TIMELINE_BIN", "plaso",
     "sift_plaso_log2timeline"),
    ("Plaso psort",   "psort.py",        "DFIR_PSORT_BIN",         "plaso",
     "sift_plaso_psort"),
    ("MFTECmd",       "MFTECmd",         "DFIR_MFTECMD_BIN",       "mftecmd",
     "sift_mftecmd_parse, sift_mftecmd_timestomp"),
    ("EvtxECmd",      "EvtxECmd",        "DFIR_EVTXECMD_BIN",      "evtxecmd",
     "sift_evtxecmd_parse, sift_evtxecmd_filter_eids"),
    ("PECmd",         "PECmd",           "DFIR_PECMD_BIN",         "pecmd",
     "sift_pecmd_parse, sift_pecmd_run_history"),
    ("RECmd",         "RECmd",           "DFIR_RECMD_BIN",         "recmd",
     "sift_recmd_run_batch, sift_recmd_query_key"),
    ("AmcacheParser", "AmcacheParser",   "DFIR_AMCACHEPARSER_BIN", "amcacheparser",
     "sift_amcacheparser_parse"),
    ("Sleuth Kit mmls", "mmls", None, "_offline", "sift_tsk_partition_table"),
    ("Sleuth Kit fls", "fls", None, "_offline", "sift_tsk_fls_list"),
    ("Sleuth Kit icat", "icat", None, "_offline", "sift_tsk_icat_extract"),
    ("Sleuth Kit fsstat", "fsstat", None, "_offline", "sift_tsk_fs_stat"),
    ("TShark", "tshark", None, "_offline",
     ("pcap_conversations, pcap_dns_queries, pcap_http_requests, "
      "pcap_protocol_hierarchy, pcap_tls_handshakes")),
    ("Capinfos", "capinfos", None, "_offline", "pcap_capture_info"),
]


def _resolve(binary: str, env_var: str):
    try:
        from dfir_mcp.sift_adapters._common import SiftToolNotFoundError, _which
        try:
            return _which(binary, env_var=env_var), None
        except SiftToolNotFoundError as e:
            return None, str(e)
    except Exception:
        found = shutil.which(binary)
        return (found, None) if found else (None, f"{binary} not on PATH")


def inventory() -> list[dict]:
    try:
        from dfir_mcp._offline import _executable
    except ImportError:
        _executable = None

    results = []
    for disp, binary, env_var, module, powers in TOOLS:
        if module == "_offline":
            path = _executable(binary) if _executable else None
        else:
            path, _ = _resolve(binary, env_var)
        results.append({
            "tool": disp, "binary": binary, "env_var": env_var,
            "adapter": module, "powers": powers,
            "available": path is not None, "path": path,
        })
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--strict", action="store_true",
                    help="exit 1 if any tool is missing")
    args = ap.parse_args()

    results = inventory()
    available = sum(1 for r in results if r["available"])
    total = len(results)

    if args.json:
        print(json.dumps({
            "available": available, "total": total,
            "all_available": available == total, "tools": results,
        }, indent=2))
    else:
        print(f"external adapter tool availability ({available}/{total} paths resolved)\n")
        print(f"{'TOOL':<22} {'STATUS':<12} BACKING BINARY / PATH")
        print("-" * 78)
        for r in results:
            if r["available"]:
                status = "available"
                detail = r["path"]
            else:
                status = "MISSING"
                if r["env_var"]:
                    detail = f"{r['binary']} (set {r['env_var']} or add to PATH)"
                else:
                    detail = f"{r['binary']} (use an absolute PATH directory outside evidence)"
            print(f"{r['tool']:<22} {status:<12} {detail}")
        print()
        missing = [r for r in results if not r["available"]]
        if missing:
            print("The following adapters require additional binaries.")
            print("Native tools remain available. Check coverage for your artifact.\n")
            for r in missing:
                print(f"  • {r['tool']:<18} powers: {r['powers']}")
            print()
            print("Set up optional tools on the analysis host.")
            print("  - Review the full setup steps in scripts/install.sh.")
            if any(row["env_var"] for row in missing):
                print("  - Set a listed environment override to an existing executable.")
        else:
            print("All listed binary paths resolved. No adapter was executed.")

    return 1 if (args.strict and available < total) else 0


if __name__ == "__main__":
    raise SystemExit(main())
