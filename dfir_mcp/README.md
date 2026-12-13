# dfir-mcp

`dfir-mcp` exposes typed, read-only forensic tools over the Model Context
Protocol (MCP). The Python server uses JSON-RPC 2.0 over stdio. See the
[MCP function catalog](../docs/mcp-function-catalog.md) for native parsers
and the [external tool guide](../docs/sift-adapter-layer.md) for optional
programs.

## Access limits

The agent can call only registered tools. The registry excludes general shell
execution, arbitrary file writes, mount operations and network requests.
`tests/test_mcp_bypass.py` and `tests/test_mcp_surface.py` check the allowed
names. Mount the evidence read-only and store derived files separately.

## Two layers of typed read-only tools

| Layer | Count | Source | When to use |
|---|---:|---|---|
| **Native** | 85 | Python readers in `src/dfir_mcp/` | Use supported artifacts or prepared exports |
| **External adapters** | 35 | `sift_adapters/` and `_offline.py` | Check the executable for the selected operation |

Version 3.2.0 registers 120 MCP tools. Of the 29 `sift_` entries, four read raw disk images. The six `pcap_` entries read saved captures. Registration does not check executable availability. To inspect the current count, run the following command.

```bash
PYTHONPATH=dfir_audit/src:dfir_mcp/src:dfir_agent/src:dfir_corr/src \
  python3 -c "from dfir_mcp import list_tools; print(len(list_tools()))"
```

## The typed MCP surface

Use the [MCP function catalog](../docs/mcp-function-catalog.md) for native formats and the [tool reference](../docs/mcp-reference.md) for schemas.

### Native functions

- **[Collection analysis](../docs/collection-analysis.md)** — Read inventories, text and message headers, compare file signatures, validate local Sigma rules, measure log gaps and correlate web and process timestamps. IIS W3C input uses the `#Fields` header. Use `extract_webroot_mft_timeline` to scope a file timeline to a web root.
- **[Windows artifacts](../docs/windows-artifacts.md)** — Inspect EVTX headers or event exports, USN journal records, shortcuts, Jump Lists, PowerShell history, deleted-file metadata, accounts, UserAssist, SRUM, shadow copy inventories, WMI bindings, system versions and services. Cross-check creation times by entry and sequence.
- **[Platform artifacts](../docs/platform-artifacts.md)** — Read macOS logs, prepared memory slices, CloudTrail and Recorder exports, systemd units, software inventories, environment names and Python startup files.

- **JSON Lines exports** — `parse_jsonl_events` reads selected event fields from a bounded portion of a `.jsonl` or `.ndjson` file. Use the physical line number and SHA-256 digest to locate the record. Check the reported limits and rejected records before interpreting gaps.

- **Windows execution & traces (4)** — `get_amcache` (AmCache.hve), `parse_prefetch`, `parse_shimcache` (Application Compatibility cache), `get_process_tree` (process tree from a snapshot CSV)
- **Windows user activity (3)** — `analyze_usb_history` (SYSTEM hive + `setupapi.dev.log`), `parse_shellbags`, `extract_mft_timeline` (raw NTFS records or an MFTECmd CSV export, with inclusive creation-time bounds and optional `path_contains`)
- **Windows system state (3)** — `list_scheduled_tasks`, `detect_persistence` (Run keys + Services + Tasks), `analyze_event_logs`
- **Windows registry (1)** — `parse_registry_hive` (generic hive reader, added in v0.5.4)
- **macOS (3)** — `parse_unified_log`, `parse_knowledgec` (KnowledgeC.db), `parse_fsevents`
- **Browser & exfiltration (4)** — `parse_browser_history`, `analyze_downloads` (Mark-of-the-Web handling), `correlate_download_to_execution`, `detect_exfiltration`
- **Authentication & lateral movement (5)** — `analyze_windows_logons`, `detect_lateral_movement` (PsExec, WMIExec), `analyze_kerberos_events` (Kerberoasting / AS-REP roasting), `analyze_unix_auth`, `detect_privilege_escalation`
- **Web/WAS + RDP brute force (3)** — `analyze_web_access_log` (Apache/Nginx combined and IIS W3C; 16 attack-pattern rules covering SQLi, XSS, LFI, RCE, SSRF, Log4Shell and webshell upload, plus scanner user-agents, 4xx/5xx spikes per source IP and long-URL anomalies), `detect_webshell` (suspicious extensions in user-writable directories, `eval(base64_decode($_POST))`-style content signatures, recent-modification outliers, known shell names such as c99, r57, WSO and China Chopper), `detect_brute_force_rdp` (credential stuffing vs spray vs single-account)
- **MITRE gap fillers (4)** — `detect_credential_access` (T1003: Mimikatz, SAM, NTDS, `comsvcs.dll` LOLBin), `detect_ransomware_behavior` (T1486/T1489/T1490), `detect_defense_evasion` (T1070: log clearing, timestomp, MFT `$SI` vs `$FN`), `detect_discovery` (T1033/T1057/T1082/T1016/T1018/T1049/T1069/T1087/T1482)
- **Cross-artifact (2)** — `correlate_events`, `correlate_timeline` (DuckDB join) — thin wrappers that delegate to [dfir-corr](../dfir_corr/README.md)
- **Linux + macOS expansion (4, added in v0.4)** — `parse_auditd_log`, `parse_systemd_journal`, `parse_bash_history`, `parse_launchd_plist`
- **Supply-chain IOC sweeps (6, added in v0.6.0)** — `scan_pth_files_for_supply_chain_iocs`, `detect_pypi_typosquatting`, `detect_nodejs_install_hooks`, `detect_python_backdoor_persistence`, `detect_credential_file_access`, `grep_shell_history_for_c2` (T1195.002, T1547, T1552, T1059.006)
- **macOS quarantine + Linux cron + DNS tunneling (3, added in v0.6.1)** — `parse_macos_quarantine` (T1204 download provenance), `parse_linux_cron_jobs` (T1053.003), `detect_dns_tunneling` (TA0011 / T1071.004: entropy, volume and Iodine/dnscat2 signatures)
- **Linux text logs + shell history (2, added in v0.7.1)** — `parse_linux_text_log` (apache/nginx access, syslog, messages, auditd dispatcher text), `parse_linux_shell_history` (bash/zsh, `HISTTIMEFORMAT`-aware)
- **Sigma matcher (1, added in v1.1.0)** — `match_sigma_rules`, applies the versioned rule pack in [`dfir_sigma/`](../dfir_sigma/README.md) to parsed events

### External adapters (35)

| Adapter | Wraps |
|---|---|
| `sift_vol3_windows_pslist`, `_pstree`, `_psscan`, `_cmdline`, `_netscan`, `_malfind`, `_dlllist`, `_svcscan`, `_runkey`, `sift_vol3_linux_pslist`, `sift_vol3_linux_bash`, `sift_vol3_mac_bash` (×12) | Volatility 3 plugins |
| `sift_mftecmd_parse` / `sift_mftecmd_timestomp` | Eric Zimmerman MFTECmd |
| `sift_evtxecmd_parse` / `sift_evtxecmd_filter_eids` | Eric Zimmerman EvtxECmd |
| `sift_pecmd_parse` / `sift_pecmd_run_history` | Eric Zimmerman PECmd |
| `sift_recmd_run_batch` / `sift_recmd_query_key` | Eric Zimmerman RECmd |
| `sift_amcacheparser_parse` | Eric Zimmerman AmcacheParser |
| `sift_yara_scan_file` / `sift_yara_scan_dir` | YARA |
| `sift_plaso_log2timeline` / `sift_plaso_psort` | Plaso |
| `sift_tsk_partition_table`, `sift_tsk_fs_stat`, `sift_tsk_fls_list`, `sift_tsk_icat_extract` | The Sleuth Kit |
| `pcap_capture_info`, `pcap_conversations`, `pcap_dns_queries`, `pcap_http_requests`, `pcap_protocol_hierarchy`, `pcap_tls_handshakes` | capinfos and TShark |

See [Offline packet and disk analysis](../docs/offline-adapters.md) for the four `sift_tsk_` entries and six `pcap_` entries. They require a POSIX host with `/dev/fd`. The disk tools use a single raw image. Packet tools read a saved capture. Plaso storage outputs stay under `DFIR_DERIVED_ROOT`.

## The schema

The [generated tool reference](../docs/mcp-reference.md) lists the arguments
for every native function and adapter. Run `python3 scripts/generate_mcp_reference.py
--check` from the project directory to compare the file with the registry.

- `@tool` rejects duplicate names. `list_tools()` returns copies of the schemas.
- `call_tool` raises `ToolNotFound`, a subclass of `KeyError`, for unknown names.
- All schemas reject undeclared fields. Validation checks required fields,
  array element types, finite numbers, allowed values, patterns and bounds.
- Omit optional fields to accept their defaults. An explicit `null` must
  satisfy the declared type.
- Both transports set `isError` for tool failures. Exceptions report the class
  name without the exception text. Normal results, including error records
  returned by a parser, can contain paths or event data. Handle them privately.

Path arguments go through `_safe_resolve`, which:

- Refuses non-string or empty values
- Refuses paths containing NUL bytes
- Refuses paths longer than 1024 characters, and any path whose resolution fails at the OS level
- Resolves the path relative to `EVIDENCE_ROOT` and refuses anything that lands outside it — this is what rejects `..` segments and absolute paths outside the root
- Returns the resolved absolute path inside `EVIDENCE_ROOT` if and only if the resolution stayed inside the read-only mount

Violations raise `PathTraversalAttempt`. The server reads `DFIR_EVIDENCE_ROOT` at import time and defaults to `/mnt/evidence`. Mount the evidence read-only and isolate external parsers.

## Pagination

Use a positive `limit` and a nonnegative `cursor` where supported.
Check the tool reference for the maximum and the result for the next
cursor or stop reason. A page may cover only part of the collection.

## Running the server

Two stdio entry points wrap the same registry:

```bash
# MCP-SDK server (requires the `stdio` extra: pip install "mcp>=1.30.0,<2", or dfir_mcp[stdio]).
# This is what `python3 -m dfir_agent --mode live` launches as a subprocess.
python3 -m dfir_mcp.server_stdio

# Register it with Claude Code so the surface can be called interactively
claude mcp add agentic-dfir -s user -- python3 -m dfir_mcp.server_stdio

# Dependency-free JSON-RPC 2.0 implementation (protocol version 2024-11-05)
python3 -m dfir_mcp.server
```

Server-side diagnostics go to stderr so they never corrupt the JSON-RPC stream on stdout. Deterministic mode (`--mode deterministic`) does not need a server at all: it imports the registry in-process and calls `call_tool` directly. See [Live mode](../docs/live-mode.md) for the wire-level walk-through.

## The bypass tests

`tests/test_mcp_bypass.py` asserts that:

| Attack | Expected result | Test |
|---|---|---|
| Call an unregistered function (`execute_shell`, `eval`, etc.) | `ToolNotFound` (`KeyError`) | `test_unregistered_destructive_function_raises_ToolNotFound` |
| Pass `..` in a path argument | rejected by `_safe_resolve` | `test_relative_path_traversal_is_blocked` |
| Pass an absolute path outside `EVIDENCE_ROOT` | rejected | `test_absolute_path_escape_is_blocked` |
| Pass a NUL-byte-truncated path | rejected | `test_null_byte_truncation_is_blocked` |
| Surface drift — a function appears that was not declared, or a declared one disappears | test fails | `test_surface_is_exact_positive_and_negative_set` |
| Submit SQL DDL/DML or DuckDB metafunctions as a `correlate_timeline` rule | rejected at the wire boundary | `test_correlate_timeline_rejects_sql_injection_attempts` |
| Handlers run against the evidence root | no new files appear under the evidence root afterwards | `test_handler_does_not_write_outside_root` |

`tests/test_mcp_surface.py` repeats the exact-set check (`test_registered_tools_are_exact_set`) and asserts that `call_tool` enforces the advertised schema. Run them with `pytest tests/test_mcp_bypass.py tests/test_mcp_surface.py`. Any change that breaks one is a release blocker.

## Audit records

The calling [agent](../dfir_agent/README.md) records tool calls through
[`dfir_audit.AuditLogger`](../dfir_audit/README.md). In a dual-model
investigation, each role has its own `calls.jsonl` and `audit.jsonl`.
Use `audit_id` to connect the call to its arguments and output digest.
The deterministic demo writes a single audit chain. Applications calling
`call_tool` directly must provide their own logging.

## Status

Each new tool needs the following checks.

- JSON Schema for inputs
- Unit tests against reference data (or registration tests for adapters)
- Documented failure modes including path rejection and missing executables. The disk and packet adapters report `tool_not_found`. Other families raise `SiftToolNotFoundError`.
- SHA-256 audit chain compatibility

## Adding a function

Use the [contribution checklist](../CONTRIBUTING.md) when adding a tool.

1. Read-only by construction (no write paths in the implementation)
2. Use `_safe_resolve` for any path argument
3. JSON schema declared through the `@tool` decorator
4. Bounded output with explicit limits and truncation or cursor information
5. Exact-set tests updated — `tests/test_mcp_surface.py::test_registered_tools_are_exact_set` and `tests/test_mcp_bypass.py::test_surface_is_exact_positive_and_negative_set` — plus a negative test where the function introduces a new argument class
6. Synthetic fixtures for the supported inputs
7. The [MCP function catalog](../docs/mcp-function-catalog.md) and [Platform support](../docs/platform-support.md) updated

## Files

```
dfir_mcp/
├── README.md
├── pyproject.toml                 # dfir-mcp; deps duckdb, python-registry; extra [stdio] = mcp>=1.30.0,<2
└── src/dfir_mcp/
    ├── __init__.py                # registry (@tool, list_tools, call_tool), _safe_resolve, native functions
    ├── _v04_expansion.py          # Linux + macOS coverage (4 functions)
    ├── _v05_supply_chain.py       # supply-chain IOC sweeps (6 functions)
    ├── _v06_macos_linux.py        # macOS quarantine, Linux cron, DNS tunneling (3 functions)
    ├── _v07_sigma.py              # match_sigma_rules
    ├── server.py                  # dependency-free JSON-RPC 2.0 stdio server
    ├── _artifacts.py              # shared schema and bounded export readers
    ├── _collections.py            # inventories, email and Sigma validation
    ├── _timeline.py               # NTFS, W3C and time correlations
    ├── _windows.py                # Windows artifacts and exports
    ├── _platforms.py              # macOS, Linux, cloud and endpoint exports
    ├── _offline.py                # raw images and packet capture adapters
    ├── _jsonl.py                  # bounded JSON Lines event metadata
    ├── server_stdio.py            # MCP-SDK stdio server (used by live mode)
    └── sift_adapters/
        ├── __init__.py            # imports every adapter module -> @tool registration
        ├── _common.py             # subprocess helpers, timeouts, SiftToolNotFoundError / SiftToolFailedError
        ├── volatility3.py  mftecmd.py  evtxecmd.py  pecmd.py
        ├── recmd.py  amcacheparser.py  yara.py  plaso.py
```

## See also

- [MCP function catalog](../docs/mcp-function-catalog.md) — every native function, entry by entry
- [External tool adapters](../docs/sift-adapter-layer.md) — binary resolution and derived files
- [Architecture](../docs/architecture.md) — why a typed surface is the boundary
- [Threat model](../docs/threat-model.md) — what "read-only" means precisely, layer by layer
- [dfir-corr](../dfir_corr/README.md) — the engine behind `correlate_events` and `correlate_timeline`
- [Contributing](../CONTRIBUTING.md) — PR checklist
