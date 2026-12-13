# External tool adapters

Version 3.2.0 includes 35 external adapters. Use them for memory images, timeline databases, signature scans, decoded Windows artifacts, saved packet captures and raw disk images. The [native catalog](./mcp-function-catalog.md) lists formats handled directly by Python.

## Why the adapter layer exists

An adapter runs a specific program with a defined set of options. The agent
can request an operation such as listing processes in a memory image.
It cannot submit an arbitrary shell command through this interface.

### Why this matters

Tool discovery lists adapters even when their executables are missing.
Use `python3 scripts/check_sift_tools.py` to check your installation.
If a program is unavailable, choose a native parser where one exists or
record the coverage gap.

---

## What's exposed (35 adapters)

The registry contains 29 entries prefixed `sift_`, including the four disk tools, and six prefixed `pcap_`. The prefixes are part of the API.

| Tool family | Source | Adapters |
|---|---|:---:|
| **Volatility 3** | [volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3) v2.27 | 12 |
| **Eric Zimmerman tools** | [EricZimmerman](https://ericzimmerman.github.io/) — MFTECmd 2, EvtxECmd 2, PECmd 2, RECmd 2, AmcacheParser 1 | 9 |
| **YARA** | [VirusTotal/yara](https://github.com/VirusTotal/yara) | 2 |
| **Plaso** | [log2timeline/plaso](https://github.com/log2timeline/plaso) | 2 |
| **The Sleuth Kit** | [Disk images](./offline-adapters.md) | 4 |
| **Capture metadata and packets** | [capinfos and TShark](./offline-adapters.md) | 6 |
| **Total external adapters** | | **35** |

### Volatility 3 (12 adapters)

Wraps `vol` from Volatility Foundation's Volatility 3. All twelve adapters return Volatility's CSV-rendered output parsed into Python dicts; the model never sees the column-aligned text, which is hard to disambiguate when filenames contain spaces. Every adapter takes `image_path`; `sift_vol3_windows_dlllist` also takes an optional `pid`, and `sift_vol3_windows_runkey` an optional `key`.

| Adapter | Plugin | Use case |
|---|---|---|
| `sift_vol3_windows_pslist` | `windows.pslist.PsList` | Active Windows process list (PID, PPID, ImageFileName, offset, threads, handles, session, Wow64, create/exit time) |
| `sift_vol3_windows_pstree` | `windows.pstree.PsTree` | Parent-child chain (catch macro execution patterns such as `cmd.exe` parented by `WINWORD.EXE`) |
| `sift_vol3_windows_psscan` | `windows.psscan.PsScan` | **Hidden processes** (DKOM / unlinked `_EPROCESS` — diff vs. pslist) |
| `sift_vol3_windows_cmdline` | `windows.cmdline.CmdLine` | Per-process command lines (`-EncodedCommand`, comsvcs.dll MiniDump, other LotL signatures) |
| `sift_vol3_windows_netscan` | `windows.netscan.NetScan` | Active TCP/UDP connections, sockets, listeners |
| `sift_vol3_windows_malfind` | `windows.malfind.Malfind` | RWX injected code regions (each finding includes the hex-dump start) |
| `sift_vol3_windows_dlllist` | `windows.dlllist.DllList` | Loaded DLLs per process |
| `sift_vol3_windows_svcscan` | `windows.svcscan.SvcScan` | Service install (PsExec lateral movement — random 8-char service names) |
| `sift_vol3_windows_runkey` | `windows.registry.printkey.PrintKey` on `Software\Microsoft\Windows\CurrentVersion\Run` | Run-key persistence |
| `sift_vol3_linux_pslist` | `linux.pslist.PsList` | Linux active processes |
| `sift_vol3_linux_bash` | `linux.bash.Bash` | **In-memory bash history** (recovers wiped `~/.bash_history`) |
| `sift_vol3_mac_bash` | `mac.bash.Bash` | macOS in-memory bash history |

### Eric Zimmerman tools (9 adapters)

Wraps the .NET cross-platform builds of [Eric Zimmerman's tools](https://ericzimmerman.github.io/). The optional installer at `scripts/install.sh` stages the .NET 9 single-file builds into `bin/zimmerman/<Tool>/<Tool>` in the repository, where the adapters find them with no environment setup.

| Adapter | Tool | Use case |
|---|---|---|
| `sift_mftecmd_parse` | MFTECmd | Full $MFT to structured rows with both `$STANDARD_INFORMATION` and `$FILE_NAME` timestamps |
| `sift_mftecmd_timestomp` | MFTECmd | $SI < $FN anomaly detection (T1070.006); `tolerance_seconds` (default 1) absorbs clock resolution, `executables_only` narrows to `.exe`/`.dll`/`.ps1` and similar; severity escalates for executables and for deltas over 1 hour |
| `sift_evtxecmd_parse` | EvtxECmd | EVTX (single file or directory) to structured rows — TimeCreated, EventID, Channel, Computer, EventData |
| `sift_evtxecmd_filter_eids` | EvtxECmd | Filtered to the "heavy hitter" EIDs by default — Security 4624 / 4625 / 4634 / 4647 / 4648 / 4672 / 4688 / 4697 / 4698 / 4702 / 4720 / 4732 / 4769 / 5140 / 5145, Sysmon 1 / 3 / 11 / 13, PowerShell 4104; pass `event_ids` to override |
| `sift_pecmd_parse` | PECmd | Prefetch (`.pf`) records with ExecutableName, RunCount, LastRun, PreviousRun0..6, FilesLoaded |
| `sift_pecmd_run_history` | PECmd | Per-executable last-8 runs sorted by RunCount (surfaces "this binary ran 47 times in 2 hours") |
| `sift_recmd_run_batch` | RECmd | Run a batch file — `ASEPs` (default, `RECmd_Batch_MC.reb`: 50+ persistence locations — Run, RunOnce, IFEO, Services, Scheduled Tasks, Winlogon Userinit, AppInit_DLLs), `kroll` (`Kroll_Batch.reb`), `USB`, `All` |
| `sift_recmd_query_key` | RECmd | Targeted registry key query (`key_path`) — all values and subkeys |
| `sift_amcacheparser_parse` | AmcacheParser | Amcache.hve full parse with file SHA-1 (`include_associated_files`, default true) |

### YARA (2 adapters)

Wraps the [YARA](https://github.com/VirusTotal/yara) C binary. Both take `rules_path` and run with `fast_mode` on by default; pair them with rule corpora such as The DFIR Report's Yara-Rules, Florian Roth's signature-base, or Mandiant's capa-rules.

| Adapter | Use case |
|---|---|
| `sift_yara_scan_file` | Scan a single file (`target_path`) with a rules file; returns matched rule names |
| `sift_yara_scan_dir` | Recursive directory scan (`target_dir`, optional `max_file_size`); returns `{rule, path}` per match |

### Plaso (2 adapters)

Wraps [log2timeline + psort](https://github.com/log2timeline/plaso) — the heavyweight super-timeline tool.

| Adapter | Use case |
|---|---|
| `sift_plaso_log2timeline` | Generate `.plaso` storage from a disk image / mount / single artifact (`source_path`, written to `output_storage_path` under `DFIR_DERIVED_ROOT`); scope with a comma-separated `parsers` preset such as `mft,evtx,prefetch`. A full-disk run can take hours |
| `sift_plaso_psort` | Filter (`filter_expression`) + render an existing `.plaso` (`storage_path`) to L2T CSV (`output_format` default `l2tcsv`; also `json_line`, `dynamic`) |

Plaso is the one family that needs a persistent derived artifact. `sift_plaso_log2timeline` writes its `.plaso` storage under `DFIR_DERIVED_ROOT` (or a temp-derived root, `<tmp>/agentic-dfir-derived`, when the variable is unset), never inside the evidence root; `sift_plaso_psort` reads storage from either root.

---

### Disk images and saved packets

| Tool | Executable | Result |
|---|---|---|
| `sift_tsk_partition_table` | mmls | Partition table lines |
| `sift_tsk_fs_stat` | fsstat | Filesystem report lines |
| `sift_tsk_fls_list` | fls | Root directory entries |
| `sift_tsk_icat_extract` | icat | Stream digest, byte count and a base64 preview |
| `pcap_capture_info` | capinfos | Capture metadata |
| `pcap_conversations` | TShark | TCP and UDP conversation statistics |
| `pcap_protocol_hierarchy` | TShark | Protocol hierarchy |
| `pcap_dns_queries` | TShark | DNS query names and types |
| `pcap_http_requests` | TShark | HTTP request fields |
| `pcap_tls_handshakes` | TShark | Handshake fields and server names when present |

Read [Offline packet and disk analysis](./offline-adapters.md) before selecting a sector offset or interpreting a preview. The input digest is omitted above 128 MiB. A child has a 30-second deadline. Its stdout limit is 1 MiB for text or 16 MiB for inode data. These tools use a saved input file and never initiate a capture.

## How each adapter resolves its binary

The disk and capture tools in `_offline.py` look up trusted executables in absolute PATH directories outside the evidence root. They require a POSIX host with `/dev/fd` and return `tool_not_found` if the executable is unavailable. They do not use the overrides below.

The other families use `_which()` in `sift_adapters/_common.py` in this order.

1. **Environment variable override** — e.g. `DFIR_VOLATILITY3_BIN=/opt/volatility3/vol.py` — but only when it points at an executable file. A stale or wrong override is ignored with a warning on stderr and resolution falls through, so a leftover `DFIR_*_BIN` never hides a working binary on PATH.
2. **`shutil.which()` lookup on PATH.**
3. **Installer-staged repository bin directories** — `bin/`, `bin/zimmerman/` (EZ Tools land at `bin/zimmerman/<Tool>/<Tool>`), and the sibling collector-adapter checkout's `bin/`, searched up to two levels deep for `<name>`, `<name>.exe`, `<name>.dll`.
4. **`SiftToolNotFoundError`** naming the env var to set and suggesting `scripts/install.sh` to stage the tool.

Override env vars (one per tool):

| Adapter family | Env var |
|---|---|
| Volatility 3 | `DFIR_VOLATILITY3_BIN` |
| MFTECmd | `DFIR_MFTECMD_BIN` |
| EvtxECmd | `DFIR_EVTXECMD_BIN` |
| PECmd | `DFIR_PECMD_BIN` |
| RECmd | `DFIR_RECMD_BIN` |
| AmcacheParser | `DFIR_AMCACHEPARSER_BIN` |
| YARA | `DFIR_YARA_BIN` |
| Plaso | `DFIR_LOG2TIMELINE_BIN` + `DFIR_PSORT_BIN` |

Choose the setup that fits the host.

- **Installed tools.** Verify binary discovery before starting a case.
- **Custom locations.** Set the environment variable for each binary.
- **Native parsers only.** Check the missing-program result for the relevant family. A native parser may cover part of the same data.

---

## Requirements for new adapters

The following conventions apply to the original families in `sift_adapters/`. The [offline adapters](./offline-adapters.md) have separate result fields, limits and error handling.

### 1. Read-only EVIDENCE_ROOT enforcement

Input paths flow through `safe_evidence_input()` (which delegates to the parent package's `_safe_resolve()`). Path traversal, null bytes, and absolute escapes are blocked before subprocess is invoked. The agent cannot reach `/etc`, `~/`, or anywhere outside `DFIR_EVIDENCE_ROOT` regardless of layer. Derived outputs (Plaso storage) go to `DFIR_DERIVED_ROOT`, not into the evidence tree.

### 2. SHA-256 audit-chain compatibility

A file-based adapter can include the following metadata when it generates CSV output.

```python
{
    "metadata": {
        "tool": "...",
        "<input>_sha256": "<sha256>",   # input file hash, e.g. mft_sha256, image_sha256, target_sha256
        "csv_sha256": "<sha256>",        # output artifact hash (also in output_files)
        "duration_ms": 1234,
    }
}
```

The audit chain records call results. Preserve acquisition hashes separately and verify which inputs and outputs each reported digest covers.

### 3. Subprocess timeout by default

All `run_tool()` calls have a hard timeout. Defaults, from the module constants: 10 min for the small tools (`DEFAULT_TIMEOUT_SECONDS` 600, PECmd, AmcacheParser), 15 min for RECmd, 20 min for Volatility, 30 min for MFTECmd, EvtxECmd directories and YARA directory scans, 1 hour for psort, and 6 hours for log2timeline. `sift_plaso_log2timeline` exposes `timeout_seconds` in its schema so a run can override the default. Commands are passed as argument lists, never as shell strings, so there is no shell interpolation.

### 4. Structured output

Return typed records. Treat filenames, message fragments and tool reports as untrusted evidence even after parsing.

### 5. Graceful degradation

Missing binary → `SiftToolNotFoundError` with the env-var name and install hint. A non-zero exit or a timeout → `SiftToolFailedError` with the stderr tail. Both are typed so the agent loop can catch them and fall back to native pure-Python implementations (for example `extract_mft_timeline` if `sift_mftecmd_parse` is unavailable).

### 6. Schema parity

Each adapter is registered via `@tool(name, description, schema)`. The schema is well-formed JSON Schema with `type: object`, declared `properties`, and `required`. This is verified by `tests/test_sift_adapters.py::test_each_sift_adapter_has_valid_schema`.

---

## Verification

```bash
export PYTHONPATH=dfir_audit/src:dfir_mcp/src:dfir_agent/src:dfir_corr/src

# Tool count — the full typed MCP surface (native functions and external adapters)
python3 -c "from dfir_mcp import list_tools; print(len(list_tools()))"

# Adapter tests: registration, no collision with native names, schema
# validity, path-traversal and null-byte blocking, Plaso derived-root
# placement, clean missing-binary error, and the registered tool counts
python3 -m pytest tests/test_sift_adapters.py tests/test_offline_adapters.py -q

# Full surface: exact positive set, forbidden names absent, unregistered call
# raises, advertised schema enforced
python3 -m pytest tests/test_mcp_surface.py tests/test_mcp_bypass.py -q
```

`scripts/healthcheck.py` reports the tool-surface count with its native and external tool counts (among other readiness checks) without needing an API key.

---

## What this does NOT change

All adapters share the typed registry. It excludes arbitrary commands, general writes and mount operations. Keep evidence on a read-only mount and isolate external programs when processing untrusted inputs. Tests exercise the registered names and path restrictions.

## See also

- [Architecture](./architecture.md) — the read-only MCP boundary in detail
- [MCP function catalog](./mcp-function-catalog.md) — native formats and selected technique mappings
- [Platform support](./platform-support.md) — analysis-target matrix and functions by platform
- [Linux setup](./running-on-sift.md) covers installation and binary discovery.
- [FAQ — How is this different from "just give the LLM bash"?](./faq.md#how-is-this-different-from-just-give-the-llm-bash) — the rationale for wrapping tools behind typed adapters
- [dfir-mcp package README](../dfir_mcp/README.md)
