# Platform support

Version 3.3.0 registers 120 MCP tools across 85 native tools and 35 external adapters. Use the [catalog](./mcp-function-catalog.md) to select a parser and the [tool reference](./mcp-reference.md) to check its parameters.

**Analysis host.** The full installer targets Linux and supports package installation with `apt-get`, `dnf` or `yum`. Packages require Python 3.10 or newer. Check [prerequisites](./operator-guide.md#prerequisites) and optional binaries on the analysis host before selecting an adapter.

**Analysis targets.** Evidence can come from several operating systems. No live agent on the source host is required.

## Supported analysis targets — explicit matrix

| Source | Representative inputs | Guide |
|---|---|---|
| Windows | Registry hives, raw NTFS records, USN journal, EVTX headers, Shell Links, Recycle Bin metadata and event exports | [Windows artifacts](./windows-artifacts.md) |
| macOS | Unified Log exports, plists, KnowledgeC, quarantine data and prepared memory slices | [Platform artifacts](./platform-artifacts.md) |
| Linux | Audit logs, journal exports, unit files, shell history and web logs | [Platform artifacts](./platform-artifacts.md) |
| Cloud and endpoint | CloudTrail and Recorder exports, software inventories and captured environments | [Platform artifacts](./platform-artifacts.md) |
| Mixed collections | Directory inventories, message headers, structured logs, W3C web requests and file timelines | [Collection analysis](./collection-analysis.md) |
| Network and disk | Saved captures and single raw disk images with 512-byte sectors | [Offline adapters](./offline-adapters.md) |
| Memory images and timelines | Supported memory images, Plaso storage and signature scans | [External adapters](./sift-adapter-layer.md) |

## Typed forensic functions (native layer) — by platform

Each native tool is listed once below. The [catalog](./mcp-function-catalog.md) describes its purpose and accepted inputs.

| Platform | Count | Functions |
|---|:---:|---|
| **Windows** | 28 | `get_amcache`, `parse_prefetch`, `parse_shimcache`, `parse_shellbags`, `extract_mft_timeline`, `list_scheduled_tasks`, `analyze_usb_history`, `analyze_event_logs`, `analyze_windows_logons`, `detect_lateral_movement`, `detect_brute_force_rdp`, `detect_persistence`, `parse_registry_hive`, `parse_evtx`, `parse_jumplists`, `parse_lnk_files`, `parse_powershell_history`, `parse_recycle_bin`, `parse_sam_accounts`, `parse_srum`, `parse_userassist`, `parse_usn_journal`, `detect_timestomp_usn_crosscheck`, `parse_vss`, `detect_wmi_persistence`, `get_windows_system_info`, `list_windows_services`, `extract_webroot_mft_timeline` |
| **Windows AD** | 1 | `analyze_kerberos_events` (4768 / 4769 / 4770 / 4771) |
| **macOS** | 11 | `parse_unified_log`, `parse_knowledgec`, `parse_fsevents`, `parse_launchd_plist`, `parse_macos_quarantine`, `inspect_macos_unified_log`, `decode_macos_unified_log`, `query_macos_unified_log`, `analyze_macos_screen_sharing`, `search_macos_process_memory`, `verify_macos_process_memory` |
| **Linux** | 7 | `parse_auditd_log`, `parse_systemd_journal`, `analyze_unix_auth`, `parse_linux_cron_jobs`, `parse_linux_text_log`, `parse_linux_shell_history`, `parse_systemd_units` |
| **Linux + macOS** | 2 | `parse_bash_history` (with attacker-pattern detection: T1059.004, T1098.004, T1070.003, T1105, T1548.001, etc.), `grep_shell_history_for_c2` |
| **Cross-platform** | 29 | `parse_jsonl_events`, `get_process_tree`, `parse_browser_history`, `analyze_downloads`, `correlate_download_to_execution`, `detect_exfiltration`, `detect_credential_access`, `detect_ransomware_behavior`, `detect_defense_evasion`, `detect_discovery`, `detect_privilege_escalation`, `analyze_web_access_log`, `detect_webshell`, `correlate_events`, `correlate_timeline`, `match_sigma_rules`, `list_evidence_tree`, `find_evidence_files`, `read_evidence_text`, `search_evidence_content`, `detect_extension_mismatch`, `parse_email_archive`, `validate_sigma_rule`, `report_log_coverage`, `correlate_web_requests_to_processes`, `analyze_aws_cloudtrail`, `query_tanium_recorder`, `list_process_environment`, `list_installed_software` |
| **Cross-platform (network)** | 1 | `detect_dns_tunneling` |
| **Supply-chain IOC sweeps** (cross-platform) | 6 | `scan_pth_files_for_supply_chain_iocs`, `detect_pypi_typosquatting`, `detect_nodejs_install_hooks`, `detect_python_backdoor_persistence`, `detect_credential_file_access`, `scan_site_packages_autorun_modules` |

## External tool adapters by family

The `sift_` prefix covers 29 entries spanning Volatility 3 (12), Eric Zimmerman tools (9), YARA (2), Plaso (2) and The Sleuth Kit (4). Six `pcap_` entries use capinfos and TShark. See [adapter families](./sift-adapter-layer.md#whats-exposed-35-adapters).

Discovery lists every adapter regardless of installation. A missing executable raises `SiftToolNotFoundError` for the original families or returns `tool_not_found` for the disk and capture families. Native capabilities remain available independently.

## How the surface was built — references and provenance

The catalog links to artifact specifications, field references and input guides.

| Domain | Primary references |
|---|---|
| **Windows artifacts** | Microsoft official docs (EVTX schema, Sysmon, Amcache), Eric Zimmerman's tools (PECmd, AmcacheParser, ShellBags Explorer, MFTECmd) — naming and field semantics aligned for operator familiarity |
| **macOS artifacts** | Apple Developer Library, Patrick Wardle's *The Art of Mac Malware* (vol. 1: persistence; vol. 2: detection), mac4n6.com, Sarah Edwards' KnowledgeC research |
| **Linux artifacts** | Red Hat RHEL Security Guide ch.7 (auditd), `systemd.journal-fields(7)`, freedesktop.org Journal Export Format, Hal Pomeranz's Linux IR talks |
| **Cross-platform / TTPs** | MITRE ATT&CK Enterprise, Sigma rules (community detection corpus), Florian Roth's signature-base, Atomic Red Team |
| **Architecture** | Typed MCP schemas, evidence path validation and SHA-256 audit records |

The external tool adapters inherit provenance from the tools they wrap (Volatility 3, the Eric Zimmerman tools, YARA, Plaso, The Sleuth Kit, capinfos and TShark). See [External tool adapters](./sift-adapter-layer.md).

## MITRE ATT&CK coverage — broad enterprise tactic coverage

| # | Tactic | Covered by |
|:---:|---|---|
| TA0001 | Initial Access | `analyze_usb_history`, `analyze_web_access_log`, `detect_webshell`, `detect_brute_force_rdp`, `parse_macos_quarantine` (download chain), `scan_pth_files_for_supply_chain_iocs` / `detect_pypi_typosquatting` / `detect_nodejs_install_hooks` (T1195.002 supply chain) |
| TA0002 | Execution | `get_amcache`, `parse_prefetch`, `parse_shimcache`, `get_process_tree`, `parse_bash_history`, `parse_linux_shell_history` |
| TA0003 | Persistence | `detect_persistence`, `list_scheduled_tasks`, `parse_launchd_plist`, `parse_systemd_journal` (units), `parse_bash_history` (cron, rc.local), `parse_linux_cron_jobs`, `detect_python_backdoor_persistence`, `detect_webshell` (T1505.003) |
| TA0004 | Privilege Escalation | `detect_privilege_escalation`, `parse_auditd_log` (setuid syscalls), `parse_bash_history` (chmod +s) |
| TA0005 | Defense Evasion | `detect_defense_evasion`, `detect_timestomp_usn_crosscheck` (creation time discrepancies), `parse_bash_history` (history clear), `parse_linux_shell_history` (T1070.003, T1027) |
| TA0006 | Credential Access | `detect_credential_access`, `analyze_windows_logons`, `analyze_kerberos_events`, `analyze_unix_auth`, `detect_brute_force_rdp`, `detect_credential_file_access` (T1552) |
| TA0007 | Discovery | `detect_discovery`, `parse_shellbags`, `parse_knowledgec` |
| TA0008 | Lateral Movement | `detect_lateral_movement` (PsExec / WMIExec / WinRM / SMB) |
| TA0009 | Collection | Review file access and creation evidence with `parse_fsevents` and `extract_mft_timeline`. These observations need independent context. |
| TA0010 | Exfiltration | `detect_exfiltration`, `correlate_download_to_execution` |
| TA0011 | Command and Control | `detect_dns_tunneling`, `grep_shell_history_for_c2` and inspection of DNS, HTTP and TLS metadata from saved captures |
| TA0040 | Impact | `detect_ransomware_behavior` (mass-rename + shadow-copy delete + ransom notes) |

These are examples of investigation leads. Mapping a parser to a tactic does not establish that the behavior occurred. Use `match_sigma_rules` for corroboration and check the underlying records. See [Evidence dataset](./dataset.md) for evaluation scope.

## See also

- [MCP function catalog](./mcp-function-catalog.md) — native tools, inputs and selected technique mappings
- [External tool adapters](./sift-adapter-layer.md) — the 35 adapters, binary resolution and input validation
- [Operator guide](./operator-guide.md) — install, requirements, running your own evidence
- [Linux setup](./running-on-sift.md) — optional external tools and verification
- [Evidence dataset](./dataset.md) — the bundled and external cases
