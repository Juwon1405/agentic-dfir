# MCP tool reference

The registry exposes 120 tools. Select a group to find an input schema.
For the investigation workflow, see [Running an investigation](./investigations.md).

| Group | Registered |
| --- | ---: |
| [Native tools](#native-tools) | 85 |
| [External adapters](#external-adapters) | 29 |
| [Packet analysis](#packet-analysis) | 6 |

Pass arguments as a JSON object. Use paths relative to the evidence root for evidence files.
Keep derived files separate. A registered external adapter may require a binary missing on your host.
Check local availability with `python3 scripts/check_sift_tools.py`.

Defaults are JSON values from the schema unless marked `handler`.
Where the table says **Omit**, leave out the optional key to use the handler's default.
Do not send `null` unless the type allows it. Minimum and maximum values are inclusive.
Omitted bounds mean the schema lists no bound. The handler may still limit its output.

## Native tools

- [`analyze_aws_cloudtrail`](#analyze_aws_cloudtrail), [`analyze_downloads`](#analyze_downloads), [`analyze_event_logs`](#analyze_event_logs), [`analyze_kerberos_events`](#analyze_kerberos_events)
- [`analyze_macos_screen_sharing`](#analyze_macos_screen_sharing), [`analyze_unix_auth`](#analyze_unix_auth), [`analyze_usb_history`](#analyze_usb_history), [`analyze_web_access_log`](#analyze_web_access_log)
- [`analyze_windows_logons`](#analyze_windows_logons), [`correlate_download_to_execution`](#correlate_download_to_execution), [`correlate_events`](#correlate_events), [`correlate_timeline`](#correlate_timeline)
- [`correlate_web_requests_to_processes`](#correlate_web_requests_to_processes), [`decode_macos_unified_log`](#decode_macos_unified_log), [`detect_brute_force_rdp`](#detect_brute_force_rdp), [`detect_credential_access`](#detect_credential_access)
- [`detect_credential_file_access`](#detect_credential_file_access), [`detect_defense_evasion`](#detect_defense_evasion), [`detect_discovery`](#detect_discovery), [`detect_dns_tunneling`](#detect_dns_tunneling)
- [`detect_exfiltration`](#detect_exfiltration), [`detect_extension_mismatch`](#detect_extension_mismatch), [`detect_lateral_movement`](#detect_lateral_movement), [`detect_nodejs_install_hooks`](#detect_nodejs_install_hooks)
- [`detect_persistence`](#detect_persistence), [`detect_privilege_escalation`](#detect_privilege_escalation), [`detect_pypi_typosquatting`](#detect_pypi_typosquatting), [`detect_python_backdoor_persistence`](#detect_python_backdoor_persistence)
- [`detect_ransomware_behavior`](#detect_ransomware_behavior), [`detect_timestomp_usn_crosscheck`](#detect_timestomp_usn_crosscheck), [`detect_webshell`](#detect_webshell), [`detect_wmi_persistence`](#detect_wmi_persistence)
- [`extract_mft_timeline`](#extract_mft_timeline), [`extract_webroot_mft_timeline`](#extract_webroot_mft_timeline), [`find_evidence_files`](#find_evidence_files), [`get_amcache`](#get_amcache)
- [`get_process_tree`](#get_process_tree), [`get_windows_system_info`](#get_windows_system_info), [`grep_shell_history_for_c2`](#grep_shell_history_for_c2), [`inspect_macos_unified_log`](#inspect_macos_unified_log)
- [`list_evidence_tree`](#list_evidence_tree), [`list_installed_software`](#list_installed_software), [`list_process_environment`](#list_process_environment), [`list_scheduled_tasks`](#list_scheduled_tasks)
- [`list_windows_services`](#list_windows_services), [`match_sigma_rules`](#match_sigma_rules), [`parse_auditd_log`](#parse_auditd_log), [`parse_bash_history`](#parse_bash_history)
- [`parse_browser_history`](#parse_browser_history), [`parse_email_archive`](#parse_email_archive), [`parse_evtx`](#parse_evtx), [`parse_fsevents`](#parse_fsevents)
- [`parse_jsonl_events`](#parse_jsonl_events), [`parse_jumplists`](#parse_jumplists), [`parse_knowledgec`](#parse_knowledgec), [`parse_launchd_plist`](#parse_launchd_plist)
- [`parse_linux_cron_jobs`](#parse_linux_cron_jobs), [`parse_linux_shell_history`](#parse_linux_shell_history), [`parse_linux_text_log`](#parse_linux_text_log), [`parse_lnk_files`](#parse_lnk_files)
- [`parse_macos_quarantine`](#parse_macos_quarantine), [`parse_powershell_history`](#parse_powershell_history), [`parse_prefetch`](#parse_prefetch), [`parse_recycle_bin`](#parse_recycle_bin)
- [`parse_registry_hive`](#parse_registry_hive), [`parse_sam_accounts`](#parse_sam_accounts), [`parse_shellbags`](#parse_shellbags), [`parse_shimcache`](#parse_shimcache)
- [`parse_srum`](#parse_srum), [`parse_systemd_journal`](#parse_systemd_journal), [`parse_systemd_units`](#parse_systemd_units), [`parse_unified_log`](#parse_unified_log)
- [`parse_userassist`](#parse_userassist), [`parse_usn_journal`](#parse_usn_journal), [`parse_vss`](#parse_vss), [`query_macos_unified_log`](#query_macos_unified_log)
- [`query_tanium_recorder`](#query_tanium_recorder), [`read_evidence_text`](#read_evidence_text), [`report_log_coverage`](#report_log_coverage), [`scan_pth_files_for_supply_chain_iocs`](#scan_pth_files_for_supply_chain_iocs)
- [`scan_site_packages_autorun_modules`](#scan_site_packages_autorun_modules), [`search_evidence_content`](#search_evidence_content), [`search_macos_process_memory`](#search_macos_process_memory), [`validate_sigma_rule`](#validate_sigma_rule)
- [`verify_macos_process_memory`](#verify_macos_process_memory)

### `analyze_aws_cloudtrail`

Summarize AWS CloudTrail API events and explicit error codes from an uncompressed Records export.

Handler [`dfir_mcp._platforms.analyze_aws_cloudtrail`](../dfir_mcp/src/dfir_mcp/_platforms.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `errors_only` | boolean | Optional | `false` | — |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `analyze_downloads`

Parse browser download records (Chromium History 'downloads' table, Firefox moz_annos, Safari Downloads.plist) AND check Mark-of-the-Web (MOTW) via Zone.Identifier ADS / quarantine xattr.

Handler [`dfir_mcp.analyze_downloads`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `downloads_source` | string | Required | — | browser History db OR directory containing Zone.Identifier files |
| `mode` | string | Optional | `"auto"` | Allowed values `"browser_db"`, `"zone_identifier"`, `"auto"` |
| `limit` | integer | Optional | `200` | Minimum `1` |

### `analyze_event_logs`

Scan Windows Event Log JSON export with a rule pack.

Handler [`dfir_mcp.analyze_event_logs`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `events_json` | string | Required | — | — |
| `limit_alerts` | integer | Optional | `500` | — |

### `analyze_kerberos_events`

Scan Windows Security log for Kerberos anomalies: Kerberoasting (4769 with RC4 encryption), AS-REP Roasting (4768 without preauth), Golden Ticket candidates (unusual 4624 with long-lived tickets), TGT requests from unusual hosts.

Handler [`dfir_mcp.analyze_kerberos_events`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `security_events_json` | string | Required | — | — |

### `analyze_macos_screen_sharing`

Identify screen sharing process or subsystem events in a structured macOS log export and label message clues.

Handler [`dfir_mcp._platforms.analyze_macos_screen_sharing`](../dfir_mcp/src/dfir_mcp/_platforms.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `analyze_unix_auth`

Parse Linux/macOS auth.log for SSH accepts/failures, sudo usage, and su escalations.

Handler [`dfir_mcp.analyze_unix_auth`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `auth_log_path` | string | Required | — | — |
| `time_window_start` | string | Optional | Omit | — |
| `time_window_end` | string | Optional | Omit | — |
| `brute_force_threshold` | integer | Optional | `5` | — |
| `assumed_year` | integer | Optional | Omit | Year to attach to syslog timestamps (which omit the year). If unset, derived from time_window_start, else from the evidence file's mtime. |

### `analyze_usb_history`

Enumerate USB insertion events from SYSTEM hive + setupapi.dev.log.

Handler [`dfir_mcp.analyze_usb_history`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `system_hive` | string | Required | — | — |
| `setupapi_log` | string | Required | — | — |
| `time_window_start` | string | Optional | Omit | — |
| `time_window_end` | string | Optional | Omit | — |

### `analyze_web_access_log`

Parse web server access logs (Apache/Nginx combined format, IIS W3C) and flag web-attack patterns: SQLi, XSS, LFI, RCE, SSRF, Log4Shell, webshell upload attempts.

Handler [`dfir_mcp.analyze_web_access_log`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `access_log` | string | Required | — | — |
| `log_format` | string | Optional | `"auto"` | Allowed values `"combined"`, `"common"`, `"iis_w3c"`, `"auto"` |
| `time_window_start` | string | Optional | Omit | — |
| `time_window_end` | string | Optional | Omit | — |
| `error_ratio_threshold` | number | Optional | `0.5` | Minimum `0`<br>Maximum `1`<br>IPs with &gt;= this ratio of 4xx/5xx flagged |

### `analyze_windows_logons`

Parse Windows Security log JSON for logon events (4624/4625/4648).

Handler [`dfir_mcp.analyze_windows_logons`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `security_events_json` | string | Required | — | — |
| `time_window_start` | string | Optional | Omit | — |
| `time_window_end` | string | Optional | Omit | — |
| `business_hours_start_hour` | integer | Optional | `7` | — |
| `business_hours_end_hour` | integer | Optional | `20` | — |

### `correlate_download_to_execution`

Given a download record and execution evidence, return the chain: URL → downloaded file → first execution → child processes.

Handler [`dfir_mcp.correlate_download_to_execution`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `downloads` | array of object | Required | — | output[items] from analyze_downloads |
| `executions` | array of object | Required | — | list of {ts, image, pid, ppid} from get_process_tree or Amcache |
| `window_seconds` | integer | Optional | `86400` | max seconds between download and execution |

### `correlate_events`

Simple proximity join — USB vs logon.

Handler [`dfir_mcp.correlate_events`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `hypothesis_id` | string | Required | — | — |
| `usb_events` | array of object | Optional | Omit | — |
| `logon_events` | array of object | Optional | Omit | — |
| `proximity_seconds` | integer | Optional | `600` | — |

### `correlate_timeline`

DuckDB-backed timeline correlation for large datasets.

Handler [`dfir_mcp.correlate_timeline`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `events` | array of object | Required | — | — |
| `rules` | array of string | Optional | Omit | — |
| `window_seconds` | integer | Optional | `300` | — |

### `correlate_web_requests_to_processes`

Find process starts close to web requests by timestamp.

Handler [`dfir_mcp._timeline.correlate_web_requests_to_processes`](../dfir_mcp/src/dfir_mcp/_timeline.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `request_path` | string | Required | — | Path under the evidence root. |
| `process_path` | string | Required | — | Path under the evidence root. |
| `window_seconds` | integer | Optional | `5` | Minimum `0`<br>Maximum `9007199254740991` |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `decode_macos_unified_log`

Decode structured macOS log show exports into normalized timestamps, process metadata and message hashes.

Handler [`dfir_mcp._platforms.decode_macos_unified_log`](../dfir_mcp/src/dfir_mcp/_platforms.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `detect_brute_force_rdp`

RDP-specific brute force detection.

Handler [`dfir_mcp.detect_brute_force_rdp`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `security_events_json` | string | Required | — | — |
| `threshold_failures` | integer | Optional | `5` | — |
| `spray_distinct_users_threshold` | integer | Optional | `5` | — |

### `detect_credential_access`

Scan for TA0006 Credential Access indicators: LSASS dumping (Mimikatz, procdump, comsvcs.dll MiniDump, nanodump), SAM/SECURITY/NTDS.dit access, DPAPI theft, browser credential store access, /etc/shadow reads.

Handler [`dfir_mcp.detect_credential_access`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `processes` | array of object | Optional | Omit | process records from get_process_tree |
| `sysmon_events_json` | string | Optional | Omit | optional Sysmon events (Event 10 = ProcessAccess) |
| `file_accesses` | array of object | Optional | Omit | optional list of {ts, path, process, pid} records |

### `detect_credential_file_access`

Report atime/mtime/ctime for credential files (SSH/AWS/GCP/Azure/kubeconfig/etc) inside a user home directory.

Handler [`dfir_mcp._v05_supply_chain.detect_credential_file_access`](../dfir_mcp/src/dfir_mcp/_v05_supply_chain.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `home_root` | string | Required | — | — |

### `detect_defense_evasion`

Detect TA0005 Defense Evasion: event log clearing (Event ID 1102 Security, 104 System, or wevtutil cl / Clear-EventLog commands), timestomping (explicit SetFileTime calls, touch -t), and MFT \$SI vs \$FN timestamp mismatches (forensic artifact of timestomp).

Handler [`dfir_mcp.detect_defense_evasion`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `events_json` | string | Optional | Omit | — |
| `processes` | array of object | Optional | Omit | — |
| `mft_csv` | string | Optional | Omit | — |
| `timestomp_si_fn_tolerance_seconds` | integer | Optional | `5` | — |

### `detect_discovery`

Detect TA0007 Discovery commands: AD enumeration (net user /domain, nltest, PowerView, BloodHound, SharpHound), local enumeration (whoami /all, systeminfo, tasklist /v), network discovery (arp -a, netstat), Linux enumeration (find SUID, cat /etc/passwd).

Handler [`dfir_mcp.detect_discovery`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `processes` | array of object | Optional | Omit | — |
| `burst_threshold` | integer | Optional | `5` | commands within burst_seconds to flag as scripted recon |
| `burst_seconds` | integer | Optional | `60` | — |

### `detect_dns_tunneling`

Scan DNS query logs for tunneling / C2 indicators: high-Shannon-entropy subdomain labels, abnormally long labels (&gt;50 char), high query volume per parent domain in short window, rare TXT/NULL/CNAME record types, and well-known tunneling tool signatures (Iodine, dnscat2, DNScat-B).

Handler [`dfir_mcp._v06_macos_linux.detect_dns_tunneling`](../dfir_mcp/src/dfir_mcp/_v06_macos_linux.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `dns_log_path` | string | Required | — | Path to DNS query log (BIND9 query.log, dnsmasq syslog, or plain-text) |
| `entropy_threshold` | number | Optional | `3.8` | Shannon entropy threshold for flagging a subdomain label (default 3.8) |
| `long_label_threshold` | integer | Optional | `50` | Label length threshold (default 50; DNS spec max is 63) |
| `volume_threshold` | integer | Optional | `50` | Min queries to same parent domain within window to flag (default 50) |
| `volume_window_seconds` | integer | Optional | `300` | Sliding window for volume check (default 300s = 5min) |
| `cursor` | integer | Optional | `0` | Minimum `0` |
| `limit` | integer | Optional | `200` | Minimum `1` |

### `detect_exfiltration`

Scan for data-exfiltration indicators: large archive files created shortly before network upload activity, uploads to suspicious domains, clipboard-staging, and abnormal byte transfer patterns.

Handler [`dfir_mcp.detect_exfiltration`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `fsevents_or_mft` | array of object | Optional | Omit | items[] from parse_fsevents or extract_mft_timeline |
| `network_events` | array of object | Optional | Omit | list of {ts, dst_host, dst_ip, bytes_sent, bytes_recv, process} |
| `browser_history` | array of object | Optional | Omit | items[] from parse_browser_history |
| `min_archive_bytes` | integer | Optional | `1048576` | — |

### `detect_extension_mismatch`

Compare one file signature with common filename extensions and report a heuristic mismatch.

Handler [`dfir_mcp._collections.detect_extension_mismatch`](../dfir_mcp/src/dfir_mcp/_collections.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |

### `detect_lateral_movement`

Detect lateral movement patterns by joining Security logon events (type 3 network, 4648 explicit-creds) with process creation events containing remote-admin tooling (PsExec, WMIExec, WinRM, PowerShell remoting, SC/SCHTASKS on \\host).

Handler [`dfir_mcp.detect_lateral_movement`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `logons` | array of object | Optional | Omit | successes list from analyze_windows_logons |
| `processes` | array of object | Optional | Omit | process records from get_process_tree |
| `proximity_seconds` | integer | Optional | `60` | — |

### `detect_nodejs_install_hooks`

Walk a directory tree for package.json files and extract any preinstall, postinstall, or install scripts.

Handler [`dfir_mcp._v05_supply_chain.detect_nodejs_install_hooks`](../dfir_mcp/src/dfir_mcp/_v05_supply_chain.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `search_root` | string | Required | — | — |
| `max_depth` | integer | Optional | `8` | Maximum `16` |
| `limit` | integer | Optional | `500` | Minimum `1`<br>Maximum `5000` |

### `detect_persistence`

Scan Registry Run keys + Services + Scheduled Tasks for persistence.

Handler [`dfir_mcp.detect_persistence`](../dfir_mcp/src/dfir_mcp/__init__.py)

No arguments. Pass `{}`.

### `detect_privilege_escalation`

Cross-platform detection of low-privilege → high-privilege transitions.

Handler [`dfir_mcp.detect_privilege_escalation`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `logons` | array of object | Optional | Omit | Windows logons (from analyze_windows_logons) OR Unix SSH accepts (from analyze_unix_auth) |
| `privilege_events` | array of object | Optional | Omit | Sudo/su on Unix, or Windows processes with user='SYSTEM' or integrity_level='High' |
| `proximity_seconds` | integer | Optional | `300` | — |

### `detect_pypi_typosquatting`

Examine site-packages directory entries and flag package names that are close (Levenshtein distance 1 or 2) to high-value PyPI packages, indicating possible typosquatting.

Handler [`dfir_mcp._v05_supply_chain.detect_pypi_typosquatting`](../dfir_mcp/src/dfir_mcp/_v05_supply_chain.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `site_packages_dir` | string | Required | — | — |
| `max_distance` | integer | Optional | `2` | Maximum `3` |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `1000` |

### `detect_python_backdoor_persistence`

Check for known backdoor persistence locations across user home directories.

Handler [`dfir_mcp._v05_supply_chain.detect_python_backdoor_persistence`](../dfir_mcp/src/dfir_mcp/_v05_supply_chain.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `home_root` | string | Required | — | User home directory or a directory containing user homes. |

### `detect_ransomware_behavior`

Detect TA0040 ransomware patterns: shadow-copy deletion (vssadmin/wmic/PowerShell Win32_ShadowCopy), mass taskkill or net stop sprees (&gt;=10 services in 2min), cipher /w (secure erase), event log clearing, ransom-note file names appearing, and mass file renames to known ransomware extensions.

Handler [`dfir_mcp.detect_ransomware_behavior`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `processes` | array of object | Optional | Omit | — |
| `fsevents_or_mft` | array of object | Optional | Omit | — |
| `mass_kill_window_seconds` | integer | Optional | `120` | — |

### `detect_timestomp_usn_crosscheck`

Flag MFT creation times earlier than the first USN FILE_CREATE for the same NTFS entry and sequence on one volume.

Handler [`dfir_mcp._windows.detect_timestomp_usn_crosscheck`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `mft_path` | string | Required | — | Path under the evidence root. |
| `usn_path` | string | Required | — | Path under the evidence root. |
| `tolerance_seconds` | integer | Optional | `5` | Minimum `0`<br>Maximum `9007199254740991` |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `detect_webshell`

Scan a web document root for likely webshells: suspicious file extensions in user-writable dirs, files containing eval(base64_decode(\$_POST)) / system(\$_GET) / JSP Runtime.exec, recent modifications compared to the rest of the tree, and known shell names (c99, r57, WSO, china chopper).

Handler [`dfir_mcp.detect_webshell`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `webroot` | string | Required | — | path inside EVIDENCE_ROOT to the web docroot |
| `max_file_size` | integer | Optional | `524288` | skip files larger than this (bytes) |
| `max_files_scanned` | integer | Optional | `5000` | — |

### `detect_wmi_persistence`

Identify permanent subscription bindings in a WMI __FilterToConsumerBinding export.

Handler [`dfir_mcp._windows.detect_wmi_persistence`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `extract_mft_timeline`

List creation events from raw NTFS \$MFT records or an MFTECmd CSV within an inclusive ISO 8601 time window.

Handler [`dfir_mcp.extract_mft_timeline`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `mft_path` | string | Required | — | — |
| `start` | string | Required | — | — |
| `end` | string | Required | — | — |
| `cursor` | integer | Optional | `0` | Minimum `0` |
| `limit` | integer | Optional | `500` | Minimum `1`<br>Maximum `500` |
| `path_contains` | string | Optional | `""` | — |

### `extract_webroot_mft_timeline`

List NTFS creation events under a specified web root during an inclusive ISO 8601 time window.

Handler [`dfir_mcp._timeline.extract_webroot_mft_timeline`](../dfir_mcp/src/dfir_mcp/_timeline.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `webroot` | string | Required | — | — |
| `start` | string | Required | — | — |
| `end` | string | Required | — | — |
| `cursor` | integer | Optional | `0` | Minimum `0`<br>Maximum `9007199254740991` |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `find_evidence_files`

Find files by a literal case-insensitive substring in their relative paths.

Handler [`dfir_mcp._collections.find_evidence_files`](../dfir_mcp/src/dfir_mcp/_collections.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `contains` | string | Required | — | — |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `get_amcache`

Parse Amcache.hve (sidecar CSV) for execution evidence.

Handler [`dfir_mcp.get_amcache`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `hive_path` | string | Required | — | — |
| `cursor` | integer | Optional | `0` | Minimum `0` |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `get_process_tree`

Reconstruct parent-child process chains from Sysmon/EDR CSV.

Handler [`dfir_mcp.get_process_tree`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `process_csv` | string | Required | — | — |
| `root_pid` | integer | Optional | Omit | — |

### `get_windows_system_info`

Read Windows version metadata from a SOFTWARE hive or a Win32_OperatingSystem or Get-ComputerInfo export.

Handler [`dfir_mcp._windows.get_windows_system_info`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `grep_shell_history_for_c2`

Search shell history files (zsh_history, bash_history, python_history) for known C2 domains and patterns associated with supply-chain attacks.

Handler [`dfir_mcp._v05_supply_chain.grep_shell_history_for_c2`](../dfir_mcp/src/dfir_mcp/_v05_supply_chain.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `history_file_path` | string | Required | — | — |
| `extra_patterns` | array of string | Optional | Omit | Additional regex patterns to match. |
| `limit` | integer | Optional | `200` | Minimum `1`<br>Maximum `5000` |

### `inspect_macos_unified_log`

Summarize exported macOS Unified Log events by process, with UTC coverage and counts.

Handler [`dfir_mcp._platforms.inspect_macos_unified_log`](../dfir_mcp/src/dfir_mcp/_platforms.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `list_evidence_tree`

List regular files and directories below a collection path, skipping symbolic links.

Handler [`dfir_mcp._collections.list_evidence_tree`](../dfir_mcp/src/dfir_mcp/_collections.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `list_installed_software`

List names, versions and publishers from offline package, Windows software or macOS SPApplicationsDataType exports.

Handler [`dfir_mcp._platforms.list_installed_software`](../dfir_mcp/src/dfir_mcp/_platforms.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `list_process_environment`

Read process environment variable names from an offline NUL-delimited or line-based KEY=value export.

Handler [`dfir_mcp._platforms.list_process_environment`](../dfir_mcp/src/dfir_mcp/_platforms.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `list_scheduled_tasks`

Enumerate all scheduled tasks from the evidence tree.

Handler [`dfir_mcp.list_scheduled_tasks`](../dfir_mcp/src/dfir_mcp/__init__.py)

No arguments. Pass `{}`.

### `list_windows_services`

List services and drivers from the active SYSTEM control set or rows in a Win32_Service export.

Handler [`dfir_mcp._windows.list_windows_services`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `match_sigma_rules`

Check JSONL events or a JSON array against the public Sigma pack. To check one original JSONL event, pass both line and line_sha256 from parse_jsonl_events. Set include_event=false to omit raw events. Review coverage, skipped rules and source references before drawing conclusions.

Handler [`dfir_mcp._v07_sigma.match_sigma_rules`](../dfir_mcp/src/dfir_mcp/_v07_sigma.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `event_log_path` | string | Required | — | — |
| `limit` | integer | Optional | `200` | Minimum `1`<br>Maximum `2000` |
| `line` | integer | Optional | Omit | Minimum `1`<br>Maximum `4096` |
| `line_sha256` | string | Optional | Omit | Pattern `"^[0-9a-f]{64}$"` |
| `include_event` | boolean | Optional | `true` | — |

### `parse_auditd_log`

Parse Linux auditd kernel-level audit logs (/var/log/audit/audit.log).

Handler [`dfir_mcp._v04_expansion.parse_auditd_log`](../dfir_mcp/src/dfir_mcp/_v04_expansion.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `audit_log_path` | string | Required | — | — |
| `syscall_filter` | array of string | Optional | Omit | — |
| `key_filter` | string | Optional | Omit | — |
| `exe_contains` | string | Optional | Omit | — |
| `time_window_start` | string | Optional | Omit | — |
| `time_window_end` | string | Optional | Omit | — |
| `limit` | integer | Optional | `500` | Minimum `1`<br>Maximum `5000` |

### `parse_bash_history`

Parse bash/zsh history file (~/.bash_history, ~/.zsh_history).

Handler [`dfir_mcp._v04_expansion.parse_bash_history`](../dfir_mcp/src/dfir_mcp/_v04_expansion.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `history_path` | string | Required | — | — |
| `log_format` | string | Optional | `"auto"` | Allowed values `"auto"`, `"bash"`, `"zsh"` |
| `command_contains` | string | Optional | Omit | — |
| `limit` | integer | Optional | `500` | Minimum `1`<br>Maximum `5000` |

### `parse_browser_history`

Parse browser history databases (Chrome/Edge Chromium SQLite, Firefox places.sqlite, Safari History.db).

Handler [`dfir_mcp.parse_browser_history`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `history_db` | string | Required | — | path to History (Chrome/Edge), places.sqlite (Firefox), or History.db (Safari) |
| `browser` | string | Optional | `"auto"` | Allowed values `"chrome"`, `"edge"`, `"firefox"`, `"safari"`, `"auto"` |
| `time_window_start` | string | Optional | Omit | — |
| `time_window_end` | string | Optional | Omit | — |
| `limit` | integer | Optional | `500` | Minimum `1`<br>Maximum `5000` |

### `parse_email_archive`

Read message headers from EML or mbox.

Handler [`dfir_mcp._collections.parse_email_archive`](../dfir_mcp/src/dfir_mcp/_collections.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `parse_evtx`

Read EVTX binary record headers without BinXML or event metadata from a flat EvtxECmd export.

Handler [`dfir_mcp._windows.parse_evtx`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `parse_fsevents`

Parse macOS FSEvents filesystem change journal (from /.fseventsd/).

Handler [`dfir_mcp.parse_fsevents`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `fsevents_csv` | string | Required | — | CSV produced by fsevents-parser (https://github.com/dlcowen/FSEventsParser) |
| `path_contains` | string | Optional | Omit | — |
| `flag_filter` | array of string | Optional | Omit | e.g. ['Created', 'Renamed', 'Removed'] |
| `limit` | integer | Optional | `500` | Minimum `1` |

### `parse_jsonl_events`

Preview selected event metadata from a UTF-8 .jsonl or .ndjson export. Cite the physical line and raw line digest. Check stop_reason and rejected before interpreting missing events. Exports only, no raw EVTX.

Handler [`dfir_mcp._jsonl.parse_jsonl_events`](../dfir_mcp/src/dfir_mcp/_jsonl.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `log_path` | string | Required | — | Path under the evidence root |
| `start_line` | integer | Optional | `1` | Minimum `1`<br>Maximum `4096` |
| `limit` | integer | Optional | `10` | Minimum `1`<br>Maximum `25` |

### `parse_jumplists`

Extract Jump List destinations, application IDs and entry metadata from a JLECmd table.

Handler [`dfir_mcp._windows.parse_jumplists`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `parse_knowledgec`

Parse macOS KnowledgeC.db (SQLite) — app usage, device activity, focus mode, location events.

Handler [`dfir_mcp.parse_knowledgec`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `knowledgec_db` | string | Required | — | — |
| `event_stream` | string | Optional | Omit | e.g. '/app/usage', '/app/inFocus', '/device/isLocked' |
| `limit` | integer | Optional | `500` | Minimum `1` |

### `parse_launchd_plist`

Parse a macOS LaunchAgent or LaunchDaemon plist for persistence indicators.

Handler [`dfir_mcp._v04_expansion.parse_launchd_plist`](../dfir_mcp/src/dfir_mcp/_v04_expansion.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `plist_path` | string | Required | — | — |

### `parse_linux_cron_jobs`

Enumerate Linux scheduled jobs across /etc/crontab, /etc/cron.d/, /etc/cron.{hourly,daily,weekly,monthly}/, /var/spool/cron/, and /etc/anacrontab.

Handler [`dfir_mcp._v06_macos_linux.parse_linux_cron_jobs`](../dfir_mcp/src/dfir_mcp/_v06_macos_linux.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `evidence_root` | string | Optional | `"."` | Directory under the evidence root. The default scans that root. |
| `flagged_only` | boolean | Optional | `false` | Return only jobs with at least one suspicious flag (default false) |
| `cursor` | integer | Optional | `0` | Minimum `0` |
| `limit` | integer | Optional | `500` | Minimum `1` |

### `parse_linux_shell_history`

Parse a bash/zsh history file.

Handler [`dfir_mcp.parse_linux_shell_history`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `history_path` | string | Required | — | — |

### `parse_linux_text_log`

Parse a Linux text log (apache/nginx access, syslog, messages, secure, audit dispatcher text mode).

Handler [`dfir_mcp.parse_linux_text_log`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `log_path` | string | Required | — | — |
| `max_records` | integer | Optional | `5000` | Maximum `100000` |

### `parse_lnk_files`

Read a binary Shell Link or LECmd table.

Handler [`dfir_mcp._windows.parse_lnk_files`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `parse_macos_quarantine`

Parse macOS LSQuarantineEvent SQLite database (~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2).

Handler [`dfir_mcp._v06_macos_linux.parse_macos_quarantine`](../dfir_mcp/src/dfir_mcp/_v06_macos_linux.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `quarantine_db_path` | string | Required | — | Path to QuarantineEventsV2 SQLite file (or copy thereof). Standard location: ~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2 |
| `time_window_start` | string | Optional | Omit | ISO 8601 start filter |
| `time_window_end` | string | Optional | Omit | ISO 8601 end filter |
| `flagged_only` | boolean | Optional | `false` | Return only events with suspicious flags. |
| `cursor` | integer | Optional | `0` | Minimum `0`<br>Pagination cursor |
| `limit` | integer | Optional | `200` | Minimum `1`<br>Max rows to return |

### `parse_powershell_history`

Index PSReadLine history by line span, cmdlet and normalized SHA-256.

Handler [`dfir_mcp._windows.parse_powershell_history`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `parse_prefetch`

Parse Prefetch .pf file (native header + PECmd sidecar JSON).

Handler [`dfir_mcp.parse_prefetch`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `prefetch_path` | string | Required | — | — |

### `parse_recycle_bin`

Parse a Windows Recycle Bin \$I v1 or v2 file for the original path, size and deletion time.

Handler [`dfir_mcp._windows.parse_recycle_bin`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `parse_registry_hive`

Read-only registry hive value extraction.

Handler [`dfir_mcp.parse_registry_hive`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `hive_path` | string | Required | — | Relative path within DFIR_EVIDENCE_ROOT to the hive file. |
| `key` | string | Required | — | Registry key path. Both forward and backslash separators accepted. Leading backslash optional. Example: 'Microsoft\\Windows NT\\CurrentVersion' or 'Microsoft/Windows NT/CurrentVersion'. |
| `value_name` | string | Optional | Omit | Optional — specific value name to extract. If omitted, all values under the key are returned. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `1000`<br>Max values returned when value_name is omitted. |

### `parse_sam_accounts`

Read local account names and RIDs from SAM Names keys or a local-account metadata export.

Handler [`dfir_mcp._windows.parse_sam_accounts`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `parse_shellbags`

Parse NTUSER.DAT ShellBags — folder-navigation history including network shares and removable drives.

Handler [`dfir_mcp.parse_shellbags`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `ntuser_hive` | string | Required | — | — |
| `limit` | integer | Optional | `200` | Minimum `1` |

### `parse_shimcache`

Parse AppCompatCache (ShimCache) from SYSTEM hive — execution + last-modified evidence.

Handler [`dfir_mcp.parse_shimcache`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `system_hive` | string | Required | — | — |
| `cursor` | integer | Optional | `0` | Minimum `0` |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `1000` |

### `parse_srum`

Read network usage counters by application and time from a SrumECmd network usage export.

Handler [`dfir_mcp._windows.parse_srum`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `parse_systemd_journal`

Parse systemd journal export (output of: journalctl -o json).

Handler [`dfir_mcp._v04_expansion.parse_systemd_journal`](../dfir_mcp/src/dfir_mcp/_v04_expansion.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `journal_export_path` | string | Required | — | — |
| `unit_filter` | string | Optional | Omit | — |
| `priority_max` | integer | Optional | Omit | — |
| `message_contains` | string | Optional | Omit | — |
| `time_window_start` | string | Optional | Omit | — |
| `time_window_end` | string | Optional | Omit | — |
| `limit` | integer | Optional | `500` | Minimum `1`<br>Maximum `5000` |

### `parse_systemd_units`

Parse one offline systemd unit or drop-in.

Handler [`dfir_mcp._platforms.parse_systemd_units`](../dfir_mcp/src/dfir_mcp/_platforms.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `parse_unified_log`

Parse macOS UnifiedLog JSON export (produced by `log show --style ndjson`).

Handler [`dfir_mcp.parse_unified_log`](../dfir_mcp/src/dfir_mcp/__init__.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `unifiedlog_json` | string | Required | — | — |
| `time_window_start` | string | Optional | Omit | — |
| `time_window_end` | string | Optional | Omit | — |
| `process_filter` | string | Optional | Omit | — |
| `limit` | integer | Optional | `500` | Minimum `1`<br>Maximum `5000` |

### `parse_userassist`

Decode UserAssist ROT13 names and 16- or 72-byte counters in NTUSER.DAT or Name/DataHex exports.

Handler [`dfir_mcp._windows.parse_userassist`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `parse_usn_journal`

Parse aligned USN V2/V3 journal records or a flat MFTECmd journal export.

Handler [`dfir_mcp._windows.parse_usn_journal`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `parse_vss`

Extract shadow copy identifiers, source volumes and timestamps from a Win32_ShadowCopy export.

Handler [`dfir_mcp._windows.parse_vss`](../dfir_mcp/src/dfir_mcp/_windows.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `query_macos_unified_log`

Filter exported macOS Unified Log events by process, subsystem and literal message substring.

Handler [`dfir_mcp._platforms.query_macos_unified_log`](../dfir_mcp/src/dfir_mcp/_platforms.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `process` | string | Optional | `""` | — |
| `subsystem` | string | Optional | `""` | — |
| `contains` | string | Optional | `""` | — |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `query_tanium_recorder`

Query a normalized, offline Tanium Recorder export by event type, host or process basename.

Handler [`dfir_mcp._platforms.query_tanium_recorder`](../dfir_mcp/src/dfir_mcp/_platforms.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `event_type` | string | Optional | `""` | — |
| `host` | string | Optional | `""` | — |
| `process` | string | Optional | `""` | — |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `read_evidence_text`

Preview numbered UTF-8 text lines from a single file, starting at the one-based line number.

Handler [`dfir_mcp._collections.read_evidence_text`](../dfir_mcp/src/dfir_mcp/_collections.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `start_line` | integer | Optional | `1` | Minimum `0`<br>Maximum `9007199254740991` |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `report_log_coverage`

Measure timestamp coverage and gaps in a structured event export or W3C log with a fields header.

Handler [`dfir_mcp._timeline.report_log_coverage`](../dfir_mcp/src/dfir_mcp/_timeline.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `gap_seconds` | integer | Optional | `3600` | Minimum `0`<br>Maximum `9007199254740991` |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `scan_pth_files_for_supply_chain_iocs`

Scan a Python site-packages directory tree for .pth files and flag any with known-malicious basenames or suspicious content patterns.

Handler [`dfir_mcp._v05_supply_chain.scan_pth_files_for_supply_chain_iocs`](../dfir_mcp/src/dfir_mcp/_v05_supply_chain.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `search_root` | string | Required | — | Directory to walk recursively. Usually site-packages or evidence_root. |
| `max_depth` | integer | Optional | `8` | Maximum `16` |
| `limit` | integer | Optional | `500` | Minimum `1`<br>Maximum `5000` |

### `scan_site_packages_autorun_modules`

Scan a captured site-packages directory or one .pth, .start, sitecustomize.py or usercustomize.py file without importing code.

Handler [`dfir_mcp._platforms.scan_site_packages_autorun_modules`](../dfir_mcp/src/dfir_mcp/_platforms.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `search_evidence_content`

Locate literal text in small UTF-8 files.

Handler [`dfir_mcp._collections.search_evidence_content`](../dfir_mcp/src/dfir_mcp/_collections.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `contains` | string | Required | — | — |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `search_macos_process_memory`

Locate a known non-sensitive UTF-8 marker in a prepared macOS process memory slice.

Handler [`dfir_mcp._platforms.search_macos_process_memory`](../dfir_mcp/src/dfir_mcp/_platforms.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `marker` | string | Required | — | — |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `validate_sigma_rule`

Check a local Sigma YAML rule against the detection subset supported by match_sigma_rules without executing it.

Handler [`dfir_mcp._collections.validate_sigma_rule`](../dfir_mcp/src/dfir_mcp/_collections.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |

### `verify_macos_process_memory`

Verify a prepared macOS process memory slice or byte range against an expected SHA-256.

Handler [`dfir_mcp._platforms.verify_macos_process_memory`](../dfir_mcp/src/dfir_mcp/_platforms.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `expected_sha256` | string | Required | — | — |
| `cursor` | integer | Optional | `0` | Minimum `0`<br>Maximum `9007199254740991` |
| `length` | integer | Optional | `0` | Minimum `0`<br>Maximum `9007199254740991` |

## External adapters

- [`sift_amcacheparser_parse`](#sift_amcacheparser_parse), [`sift_evtxecmd_filter_eids`](#sift_evtxecmd_filter_eids), [`sift_evtxecmd_parse`](#sift_evtxecmd_parse), [`sift_mftecmd_parse`](#sift_mftecmd_parse)
- [`sift_mftecmd_timestomp`](#sift_mftecmd_timestomp), [`sift_pecmd_parse`](#sift_pecmd_parse), [`sift_pecmd_run_history`](#sift_pecmd_run_history), [`sift_plaso_log2timeline`](#sift_plaso_log2timeline)
- [`sift_plaso_psort`](#sift_plaso_psort), [`sift_recmd_query_key`](#sift_recmd_query_key), [`sift_recmd_run_batch`](#sift_recmd_run_batch), [`sift_tsk_fls_list`](#sift_tsk_fls_list)
- [`sift_tsk_fs_stat`](#sift_tsk_fs_stat), [`sift_tsk_icat_extract`](#sift_tsk_icat_extract), [`sift_tsk_partition_table`](#sift_tsk_partition_table), [`sift_vol3_linux_bash`](#sift_vol3_linux_bash)
- [`sift_vol3_linux_pslist`](#sift_vol3_linux_pslist), [`sift_vol3_mac_bash`](#sift_vol3_mac_bash), [`sift_vol3_windows_cmdline`](#sift_vol3_windows_cmdline), [`sift_vol3_windows_dlllist`](#sift_vol3_windows_dlllist)
- [`sift_vol3_windows_malfind`](#sift_vol3_windows_malfind), [`sift_vol3_windows_netscan`](#sift_vol3_windows_netscan), [`sift_vol3_windows_pslist`](#sift_vol3_windows_pslist), [`sift_vol3_windows_psscan`](#sift_vol3_windows_psscan)
- [`sift_vol3_windows_pstree`](#sift_vol3_windows_pstree), [`sift_vol3_windows_runkey`](#sift_vol3_windows_runkey), [`sift_vol3_windows_svcscan`](#sift_vol3_windows_svcscan), [`sift_yara_scan_dir`](#sift_yara_scan_dir)
- [`sift_yara_scan_file`](#sift_yara_scan_file)

### `sift_amcacheparser_parse`

Parse Amcache.hve with AmcacheParser.

Handler [`dfir_mcp.sift_adapters.amcacheparser.sift_amcacheparser_parse`](../dfir_mcp/src/dfir_mcp/sift_adapters/amcacheparser.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `amcache_path` | string | Required | — | Path to Amcache.hve (typically %SystemRoot%\AppCompat\Programs\Amcache.hve) |
| `include_associated_files` | boolean | Optional | `true` | Include the AssociatedFiles companion CSV (if produced) |
| `limit` | integer | Optional | `10000` | Minimum `1` |

### `sift_evtxecmd_filter_eids`

Parse EVTX file(s) and filter to specific Event IDs.

Handler [`dfir_mcp.sift_adapters.evtxecmd.sift_evtxecmd_filter_eids`](../dfir_mcp/src/dfir_mcp/sift_adapters/evtxecmd.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `evtx_path` | string | Required | — | — |
| `event_ids` | array of string | Optional | Omit | Event IDs to keep (string form). Empty = use defaults. |
| `limit` | integer | Optional | `10000` | Minimum `1` |

### `sift_evtxecmd_parse`

Parse Windows EVTX file(s) via EvtxECmd.

Handler [`dfir_mcp.sift_adapters.evtxecmd.sift_evtxecmd_parse`](../dfir_mcp/src/dfir_mcp/sift_adapters/evtxecmd.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `evtx_path` | string | Required | — | Path to .evtx file or directory of .evtx files |
| `limit` | integer | Optional | `10000` | Minimum `1`<br>Max events to return |

### `sift_mftecmd_parse`

Parse a Windows \$MFT file via Eric Zimmerman's MFTECmd.

Handler [`dfir_mcp.sift_adapters.mftecmd.sift_mftecmd_parse`](../dfir_mcp/src/dfir_mcp/sift_adapters/mftecmd.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `mft_path` | string | Required | — | Path to \$MFT file (must be inside EVIDENCE_ROOT) |
| `limit` | integer | Optional | `5000` | Minimum `1`<br>Max records to return (default 5000) |

### `sift_mftecmd_timestomp`

Detect \$SI &lt; \$FN timestomp anomalies (MITRE T1070.006).

Handler [`dfir_mcp.sift_adapters.mftecmd.sift_mftecmd_timestomp`](../dfir_mcp/src/dfir_mcp/sift_adapters/mftecmd.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `mft_path` | string | Required | — | — |
| `tolerance_seconds` | integer | Optional | `1` | Allowed clock-resolution skew (default 1s) |
| `executables_only` | boolean | Optional | `false` | Only return findings on .exe/.dll/.ps1/etc. |

### `sift_pecmd_parse`

Parse Windows Prefetch (.pf) files via Eric Zimmerman's PECmd.

Handler [`dfir_mcp.sift_adapters.pecmd.sift_pecmd_parse`](../dfir_mcp/src/dfir_mcp/sift_adapters/pecmd.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `prefetch_path` | string | Required | — | Path to .pf file or %SystemRoot%\Prefetch directory |
| `limit` | integer | Optional | `5000` | Minimum `1` |

### `sift_pecmd_run_history`

Extract per-executable run history from a Prefetch directory.

Handler [`dfir_mcp.sift_adapters.pecmd.sift_pecmd_run_history`](../dfir_mcp/src/dfir_mcp/sift_adapters/pecmd.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `prefetch_path` | string | Required | — | — |
| `limit` | integer | Optional | `200` | Minimum `1` |

### `sift_plaso_log2timeline`

Run log2timeline against an evidence source (disk image, mount point, or single artifact). Produces a .plaso storage file. WARNING: this can take HOURS on a full disk image. Use a specific parser via 'parsers' to scope down (e.g. 'mft,evtx,prefetch').

Handler [`dfir_mcp.sift_adapters.plaso.sift_plaso_log2timeline`](../dfir_mcp/src/dfir_mcp/sift_adapters/plaso.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `source_path` | string | Required | — | Disk image / mount / artifact path |
| `output_storage_path` | string | Required | — | Relative or absolute path under DFIR_DERIVED_ROOT for the .plaso file |
| `parsers` | string | Optional | `""` | Comma-separated parser preset (e.g. 'mft,evtx,prefetch'). Empty = all. |
| `timeout_seconds` | integer | Optional | `21600` | Minimum `1` |

### `sift_plaso_psort`

Filter and render a .plaso storage file via psort.

Handler [`dfir_mcp.sift_adapters.plaso.sift_plaso_psort`](../dfir_mcp/src/dfir_mcp/sift_adapters/plaso.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `storage_path` | string | Required | — | Path to .plaso storage file |
| `output_format` | string | Optional | `"l2tcsv"` | Output format (l2tcsv, json_line, dynamic) |
| `filter_expression` | string | Optional | `""` | psort filter expression (e.g. 'date &gt; "2026-04-22"') |
| `limit` | integer | Optional | `10000` | Minimum `1` |

### `sift_recmd_query_key`

Query a specific registry key path inside a hive.

Handler [`dfir_mcp.sift_adapters.recmd.sift_recmd_query_key`](../dfir_mcp/src/dfir_mcp/sift_adapters/recmd.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `hive_path` | string | Required | — | — |
| `key_path` | string | Required | — | Registry key path (e.g. 'Software\\Microsoft\\Windows\\CurrentVersion\\Run') |

### `sift_recmd_run_batch`

Run a RECmd batch file against a registry hive.

Handler [`dfir_mcp.sift_adapters.recmd.sift_recmd_run_batch`](../dfir_mcp/src/dfir_mcp/sift_adapters/recmd.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `hive_path` | string | Required | — | Path to registry hive (NTUSER.DAT, SYSTEM, SOFTWARE, etc.) |
| `batch_name` | string | Optional | `"ASEPs"` | One of: ASEPs (default), kroll, USB, All |
| `limit` | integer | Optional | `5000` | Minimum `1` |

### `sift_tsk_fls_list`

List root directory entries in a raw image at an offset in 512-byte sectors with fls.

Handler [`dfir_mcp._offline.sift_tsk_fls_list`](../dfir_mcp/src/dfir_mcp/_offline.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `offset` | integer | Optional | `0` | Minimum `0`<br>Maximum `9007199254740991` |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `sift_tsk_fs_stat`

Read filesystem statistics in a raw image at an offset in 512-byte sectors with fsstat.

Handler [`dfir_mcp._offline.sift_tsk_fs_stat`](../dfir_mcp/src/dfir_mcp/_offline.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `offset` | integer | Optional | `0` | Minimum `0`<br>Maximum `9007199254740991` |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `sift_tsk_icat_extract`

Hash a raw image inode with icat and preview up to 4096 bytes in base64.

Handler [`dfir_mcp._offline.sift_tsk_icat_extract`](../dfir_mcp/src/dfir_mcp/_offline.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `inode` | integer | Required | — | Minimum `0`<br>Maximum `9007199254740991` |
| `offset` | integer | Optional | `0` | Minimum `0`<br>Maximum `9007199254740991` |

### `sift_tsk_partition_table`

Read the partition table of a single raw image with mmls using 512-byte sectors.

Handler [`dfir_mcp._offline.sift_tsk_partition_table`](../dfir_mcp/src/dfir_mcp/_offline.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `sift_vol3_linux_bash`

Recover bash history from a Linux memory image.

Handler [`dfir_mcp.sift_adapters.volatility3.sift_vol3_linux_bash`](../dfir_mcp/src/dfir_mcp/sift_adapters/volatility3.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `image_path` | string | Required | — | — |

### `sift_vol3_linux_pslist`

List active Linux processes from a memory image.

Handler [`dfir_mcp.sift_adapters.volatility3.sift_vol3_linux_pslist`](../dfir_mcp/src/dfir_mcp/sift_adapters/volatility3.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `image_path` | string | Required | — | — |

### `sift_vol3_mac_bash`

Recover bash history from a macOS memory image.

Handler [`dfir_mcp.sift_adapters.volatility3.sift_vol3_mac_bash`](../dfir_mcp/src/dfir_mcp/sift_adapters/volatility3.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `image_path` | string | Required | — | — |

### `sift_vol3_windows_cmdline`

Per-process command line.

Handler [`dfir_mcp.sift_adapters.volatility3.sift_vol3_windows_cmdline`](../dfir_mcp/src/dfir_mcp/sift_adapters/volatility3.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `image_path` | string | Required | — | — |

### `sift_vol3_windows_dlllist`

Loaded DLLs per process.

Handler [`dfir_mcp.sift_adapters.volatility3.sift_vol3_windows_dlllist`](../dfir_mcp/src/dfir_mcp/sift_adapters/volatility3.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `image_path` | string | Required | — | — |
| `pid` | integer | Optional | Omit | Filter to specific PID |

### `sift_vol3_windows_malfind`

Find RWX (read+write+execute) memory regions — process injection / reflective DLL signal.

Handler [`dfir_mcp.sift_adapters.volatility3.sift_vol3_windows_malfind`](../dfir_mcp/src/dfir_mcp/sift_adapters/volatility3.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `image_path` | string | Required | — | — |

### `sift_vol3_windows_netscan`

Active TCP/UDP connections, sockets, listeners.

Handler [`dfir_mcp.sift_adapters.volatility3.sift_vol3_windows_netscan`](../dfir_mcp/src/dfir_mcp/sift_adapters/volatility3.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `image_path` | string | Required | — | — |

### `sift_vol3_windows_pslist`

List active processes from a Windows memory image (Volatility 3 windows.pslist.PsList plugin).

Handler [`dfir_mcp.sift_adapters.volatility3.sift_vol3_windows_pslist`](../dfir_mcp/src/dfir_mcp/sift_adapters/volatility3.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `image_path` | string | Required | — | Path to .raw / .vmem / .dmp memory image |

### `sift_vol3_windows_psscan`

Pool-tag scan for hidden processes (DKOM / unlinked _EPROCESS).

Handler [`dfir_mcp.sift_adapters.volatility3.sift_vol3_windows_psscan`](../dfir_mcp/src/dfir_mcp/sift_adapters/volatility3.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `image_path` | string | Required | — | — |

### `sift_vol3_windows_pstree`

Process tree (parent → child) from Windows memory image.

Handler [`dfir_mcp.sift_adapters.volatility3.sift_vol3_windows_pstree`](../dfir_mcp/src/dfir_mcp/sift_adapters/volatility3.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `image_path` | string | Required | — | — |

### `sift_vol3_windows_runkey`

Read the Run / RunOnce registry keys from memory hives.

Handler [`dfir_mcp.sift_adapters.volatility3.sift_vol3_windows_runkey`](../dfir_mcp/src/dfir_mcp/sift_adapters/volatility3.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `image_path` | string | Required | — | — |
| `key` | string | Optional | `"Software\\Microsoft\\Windows\\CurrentVersion\\Run"` | Registry key path |

### `sift_vol3_windows_svcscan`

Windows services in memory.

Handler [`dfir_mcp.sift_adapters.volatility3.sift_vol3_windows_svcscan`](../dfir_mcp/src/dfir_mcp/sift_adapters/volatility3.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `image_path` | string | Required | — | — |

### `sift_yara_scan_dir`

Recursively scan a directory tree with YARA rules.

Handler [`dfir_mcp.sift_adapters.yara.sift_yara_scan_dir`](../dfir_mcp/src/dfir_mcp/sift_adapters/yara.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `rules_path` | string | Required | — | — |
| `target_dir` | string | Required | — | — |
| `fast_mode` | boolean | Optional | `true` | — |
| `max_file_size` | integer | Optional | `52428800` | Skip files larger than this (bytes; default 50 MiB) |

### `sift_yara_scan_file`

Scan a single file with YARA rules.

Handler [`dfir_mcp.sift_adapters.yara.sift_yara_scan_file`](../dfir_mcp/src/dfir_mcp/sift_adapters/yara.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `rules_path` | string | Required | — | Path to .yar / .yara rules file (or compiled rules) |
| `target_path` | string | Required | — | Path to the file to scan |
| `fast_mode` | boolean | Optional | `true` | Stop matching once first match found (-f) |

## Packet analysis

- [`pcap_capture_info`](#pcap_capture_info), [`pcap_conversations`](#pcap_conversations), [`pcap_dns_queries`](#pcap_dns_queries), [`pcap_http_requests`](#pcap_http_requests)
- [`pcap_protocol_hierarchy`](#pcap_protocol_hierarchy), [`pcap_tls_handshakes`](#pcap_tls_handshakes)

### `pcap_capture_info`

Read capture type, encapsulation, size, packet count and time range with capinfos.

Handler [`dfir_mcp._offline.pcap_capture_info`](../dfir_mcp/src/dfir_mcp/_offline.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |

### `pcap_conversations`

Show TCP and UDP conversation statistics as TShark report lines from a saved capture.

Handler [`dfir_mcp._offline.pcap_conversations`](../dfir_mcp/src/dfir_mcp/_offline.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `pcap_dns_queries`

Read DNS request frames with the first query name and type from a saved capture.

Handler [`dfir_mcp._offline.pcap_dns_queries`](../dfir_mcp/src/dfir_mcp/_offline.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `pcap_http_requests`

Read the first HTTP method, host and URI per decoded request frame from a saved capture.

Handler [`dfir_mcp._offline.pcap_http_requests`](../dfir_mcp/src/dfir_mcp/_offline.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `pcap_protocol_hierarchy`

Show protocol hierarchy statistics as TShark report lines from a saved capture.

Handler [`dfir_mcp._offline.pcap_protocol_hierarchy`](../dfir_mcp/src/dfir_mcp/_offline.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

### `pcap_tls_handshakes`

Read the first TLS handshake type, legacy version and server name per decoded frame.

Handler [`dfir_mcp._offline.pcap_tls_handshakes`](../dfir_mcp/src/dfir_mcp/_offline.py)

| Argument | JSON type | Presence | Default | Limits and notes |
| --- | --- | --- | --- | --- |
| `path` | string | Required | — | Path under the evidence root. |
| `limit` | integer | Optional | `100` | Minimum `1`<br>Maximum `500` |

## Regenerating this reference

Edit the tool declarations and run these commands from the repository root.
The generator reads schemas and handler signatures without opening evidence or invoking tools.

```bash
python3 scripts/generate_mcp_reference.py
python3 scripts/generate_mcp_reference.py --check
```

Registry SHA-256 `6ccaf07ac34c067da9df1c92de2b8cbd9a745c4a2e1c1a4d8537103f797b7ada`
