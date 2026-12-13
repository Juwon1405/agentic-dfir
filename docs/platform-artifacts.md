# Offline platform artifacts

Choose a prepared artifact under the evidence root. Each tool takes `path`. The examples below use synthetic filenames. The tools read existing exports without contacting a service, inspecting the local host, loading a module from evidence or executing recorded commands.

Single-file results include a relative path and SHA-256 digest, `records`, `total` and `truncated`. A record number starts at one and refers to the original export, even after filtering. The row limit defaults to 100 and ranges from 1 to 500. Single-file responses can truncate earlier at the 512 KiB row budget. Inputs are limited to 16 MiB and structured exports to 100,000 records. Split large exports before analysis and keep a record of how the chunks map to the original.

The structured readers accept JSON objects, arrays, JSON Lines and named CSV or TSV columns in UTF-8 or BOM-marked UTF-16. Use a JSON array for a known empty export. Preserve timestamps as `YYYY-MM-DDTHH:MM:SS` or the space-separated equivalent, with optional fractional seconds up to six places and an optional `Z`, `±HHMM` or `±HH:MM` offset. A missing offset leaves `utc` null. CloudTrail events require an offset.

Keep marker and filter arguments free of secrets. Tool calls may appear in audit logs. Output can contain filenames, hostnames, addresses, process names and other potentially identifying metadata. Review these fields before sharing results.

## macOS Unified Log

Use the structured events from a [macOS log show export](https://man.freebsd.org/cgi/man.cgi?apropos=0&manpath=macOS+27.0&query=log&sektion=1). Raw tracev3 data and log archive directories require a separate export. Provide one event per object with `timestamp` and at least one of `processImagePath`, `process`, `subsystem` or `eventType`. Optional fields include `processID`, `category`, `messageType` and `eventMessage`. Exclude exporter summaries and headers from JSON Lines.

| Tool | Use |
| --- | --- |
| `inspect_macos_unified_log` | Count events by process basename and find the earliest and latest timestamps with known offsets. The total counts process groups. |
| `decode_macos_unified_log` | Normalize timestamps and process metadata in export order. The SHA-256 covers the UTF-8 bytes of each decoded message. An absent message has a null digest. |
| `query_macos_unified_log` | Combine exact `process` basename and `subsystem` filters with a literal, case-sensitive `contains` search on the message. |
| `analyze_macos_screen_sharing` | Select the screensharingd, Screen Sharing and screensharingagent processes or the com.apple.screensharing subsystem and its children. Label English message fragments related to authentication, connections and disconnections. |

A matching phrase is a lead. A session conclusion requires context from adjacent events. Localized and redacted messages can leave the clue list empty.

Example arguments for `query_macos_unified_log` follow.

```json
{"path":"unified.ndjson","process":"screensharingd","contains":"Authentication","limit":10}
```

## macOS memory slices

Use a prepared binary slice with a documented origin. A file offset starts at zero and has no implied mapping to a virtual address.

1. Call `search_macos_process_memory` with `{"path":"sample.bin","marker":"demo-text"}`. The literal marker must occupy 4 to 512 UTF-8 bytes. The tool counts non-overlapping occurrences, returns offsets and byte lengths, and includes the marker digest. It omits surrounding bytes.
2. Call `verify_macos_process_memory` with the same path, a known `expected_sha256` and optional byte `cursor` and `length`. Length zero checks from the cursor through EOF. The default checks the entire file. Only a non-empty, in-bounds range is accepted. The record includes the computed digest and a boolean `matches`. Use an independently obtained digest to check integrity.

## Cloud and endpoint exports

`analyze_aws_cloudtrail` reads uncompressed [AWS CloudTrail API events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html) in a `Records` array or as individual objects. Each event needs `eventTime`, `eventName` and `eventSource`. The tool reports the event count and the number with a nonempty `errorCode`. Set `errors_only` to filter the returned records. Absence of a code alone cannot establish success. The output omits request parameters, response bodies and identity details beyond the identity type. Insights events with nested action names require a separate export.

`query_tanium_recorder` reads a normalized offline table prepared from Recorder data. Map fields to the following columns before use. The optional `event_type`, `host` and `process` filters require exact matches. Keep the process field to a basename and omit command lines and sensitive payloads. The reader has no connection to a management console.

| Required columns | Optional columns |
| --- | --- |
| `timestamp`, `event_type` | `host`, `process_name`, `pid` |
| `Timestamp`, `Event Type` | `Computer Name`, `Process Name`, `PID` |

```csv
timestamp,event_type,host,process_name,pid
2026-06-01T09:00:00Z,Process,host-1,editor.exe,41
```

## System and package inventory

- `list_process_environment` reads a captured `KEY=value` stream. NUL bytes delimit entries when present. Otherwise each line must be a separate assignment. Use NUL delimiters for multiline values. Keys must be ASCII identifiers up to 255 characters. Results show names and occurrence counts only.
- `list_installed_software` accepts package lists with `name` and optional `version`, Windows exports using `DisplayName`, `DisplayVersion` and `Publisher`, or a macOS `SPApplicationsDataType` array using `_name` and `version`. Each row represents one inventory observation.
- `parse_systemd_units` reads one UTF-8 unit file or drop-in using a subset of [systemd syntax](https://man7.org/linux/man-pages/man7/systemd.syntax.7.html). It preserves repeated keys, empty assignments and first line numbers. It strips surrounding whitespace, joins backslash continuations with a space, skips comments and hashes the resulting values. Simple absolute executable paths are reported for Exec directives. It does not evaluate quoting, interpolation, file precedence or activation state.
- `scan_site_packages_autorun_modules` accepts a single candidate file or the top level of an exported site-packages directory. It flags customization module filenames, executable-style `.pth` lines beginning with `import` followed by a space or tab, and `.start` entry points in `package.module:callable` form. Text files must use UTF-8. Findings are static candidates. [Python startup behavior](https://docs.python.org/3.15/library/site.html) varies by interpreter version and configuration, including how matching `.pth` and `.start` filenames interact.

The directory scan inspects up to 4,096 immediate entries and reads up to 256 candidate files totaling 16 MiB. It skips hidden path configuration files, counts skipped candidate symlinks and non-files, and stops with an error on overflow. It returns the relative directory, matching filenames and per-file digests. It neither descends into subdirectories nor imports startup modules.
