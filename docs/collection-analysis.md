# Investigating a collection

Start with a read-only copy. Set `DFIR_EVIDENCE_ROOT` to the collection directory when calling the MCP API directly. Use a relative path, such as `logs/access.log`. A path of `.` selects the collection root. For the command line workflow, see [Running an investigation](./investigations.md).

## Find a record

Use a narrow search and confirm the returned record with a dedicated parser. The following example reads an existing W3C export. Set the file name to match your collection.

```python
from dfir_mcp import call_tool

files = call_tool("find_evidence_files", {"path": ".", "contains": "access.log"})
for item in files["records"]:
    coverage = call_tool("report_log_coverage", {"path": item["path"]})
    print(item["path"], coverage["dated"], coverage["undated"])
```

| Tool | Scope |
| --- | --- |
| `list_evidence_tree` | List regular files and directories. A walk skips symlinks and stops with an error above 20,000 entries. |
| `find_evidence_files` | Match a literal, case-insensitive path fragment. |
| `search_evidence_content` | Match a literal in UTF-8 text. Returns line numbers and SHA-256 digests including the original line endings. Files over 2 MiB and inputs beyond a combined 32 MiB budget are skipped. Inspect `complete`. |
| `read_evidence_text` | Read up to 500 lines, starting at `start_line`. Lines longer than 512 characters carry a clipping flag. Use the original file for verification. |
| `detect_extension_mismatch` | Compare common signatures and extensions. An unknown signature yields a null mismatch. Inspect the content before interpreting a mismatch. |
| `parse_email_archive` | Read selected EML or mbox message headers, up to 64 KiB per header block. Mbox boundaries use the conventional unescaped `From ` delimiter. No attachment or body extraction. |
| `validate_sigma_rule` | Check one local rule against the public matcher's supported expression subset, title and log source. Reject duplicates, anchors and aliases. The check does not load the rule into a pack. |

Generic text and structured exports are limited to 16 MiB. The structured reader accepts up to 100,000 CSV, TSV, JSON or JSON Lines records. The Sigma validator accepts one YAML file up to 256 KiB. Split larger files outside the evidence tree and preserve their acquisition hashes. Results, file names and excerpts can contain sensitive data. Live sessions can transmit them to a model provider.

## Check time coverage

`report_log_coverage` reads a W3C log containing a `#Fields:` directive or a structured export with a `timestamp`, `time`, `TimeCreated`, `UtcTime`, `eventTime`, `@timestamp` or `DateTime` column. Use ISO 8601 timestamps with explicit offsets. The reader treats an unspecified offset as UTC. Gaps strictly greater than `gap_seconds` are intervals between observed events. They may reflect quiet periods or collection gaps.

`correlate_web_requests_to_processes` takes a `request_path` and a structured `process_path`. The default window extends five seconds on either side of a request. Check the signed time difference, clock alignment, host identity and process context. Multiple candidates can fall within one window. A time match cannot establish which request started a process.

`analyze_web_access_log` reads W3C column names from the current header, including changes within a file. Rows with an ambiguous column count are reported as malformed. Preserve such lines for manual examination.

## Read NTFS timestamps

`extract_mft_timeline` accepts a raw NTFS `$MFT` or an MFTECmd CSV. Both `start` and `end` are inclusive. Use `path_contains` to filter a path fragment. `extract_webroot_mft_timeline` filters on web root path components. For a CSV, include `ParentPath`, `FileName` and `Created0x10` or `Created`. The reader also accepts `EntryNumber`, `LastModified0x10` and `LastAccess0x10`.

The raw reader checks the update sequence array and reads resident standard information and file name attributes. It supports 1,024, 2,048 and 4,096 byte records with a 512 byte fixup stride, up to 300,000 records. It chooses one name per entry and follows parent references while their sequence numbers match. An unresolved parent yields a partial path. Check `path_complete`, `in_use` and `skipped_records`. The reader does not reconstruct all hard links or follow external attribute lists. File creation time alone does not establish execution.

For the structure definitions see Microsoft's [file record segment header](https://learn.microsoft.com/en-us/windows/win32/devnotes/file-record-segment-header) and [attribute record header](https://learn.microsoft.com/en-us/windows/win32/devnotes/attribute-record-header).

See [Windows artifacts](./windows-artifacts.md), [platform exports](./platform-artifacts.md), [packet and disk tools](./offline-adapters.md) and the [MCP reference](./mcp-reference.md) for other inputs and limits.
