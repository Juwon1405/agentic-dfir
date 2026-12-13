# Checking event records with Sigma

Use `match_sigma_rules` to compare event records with the bundled rules. A hit
identifies a pattern for review. Check the underlying event, source type and
surrounding activity before assigning a cause. No matches can mean missing
fields, limited coverage or a rule that does not apply to this source.

## Check a specific JSON Lines event

Use an exported UTF-8 JSONL or NDJSON file under the configured evidence root.
For example, a synthetic log named `events.jsonl` might contain this line.

```json
{"EventID":4720,"subject":"example"}
```

The following Python example uses the local MCP registry. Set
`DFIR_EVIDENCE_ROOT` before importing `dfir_mcp`. Run this from an environment
where the public packages and PyYAML are installed.

```python
from dfir_mcp import call_tool

preview = call_tool("parse_jsonl_events", {"log_path": "events.jsonl"})
if not preview["events"]:
    raise ValueError("Review the preview limits and rejected records")
row = preview["events"][0]
result = call_tool("match_sigma_rules", {
    "event_log_path": preview["source"]["path"],
    "line": row["line"],
    "line_sha256": row["line_sha256"],
    "include_event": False,
})
if "error" in result:
    raise ValueError(result["error"])
for hit in result["matches"]:
    print(hit["rule_file"], hit["line"], hit["line_sha256"])
```

The matcher reads the original line and verifies the digest of its exact bytes,
including the line ending. It can check fields the preview leaves out.
A change to that line returns `line_digest_mismatch`. This check covers only the
selected line. The result reports `selected_line` and `complete=false`.

## Scan a file and interpret coverage

Omit both `line` and `line_sha256` to scan a JSONL log or a JSON array. Keep
`include_event` set to `false` to avoid returning event contents. The default
is `true` for existing callers. Review the data before passing any output to
another service.

| Output | Interpretation |
|---|---|
| `event_count`, `match_count` | Accepted events checked and rule hits across those events. One event may match several rules. |
| `line`, `line_sha256` | One-based physical JSONL line and raw line digest for each hit. |
| `array_index`, `array_sha256` | Zero-based element index on each array hit and the full array file digest on the result. |
| `stop_reason` | `eof`, `selected_line`, `event_limit`, `record_limit` or `byte_limit`. |
| `rejected` | Invalid, oversized, ambiguous or non-object records excluded from evaluation. |
| `skipped_rules` | Rule files that could not be loaded or compiled. |
| `unobserved_fields` | Rule fields without a scalar value in any accepted record. Check the export format. |
| `matches_truncated`, `event_omitted` | The output budget limited the hit list or the event contents for one hit. |
| `complete` | File scan reached EOF without rejected records, skipped rules or a truncated hit list. Check field coverage separately. |

The default `limit` is 200 accepted events, adjustable from 1 to 2,000. The
reader checks up to 4,096 records within the first 1 MiB. JSONL lines over
64 KiB including line endings are rejected. A partial final line at the byte
limit is excluded. Files starting with `[` are interpreted as arrays during
a file scan. Oversized or malformed arrays return an error.

## Rule pack and field mapping

The matcher reads the manifest in `dfir_sigma/pack.yml` and sorts the
`.yml` files in its `rules_dir`. Use only trusted rule packs. The manifest
version identifies the rules independently of the application version.
The [playbook](../dfir_playbook/) guides the investigation. The rules test
individual records.

- Field names are case-sensitive and normally refer to top-level keys.
  Nested `Event.System.EventID` supplies `EventID` when the top-level value
  is absent. Conflicting IDs cause the record to be rejected.
- Values use case-insensitive scalar comparisons. Rules can specify equality,
  `|contains`, `|startswith` or `|endswith`. Fields in a map must all match.
  A list of maps allows alternatives. Conditions support named selections,
  parentheses, `and` and `or`.
- The matcher skips unsupported conditions, modifiers, wildcards and list-valued
  field tests. It does not apply `logsource` filters, infer missing fields or
  correlate across events. Check the rule file's source requirements and false
  positives when reviewing hits.
