# Examine a prepared agent trace

Use this offline command to compare an assistant's statements with the
tool requests and results recorded in a JSON Lines export. The distinction
between a claim and evidence of activity draws on
[AgentDFIR](https://github.com/efij/AgentDFIR).

Start with an authorized, read-only copy of one session. After
[installing the packages](./QUICKSTART.md#install-the-analysis-packages),
run the command on Linux or macOS.

```bash
python3 -m dfir_agent.trace /path/to/trace.jsonl
```

The command reads one file and writes a JSON report to standard output.
It does not locate agent data, contact a provider, invoke a tool or replay
requests. If saving the report, choose a new file outside the evidence
directory. Protect the report and the export as case material.

## What the records establish

| Event | Observation |
|---|---|
| `said` | An assistant text block appears in the export. Its assertions remain unverified. |
| `requested` | The export contains a structured tool request. Execution requires separate evidence. |
| `returned` | A tool result appears without an explicit error marker. Its contents may still describe a failure. |
| `error` | A result carries `is_error=true` or an explicit `failed` or `error` status. |

For example, save these three synthetic lines as `trace.jsonl` in a test
directory. The assistant claims a successful lookup, but the recorded
result indicates an error.

```jsonl
{"type":"message","role":"assistant","content":[{"type":"output_text","text":"I found the record."}]}
{"type":"function_call","name":"lookup","arguments":"{}","call_id":"demo"}
{"type":"function_call_output","call_id":"demo","output":"Unavailable","is_error":true}
```

Expect one `said`, one `requested` and one `error`. The last two events
share a pair. Even a paired return cannot establish that an operation
ran or succeeded. The report always sets `execution_verified` to `false`.
Check independent host or service records before attributing an effect.

## Supported records and pairing

- Messages-style exports can contain a top-level message or a `message`
  object with an array of content blocks. The reader recognizes assistant
  `text` and `tool_use` and user `tool_result`. It matches `id` with
  `tool_use_id`.
- Responses-style exports can contain `function_call`, `function_call_output`
  and assistant `output_text` in a message. An outer `response_item` may
  hold the item in `payload`. Function items match by `call_id`.

Only one recognized request and one result in that order within a format
and session can pair. The reader checks `session_id` and `sessionId`.
When the export has no session labels or `session_meta` markers, it treats
the file as one session. Never combine unlabeled sessions. With markers
present, endpoints lacking a session label remain `unscoped`. The reader
does not infer labels from nearby metadata.

Duplicate requests or results are `ambiguous`. A result preceding its
request is `out_of_order`. A lone endpoint is `unpaired`. The
`pairing_counts` object counts endpoints, so one pair contributes two to
`paired`. Follow `partner` to the corresponding one-based event number.

## Check the source and coverage

`source.sha256` covers the entire file. Events include the one-based
physical `line`, the block number within that line and `line_sha256` over
the original bytes including any line ending. Preserve the original line
endings for verification. The report omits all text, tool names, arguments,
outputs, call IDs, session labels and file paths. Hashes can link records
across reports.

Check `coverage` before interpreting `counts`. The line totals separate
fully recognized lines, mixed records, unsupported shapes and invalid JSON.
`unsupported_blocks` counts unrecognized blocks in supported envelopes.
Lines with duplicate JSON keys, invalid UTF-8 or blank content count as
`invalid_json`. A successful parse can yield zero recognized events.
Incomplete coverage prevents conclusions about missing activity.

The reader accepts regular files up to 8 MiB with at most 10,000 physical
lines and 10,000 content blocks or function items. Each line may contain
up to 128 KiB including its terminator. It rejects symbolic links in any
path component and parent traversal (`..`). File access failures and
exceeded limits return exit code 2 without a partial JSON report.
