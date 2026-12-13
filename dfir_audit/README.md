# dfir-audit

`dfir-audit` records tool calls in a JSON Lines file. Each entry links to the
previous entry by its SHA-256 hash. The log contains the tool name, arguments
and a digest of the output. Store the log privately because arguments can
include paths and event data.

## How to review a call

In an investigation, use the citation's `call` to locate the entry in the
role's `calls.jsonl`. Use its `audit_id` to find the matching entry in that
role's `audit.jsonl`. Compare the claim with the original source. An external
adapter call records the MCP arguments. For the exact subprocess invocation,
check the adapter's own records when available.

Store a trusted digest of the completed log separately. A valid chain alone
cannot rule out replacing the entire log, removing the last entries or
changing the evidence files.

## API

```python
from dfir_audit import AuditLogger

logger = AuditLogger("audit/CASE-001.jsonl", run_id="run-abc")   # run_id defaults to a random hex token
audit_id = logger.log(
    tool_name="get_amcache",
    inputs={"hive_path": "disk/Windows/AppCompat/Programs/Amcache.hve"},
    output={"items": []},
    iteration=1,
    token_count_in=15,
    token_count_out=500,
    finding_ids=["F-001"],   # optional, used when this call directly produced a finding
)

ok, message = AuditLogger.verify("audit/CASE-001.jsonl")           # static; walks the whole chain
```

`log()` returns the entry's `audit_id`. The package exports `AuditLogger`,
the `AuditEntry` dataclass and `GENESIS_PREV_HASH` (64 zeros). Verify an
existing log before resuming. The constructor reads the tail to continue
the chain.

## Entry schema

Each `log()` call writes one JSON line. This is the first entry of the committed reference run, [`examples/out/ref-01/audit.jsonl`](../examples/out/ref-01/audit.jsonl):

```json
{
  "audit_id": "7f311676",
  "entry_hash": "ea08eeb3545d901a8b7e5a0154f42ef93d492975f8e5f9cabc25d5cab31b5db0",
  "finding_ids": ["F-001"],
  "inputs": {"hive_path": "disk/Windows/AppCompat/Programs/Amcache.hve"},
  "iteration": 1,
  "output_digest": "sha256:46a1479e21342706e2df979e3b5e0fe31544dad6ffb29684cfa0cf1cd81c1cd4",
  "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "token_count_in": 15,
  "token_count_out": 500,
  "tool_name": "get_amcache",
  "ts": "2026-06-14T21:02:19.713Z"
}
```

| Field | Type | Purpose |
|---|---|---|
| `audit_id` | 8-char hex (`secrets.token_hex(4)`) | Random per-entry ID. Used by findings for citation. |
| `prev_hash` | hex SHA-256 | `entry_hash` of the previous entry. The first entry uses `GENESIS_PREV_HASH` (`0000...0000`). |
| `entry_hash` | hex SHA-256 | Hash of *this* entry's canonical body, which includes `prev_hash`. |
| `iteration` | int | Loop iteration counter. |
| `tool_name` | str | The MCP function called. |
| `inputs` | dict | Arguments supplied by the caller. |
| `output_digest` | `sha256:` + hex | Digest of the serialized tool result. |
| `finding_ids` | list[str] | Findings this call produced (empty if none). |
| `ts` | ISO-8601, millisecond precision, UTC | Wall-clock timestamp. |
| `token_count_in`, `token_count_out` | int | LLM token accounting (deterministic mode uses synthetic counts). |

To compare a saved result with its digest, serialize it with
`json.dumps(output, sort_keys=True, default=str).encode()`, hash those
bytes with SHA-256 and prefix the hexadecimal digest with `sha256:`.
Keep full outputs separately when you need them for review.

## Integrity

- Each entry is appended with `O_APPEND` semantics: the file is opened in append mode, the line is flushed and `fsync`ed before the in-memory `prev_hash` advances.
- `entry_hash = SHA-256(canonical body)`, where the canonical body is every field except `entry_hash` — including `prev_hash` — serialised as sorted, compact JSON. This is the chain: each entry commits to the one before it.
- The same `default=str` serialisation is used when logging, when computing the canonical body and when verifying, so an input containing a `Path` or `datetime` neither crashes `log()` nor desynchronises the hash.
- `log()` is protected by a per-instance lock, so concurrent callers cannot produce two entries with the same `prev_hash`.
- At finalisation the chain is verified end-to-end: the deterministic agent calls `AuditLogger.verify` on exit and returns a non-zero exit code if the walk fails.

## Verifying the chain

```bash
python3 -m dfir_audit verify examples/out/ref-01/audit.jsonl
```

Output (clean chain, the committed reference run):

```
chain verified: 3 entries, tail=ec9fd1a90c9c893d...
```

Output (tampered) is one of:

```
line 12: entry_hash mismatch (audit_id=8fa06156)
line 12: prev_hash mismatch (expected 4f7a9c1b3e..., got 0c2e7d91aa...)
```

A path that does not exist reports `audit log not found: <path>` and also exits 1.

The verifier recomputes each entry hash and checks its link to the previous
entry. A mismatch stops the check and returns exit code 1.
`python3 -m dfir_audit.verify <audit.jsonl>` performs the same check.

## CLI

```
python -m dfir_audit verify  <audit.jsonl>
python -m dfir_audit lookup  <audit.jsonl> <audit_id>
python -m dfir_audit trace   <audit.jsonl> <finding_id>
python -m dfir_audit summary <audit.jsonl>
```

`lookup` prints the full entry for one `audit_id`. `summary` prints entry count, chain verification result, calls per tool, calls per iteration and every finding ID referenced — for the reference run: 3 entries, `get_amcache` ×1 and `analyze_usb_history` ×2, findings `F-001` and `F-013`. Exit codes: 0 on success, 1 when the chain fails verification, 2 for a missing argument, unknown command, or an ID that is not found.

## Tracing a finding back to evidence

Use `trace` for a run that populated `finding_ids`, such as the committed
reference example. For dual-model investigations, look up the `audit_id`
from each citation in its own role directory.

```bash
python3 -m dfir_audit trace examples/out/ref-01/audit.jsonl F-013
```

`trace` returns a JSON object with `finding_id`, `entry_count` and `entries`.
The reference example associates `F-013` with two `analyze_usb_history`
calls. Inspect their inputs and output digests separately.

## What chain integrity does *not* prove

- That the inputs to a tool call were honest. The agent could pass any input.
- That the outputs were not selectively emitted by a buggy or malicious tool implementation.
- That the playbook the agent loaded was the playbook the operator thought they were running.

Verify the cited artifacts and the reasoning behind each claim independently.
See the [threat model](../docs/threat-model.md) for the full scope.

## Files

```
dfir_audit/
├── README.md
├── pyproject.toml         # dfir-audit; no runtime dependencies
└── src/dfir_audit/
    ├── __init__.py        # AuditLogger, AuditEntry, GENESIS_PREV_HASH
    ├── __main__.py        # python -m dfir_audit -> cli.main()
    ├── cli.py             # verify, lookup, trace, summary
    └── verify.py          # python -m dfir_audit.verify <audit.jsonl>
```

## Status

Implemented — append-only writer, chain verifier and finding tracer. The integrity tests are in [`tests/test_audit_chain.py`](../tests/test_audit_chain.py) (clean chain verifies, tampering is detected, resume preserves the chain, non-JSON-native inputs hash consistently); run them with `pytest tests/test_audit_chain.py`.

## See also

- [Architecture — Why SHA-256 chained audit](../docs/architecture.md#why-sha-256-chained-audit) — why chained, why SHA-256
- [Threat model — What the audit chain proves](../docs/threat-model.md#what-the-audit-chain-proves)
- [dfir-agent](../dfir_agent/README.md) — investigation and demo workflows
- [Operator guide — Verifying the audit chain](../docs/operator-guide.md#verifying-the-audit-chain)
- [`tests/test_audit_chain.py`](../tests/test_audit_chain.py) — integrity tests
