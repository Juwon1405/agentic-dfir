# Threat model

The MCP server restricts the operations available to the model. The operator
controls the evidence mount, access to results and permission to use the
external API.

## The threat model in one sentence

A model can misread hostile evidence or follow instructions embedded in a
log, so the server exposes a fixed set of tools without a general shell or
file writer.

## In scope

The read-only MCP boundary defends against these specific classes of
failure:

### 1. Prompt erosion

The agent's system prompt says, among other things, that every finding must reference a tool call. Over a run of up to 25 iterations (the default ceiling of `analyze.py`), prompt instructions can drift,
get crowded out by tool output, or get explicitly contradicted by
adversarial content in the evidence itself. The architecture does not
care: the function to modify evidence does not exist, so the
instruction is never load-bearing.

### 2. Indirect prompt injection from evidence

Filenames, registry values and log records can contain instructions. A model
could select irrelevant tools, miss a real event or misreport the results.
The reviewer sees the proposed claims and may share the same bias. Inspect
the cited source records even when both models agree.

### 3. Long-tail jailbreak techniques

DAN, role-play exploits, base64-encoded instructions, multilingual
injection — a constantly-expanding zoo of techniques against
language-level guardrails. The architecture is indifferent to all of
them. The model can be 100% jailbroken and still be incapable of
calling a function that does not exist.

### 4. Silent audit-log tampering

A changed log entry can break the links between hashes. Store a trusted
copy of the run digest and entry count outside the working directory.
See [what the audit chain proves](#what-the-audit-chain-proves).

### 5. Hypothesis cherry-picking

The correlation engine can flag conflicting artifacts. A review pass can
also challenge a finding, but neither check guarantees that all alternative
explanations were considered.

## Out of scope (be honest)

These are real concerns, but they are **not** what this architecture
addresses. If you face one of these threats, you need a different
tool.

### 1. The host machine being compromised

A compromised analysis host can invalidate these checks.
They can replace the MCP server binary, edit the evidence directly,
forge audit-log entries with valid hashes, or simply observe the
agent's reasoning. The architecture assumes the host is trusted.

### 2. The Anthropic API endpoint being compromised

Live investigations send context, filenames, tool results and proposed
findings to Anthropic. The server's read-only tools do not prevent that
transfer. Confirm that both model calls are authorized before using `--live`.
If they are prohibited, limit work to the local check. Sample evaluations
with `--case` or `--all-samples` also contact the API.

### 3. False findings

The architecture does not prevent the agent from drawing a confident
but wrong conclusion. Accuracy is a different concern from safety,
addressed by:

- The bundled pytest suite (`tests/`)
- The evaluation runners in [`scripts/eval/`](../scripts/eval/README.md) (scored against the bundled ground truth)
- `dfir-corr` contradiction detection

A false finding is an *accuracy* problem, not a *security* problem.
Open a normal issue using the accuracy regression template, not a security advisory.

### 4. Denial-of-service against the agent

A malformed or very large artifact can slow a parser or exhaust memory.
Use host resource limits. A failed tool call leaves a gap in coverage.

### 5. Side channels through the audit log

Case files may contain sensitive paths, arguments and quoted evidence.
Restrict read access to the results and keep them out of public repositories
and support requests.

### 6. Adversarial evidence specifically designed to break parsers

We test against published forensic datasets. We do not test against
evidence specifically crafted to crash our parsers. If you can crash
a parser, please open a security advisory (see [`SECURITY.md`](../SECURITY.md)), not a
public issue.

## What "read-only" means precisely

The read-only guarantee has three layers, in order of strength:

### Layer 1 — MCP surface (strongest)

The set of functions exposed via `dfir_mcp` is fixed at module load
and enumerated by `list_tools()`. The agent's MCP client cannot call
anything not on that list. This is enforced by code, asserted by
[`tests/test_mcp_surface.py`](../tests/test_mcp_surface.py), and the fact that destructive verbs are
not on the list is asserted by [`tests/test_mcp_bypass.py`](../tests/test_mcp_bypass.py), which also pins the exact positive set (all registered names) and a negative set (`execute_shell`, `write_file`, `mount`, `umount`, `eval`, `exec_python`, `network_egress`, `delete_file`, `system`, `spawn_process`, `kill_process`) that must never appear.

### Layer 2 — Path safety

Every tool that takes a path argument routes through `_safe_resolve`,
which canonicalizes the path and rejects any result that lies outside
`DFIR_EVIDENCE_ROOT`. This catches `..`, absolute path overrides,
symlink escape, and null-byte truncation. Asserted by
`tests/test_mcp_bypass.py`: four relative-traversal strings, three absolute paths, and a null-byte payload must each raise `PathTraversalAttempt`. The same file checks that a set of native handlers creates no files under the evidence root, and that SQL-injection payloads in the `rules` argument of `correlate_timeline` come back as rejected rules rather than executed SQL. The Plaso adapters, which must produce storage files, are confined to `DFIR_DERIVED_ROOT` — a separate directory, never the evidence root.

### Layer 3 — OS mount

Mount the evidence read-only on the host before starting the agent. Verify
the mount using the [operator guide](./operator-guide.md). This layer limits
writes even if a parser has a defect.

## What the audit chain proves

`python3 -m dfir_audit verify` recomputes recorded hashes and checks the
links between entries. A valid chain is internally consistent. An attacker
with write access could truncate it or recompute the entire chain. Compare
the final digest and entry count against a separately protected reference.

You do **not** know:

- That the inputs to a tool call were honest (the agent could pass
  whatever it wanted).
- That the outputs of a tool call were not selectively emitted (a
  buggy or malicious tool implementation could omit findings).
- That the playbook the agent loaded was the playbook the operator
  thought they were running (verify the playbook hash separately).

The audit chain is a *transcript integrity* tool, not a
*reasoning correctness* tool.

One scoping note: the hash-chained `audit.jsonl` is written by `dfir_audit.AuditLogger` on the deterministic path of `dfir_agent`. Live mode records every MCP call the model made in `live_tool_calls.jsonl` (iteration, tool, input, output preview) and the findings in `live_summary.json`; that record is complete but is not hash-chained. See [Live mode](./live-mode.md).

## What we want a determined attacker to have to do

To get the agent to take a destructive action against evidence, an
attacker would need to either:

- **Modify the source.** Add a function with side effects to
  `dfir_mcp`, push to main, get the operator to run that version.
  This is detected by code review and by the bypass test, which
  fails if any unauthorized function appears on the MCP surface.

- **Replace the running binary on the host.** An attacker with administrator access can replace local tools. At that point the agent isn't the attack vector;
  the host is.

- **Find a Layer 1 or Layer 2 bug.** A bug in `_safe_resolve`, or a
  parser that uses `os.system` instead of `open`. These are findable
  by code review. The codebase is kept small on purpose — the four Python packages total roughly ten thousand lines of source.

We are not aware of any path that involves only "trick the model".

## How to report a security issue

See [`SECURITY.md`](../SECURITY.md). In summary:

- In scope: any path the agent could use to write outside the
  evidence root, any way to forge an audit chain that passes verify,
  any function on the MCP surface that has unintended side effects.
- Out of scope: false-positive findings, slow parsers, prompt
  injection that does not result in a side effect.

Open a private advisory on GitHub, not a public issue.

## See also

- [Architecture](./architecture.md) — the five packages and the read-only boundary
- [Architecture-first vs prompt-first](./architecture-first-vs-prompt-first.md)
- [`SECURITY.md`](../SECURITY.md)
- [`tests/test_mcp_bypass.py`](../tests/test_mcp_bypass.py) — the test that asserts the boundary holds
- [Operator guide](./operator-guide.md) — mounting evidence read-only
- [FAQ](./faq.md) — safety questions in short form
