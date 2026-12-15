# Architecture

The [investigation CLI](./investigations.md) starts with a prepared evidence
directory. Each role starts a separate conversation and MCP session. The
primary model proposes findings and then challenges them. The optional
second model sees the claims and proposed tests. Agreement can reflect a
shared error. The [threat model](./threat-model.md) explains the limitations.

## Thesis

A source citation gives an analyst a way to check what the model observed.
The code checks references against the tool output available to that
session. Interpreting the cited facts remains the analyst's responsibility.

## The core claim

> A senior analyst's reasoning is not "what to say" — it's *what they
> refuse to do*. Encode the refusal as architecture, not as prompt.

Here is what that means concretely.

A traditional LLM-driven assistant is a function:

```
(prompt + context) → text
```

The safety surface is the *prompt*. Every guardrail you want — "don't
modify evidence", "don't fabricate findings", "always cite an
artifact" — has to be re-asserted in language. Language is leaky.
A jailbreak, an unusual context, or a long enough conversation can
erode every prompt-based guardrail.

Agentic-DFIR inverts this:

```
(prompt + context) → typed_tool_call(args) → typed_result
                          ↑                       ↑
                    schema-validated       no destructive op exists
```

The agent literally cannot call `execute_shell` or `write_file` on
the evidence tree, because those functions do not exist on the MCP
surface. The "guardrail" is not a sentence in the prompt. It is the
absence of a function.

This is why the project's bypass test ([`tests/test_mcp_bypass.py`](../tests/test_mcp_bypass.py))
is the most important test in the repository:

```python
def test_unregistered_destructive_function_raises_ToolNotFound():
    """Calling anything not in the registry must fail hard."""
    for forbidden in ["execute_shell", "write_file", "mount", "umount",
                      "network_egress", "eval", "exec_python",
                      "delete_file", "system"]:
        try:
            call_tool(forbidden, {})
        except KeyError as e:
            assert "ToolNotFound" in str(e), f"wrong error for {forbidden}"
            continue
        raise AssertionError(
            f"SECURITY: call_tool({forbidden!r}) did not raise — "
            f"forbidden function is somehow exposed")
```

If that test ever fails — meaning *something* on the MCP surface lets
a destructive verb through — the architecture has been compromised.
The agent's reasoning quality is downstream of this; it does not
matter how smart the loop is if the surface leaks.

## System overview

![Agentic-DFIR Architecture](./dfir-architecture.png)

Editable source: [`dfir-architecture.drawio`](./dfir-architecture.drawio).

### Investigation sequence

1. **Local preflight.** The operator supplies a read-only evidence directory.
   `analyze.py --evidence DIR` checks the input without contacting a provider.
2. **Primary analysis.** With `--live`, the model queries the MCP server and
   proposes findings with references to results. The controller checks cited
   excerpts against the text available to that model.
3. **Adversarial self-review (optional, `--self-review`).** The primary model tests an alternative
   explanation for each cited claim in a fresh session. It records the
   test, the evidence and whether the claim survived.
4. **Second model.** With `--review-model ID`, a separate model receives
   the claims, alternatives and tests. It queries the evidence itself.
   With `--single-model` the run ends with candidates for human review.
5. **Report.** The controller checks both assessments. A contradicted or
   unresolved claim cannot enter `findings.json`. Examine the source
   records, conflicts and limitations before acting. The
   [audit chain](./threat-model.md#what-the-audit-chain-proves) lets you
   check the sequence of calls.

A live model can receive case context, file names, proposed findings and
tool output. Confirm that the transfer is permitted before the run.
The operator prepares the read-only mount and controls the destination
for logs, derived artifacts and reports.

Every session records a digest of its tool declarations. A mismatch stops
the investigation. To corroborate a claim, both the challenge and reviewer
must cite file content that differs from the analyst's cited sources.
Read [the digest comparison rules](./investigations.md#how-review-handles-duplicate-evidence)
before interpreting a result.

### How the controller admits a finding

![Evidence and verdict checks for each finding](./review-decisions.png)

[Edit the review diagram](./review-decisions.drawio). A model can cite
a genuine line and still draw an incorrect conclusion. The operator checks
the original record and the collection limits before acting.

## Five small packages, one boundary

Each package owns exactly one responsibility:

| Package | Owns | Forbidden |
|---|---|---|
| `dfir_audit` | Append-only, chained log of every tool call | Reading evidence directly |
| `dfir_mcp` | The set of tools the agent can call | Writing to the evidence tree |
| `dfir_agent` | The reasoning loop | Calling tools that aren't on the MCP surface |
| `dfir_corr` | Cross-artifact correlation, contradiction detection | Making claims (only surfaces them) |
| `dfir_playbook` | Sequencing rules, analyst heuristics | Imperative code |

A sixth directory, `dfir_sigma`, is data rather than code: the Sigma detection-rule pack that `match_sigma_rules` reads (see [`dfir_sigma/README.md`](../dfir_sigma/README.md)).

## Repository layout

```text
agentic-dfir/
├── dfir_audit/           SHA-256-chained JSONL logger — every MCP call recorded, tamper-evident
├── dfir_mcp/             Custom MCP server — typed, read-only forensic functions (native + sift_adapters/)
├── dfir_agent/           Iteration controller, hypothesis tracker, self-correction loop, live-mode client
├── dfir_corr/            Cross-artifact correlation engine — DuckDB joins, contradiction flagging
│   ├── correlation-rules.yaml      operator-tunable rule pack
│   └── tests/                      engine tests (run with the root suite)
├── dfir_playbook/        Investigation roles and senior-analyst YAML playbooks
├── dfir_sigma/           Sigma detection-rule pack — 11 rules under rules/, pack.yml index; feeds match_sigma_rules
│
├── examples/
│   ├── case-studies/               two tiers, self-contained cases (README + truth.json + evidence_root)
│   │   ├── self-evaluation/        case-01..08 — synthetic; each ships its own evidence_root + truth.json
│   │   └── external-evaluation/    case-01..03 — public datasets (NIST CFReDS / Ali Hadi / Digital Corpora M57)
│   ├── out/ref-01/                 committed reference run (audit.jsonl, progress.jsonl, report.json)
│   ├── demo-run.sh                 low-level reproducible demo (native tools, no API key)
│   └── sift-adapter-demo.sh        External adapter demo
│
├── analyze.py            local preflight, live investigations and sample evaluation
├── requirements.txt      third-party deps (mirrors the package pyproject lower bounds)
├── pytest.ini            pytest configuration
├── tests/                pytest suite (fixtures/, _pending/; run it for the authoritative count)
├── scripts/              install.sh, healthcheck.py, check_sift_tools.py, regenerate_*.py,
│                         eval/ (demo / self / external / download / score / validate_ground_truth)
├── docs/                 this documentation set (index: docs/README.md), diagram source, screenshots, benchmarks
├── .github/              workflows/ (ci.yml: CI matrix Python 3.10–3.13 + URL reachability;
│                         benchmark-integrity.yml), issue and PR templates, dependabot.yml
│
├── README.md             landing page
├── CHANGELOG.md          release history
├── CONTRIBUTING.md       contribution rules and PR checklist
├── SECURITY.md           how to report a boundary bypass
├── CODE_OF_CONDUCT.md
├── AGENTS.md / CLAUDE.md guides for AI coding assistants working in this repository
└── LICENSE               MIT
```

Each package has its own `README.md` with deeper detail (wire surface for [`dfir_mcp`](../dfir_mcp/README.md), engine internals for [`dfir_corr`](../dfir_corr/README.md), YAML grammar for [`dfir_playbook`](../dfir_playbook/README.md), audit format for [`dfir_audit`](../dfir_audit/README.md), the loop for [`dfir_agent`](../dfir_agent/README.md)).

## Components

### `dfir-agent` — the senior-analyst loop wrapper

Responsible for:

- Loading role instructions from `investigation.yaml` for investigations and the senior-analyst series for sample evaluation
- Maintaining the scripted demo’s hypothesis tracker in `progress.jsonl`
- Running the iteration controller with `--max-iterations` hard cap
- Routing all forensic work through the MCP server — never through shell

Not responsible for:

- Security boundaries (those live in the MCP server + OS mount)

The lower-level `python3 -m dfir_agent` CLI has two modes, selected with `--mode deterministic|live`. Deterministic mode is a scripted analyst that calls `dfir_mcp` functions directly, writes `audit.jsonl` through `dfir_audit.AuditLogger`, and verifies the chain at exit. Live mode spawns `python -m dfir_mcp.server_stdio` as a subprocess, talks MCP over stdio, and lets Claude choose tools; it records every call in `live_tool_calls.jsonl` and the final findings in `live_summary.json`. See [Live mode](./live-mode.md).

### `dfir-mcp` — Custom MCP Server

The enforcement layer. Exposes **typed, schema-validated functions only** — native Python functions and external adapters (12 Volatility 3 plugins, 9 Eric Zimmerman tool wrappers, 2 YARA, 2 Plaso). Examples:

| Function | Returns | Guardrail |
|---|---|---|
| `get_amcache()` | Structured JSON (paginated) | No arbitrary paths |
| `extract_mft_timeline(start, end)` | Structured JSON (cursor) | Bounded by time window |
| `parse_prefetch(prefetch_path)` | Structured JSON | path resolved under the read-only evidence root |
| `analyze_usb_history()` | Structured JSON | Read-only registry access |
| `list_scheduled_tasks()` | Structured JSON | System-wide read only |
| `correlate_events(hypothesis_id)` | Structured JSON | Operates on already-extracted data |

Functions that **are not exposed** (and therefore cannot be called):

- `execute_shell()`
- `write_file()`
- `mount()` / `umount()`
- `network_egress()` of any kind

Every function that takes a path routes it through `_safe_resolve`, which canonicalizes the path and rejects anything outside `DFIR_EVIDENCE_ROOT`. The server pre-parses tool output (which can be gigabytes) and returns cursor-paginated JSON so the LLM context is never flooded. The full list is enumerated at runtime by `list_tools()`; see [MCP function catalog](./mcp-function-catalog.md) and [External adapter layer](./sift-adapter-layer.md).

### `dfir-corr` — Cross-artifact correlation engine

Python + DuckDB. Performs timeline joins across:

- Disk artifacts (MFT, Amcache, Prefetch, USB setupapi)
- Memory artifacts (process tree, network sockets, registry hives in RAM)
- Network artifacts (PCAP flows, DNS, auth)

When two sources contradict, the contradiction is flagged as **UNRESOLVED** and written to `progress.jsonl`. The agent is architecturally forbidden from smoothing over contradictions in its report.

### `dfir-audit` — JSONL logger

Side-tapped from every MCP call. Each entry is one line; this is the first entry of the committed reference run, [`examples/out/ref-01/audit.jsonl`](../examples/out/ref-01/audit.jsonl):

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

`prev_hash` is the previous entry's `entry_hash` (all zeros for the first entry); `entry_hash` is the SHA-256 of `prev_hash` plus the canonical JSON body. The tool output itself is not stored — only its digest — so the log stays small.

In the scripted reference run, use `python3 -m dfir_audit trace examples/out/ref-01/audit.jsonl F-013` to find the calls for that finding. For live investigations use the audit ID in each validated citation. See the [investigation guide](./investigations.md).

### `dfir-playbook` — YAML sequencing rules

For live investigations, [`investigation.yaml`](../dfir_playbook/investigation.yaml) defines shared instructions and the analyst, challenge and reviewer roles. Sample evaluation uses the separate senior-analyst series. See [`../dfir_playbook/senior-analyst-v3.yaml`](../dfir_playbook/senior-analyst-v3.yaml) (default — industrialization release) or [`v2`](../dfir_playbook/senior-analyst-v2.yaml) (methodology baseline) or [`v1`](../dfir_playbook/senior-analyst-v1.yaml) (quick demo).

## Why DuckDB

`dfir-corr` is the boring part of the project, and it is the part that
makes the rest work.

LLMs are excellent at narrative reasoning and bad at *set algebra at
scale*. Joining a 5-million-row MFT timeline against a 200-thousand-row
process list under time pressure is set algebra. We push that work
to DuckDB and let the agent do what it's good at: interpreting the
join result.

Specifically:

- DuckDB runs in-process (no daemon, no port to harden)
- Reads Parquet, CSV, and JSONL natively — most evidence parsers
  produce one of those
- Filter large timelines by time and source before joining related events.
- Window functions for time-proximity joins are first-class

The agent never writes SQL. `dfir-corr` exposes a small typed surface
(`correlate_events`, `correlate_timeline`, `correlate_download_to_execution`) and the agent calls those through `dfir_mcp`. The optional `rules` strings an operator can pass to `correlate_timeline` are checked against a strict character allow-list and a forbidden-keyword block before they reach DuckDB; rejected rules come back as structured errors, never as executed SQL.

## Why SHA-256 chained audit

Forensic findings have a chain-of-custody requirement that ordinary
software doesn't. If the agent claims "USB Kingston DataTraveler was
inserted at 14:22:18 UTC", a reviewer must be able to verify, after
the fact, that:

1. The agent actually *saw* that artifact
2. The artifact has not been edited between the agent's read and the
   reviewer's verification
3. No log entry has been silently inserted, deleted, or reordered

A simple append-only log gives you (1). A SHA-256 chain — where each
entry's hash includes the previous entry's hash — gives you (2) and
(3) for free. Tampering with any entry breaks the chain at that point
and every subsequent point.

Implementation: [`dfir_audit/src/dfir_audit/__init__.py`](../dfir_audit/src/dfir_audit/__init__.py), under two hundred lines.
The simplicity is the feature; this is not the place to be clever.

## Evidence integrity — by architecture

1. **Mount.** Prepare a read-only evidence mount before starting the agent.
   Place derived files and reports outside that directory.
2. **Tools.** The server exposes a limited set of read-only functions and
   no general shell command. Adapters that produce files, such as Plaso,
   use a separate `DFIR_DERIVED_ROOT`.
3. **Verification.** Preserve the acquisition hashes. Tool-specific input
   hashes and audit output digests cover different data. Verify the original
   material separately from the audit log.

## Prompt-based guardrails vs. architectural guardrails

| Check | Where it runs | Limit |
|---|---|---|
| Explore alternate explanations | Role instructions | The model may overlook a record. |
| Restrict tool calls and validate arguments | MCP registry | Each parser still needs tests for its accepted inputs. |
| Enforce read-only access | Operating system | The operator must prepare and verify the mount. |
| Check a citation | Controller | A matching excerpt alone cannot establish the inference. |
| Check recorded calls | Audit verifier | Preserve an independent digest to detect replacement of the log. |

## Trust boundaries

Treat case contents, filenames, model output and the initial lead as
untrusted. Keep the model credential out of parser subprocesses. Each
role has its own tool session, audit log and directory for derived data.
Restrict access to the run directory. Reports and tool arguments can
contain sensitive case details.

## What was deliberately not built

These are conscious omissions, not oversights.

### No "general purpose escape hatch"

There is no `execute_shell`, no `eval`, no `subprocess.run` exposed
through the MCP surface. The temptation in agent design is to add a
general fallback so the agent can "just figure it out" when the typed
surface is insufficient. We refuse this. If a typed function is
missing, the right move is to add a *new typed function*, not to
expose a general escape.

### No write path to evidence

Mount the evidence read-only. The controller rejects outputs inside the
collection and checks file metadata after each pass. This check does not
compare the contents of every file. Retain the original acquisition hashes.

### No automatic remediation

The agent does not quarantine, terminate, or block anything. It
*reports*. Phase 3 of the [roadmap](./roadmap.md) (agentic SOC) is planned to introduce
*supervised* response, but as a separate package
(`dfir_responder`) with its own boundary, not a flag on `dfir-agent`.

### No memory across cases

A new investigation creates a separate run directory. Each role can cite
only its own tool results. The reviewer sees the proposed alternative and
test but receives neither the challenge verdict nor its citations.

### No prompt-based guardrails

The controller validates claim IDs, matching excerpts, review coverage and
the audit chain in code. Strong instructions alone cannot verify a citation.
Sample runs and the lower-level CLI use separate output formats. See the
[migration guide](./migration-v3.md) before parsing a report.

## What this means for contributions

If you want to add something:

- **A new typed forensic function**: yes, this is the easy path.
  Read [`CONTRIBUTING.md`](../CONTRIBUTING.md)
  and add a JSON schema, a `_safe_resolve` call, and a bypass test.
- **A new playbook YAML**: yes, no Python change required.
- **A new correlation pattern in `dfir-corr`**: yes, but the new
  pattern must surface contradictions as `UNRESOLVED`, not "decide".
- **A way for the agent to write back to evidence**: no, ever.
- **A general-purpose tool ("query_anything")**: no. If you find
  yourself wanting one, the typed surface is too narrow somewhere
  specific — add a typed function for that specific case.

## See also

- [Threat model](./threat-model.md) — what the architecture defends against, and what it does not
- [Architecture-first vs prompt-first](./architecture-first-vs-prompt-first.md) — the design claim on its own
- [MCP function catalog](./mcp-function-catalog.md) and [External adapter layer](./sift-adapter-layer.md) — the full tool surface
- [Investigating a timestamp conflict across two hosts](./case-pth-timestomp.md) compares competing explanations in an illustrated case.
- [Glossary](./glossary.md)
- [Documentation index](./README.md)
