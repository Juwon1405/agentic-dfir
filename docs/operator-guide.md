# Operator guide

For a first case, [install the Python packages](./QUICKSTART.md) and
[check your collection](./investigations.md). This guide also covers the
full workstation setup, optional adapters, read-only mounts, sample runs
and verification of the scripted demo.

## Prerequisites

**Operating system.** Use a Linux analysis workstation. The native Python
parsers work without the optional external tools.
macOS and Windows are not supported as the host (see the note on Plaso below).
The default shell is **bash**.

| Requirement | Version / detail | Verified on |
|---|---|---|
| **OS** | Ubuntu 22.04 | Linux analysis workstation |
| | RHEL / Rocky / AlmaLinux 8+, Fedora — via `dnf`/`yum` | best-effort |
| **Python** | **3.10 or newer** (CI matrix: 3.10 – 3.13) | 3.10, 3.12 |
| **Shell** | bash | — |
| **Live mode** | an `ANTHROPIC_API_KEY` | — |

| | Minimum | Recommended |
|---|---|---|
| RAM | 4 GB | 16 GB (correlation against multi-million-row MFT timelines) |
| Disk | 5 GB free for evidence + audit | SSD, 50 GB+ |
| Network | None for deterministic mode | Outbound HTTPS for live mode (Claude API) |

The agent does not require Anthropic API access for the deterministic path.
Live mode requires the `ANTHROPIC_API_KEY` environment variable (see
[Live mode](./live-mode.md) for the credential options).

**Third-party Python libraries** (lower bounds in the root `requirements.txt`,
installed automatically by `scripts/install.sh`):

| Library | Minimum | Role |
|---|---|---|
| `anthropic` | ≥ 0.40 | Claude API client (live mode) |
| `mcp` | ≥ 1.30.0, < 2 | MCP client and server, including structured tool errors |
| `duckdb` | ≥ 1.5.3, < 2.0 | in-memory correlation store |
| `python-registry` | ≥ 1.3 | Windows registry hive parsing |
| `PyYAML` | ≥ 6.0 | playbook / Sigma rule loading |
| `requests` | ≥ 2.25 | dataset download (benchmarks) |

`dfir_audit` has no third-party runtime dependencies (stdlib only).

**Optional external forensic tools** installed by `scripts/install.sh`

| Tool | Package | Used for |
|---|---|---|
| sleuthkit (`mmls`, `tsk_recover`) | `sleuthkit` | partition table + file recovery from disk images |
| `ewfmount` | `ewf-tools` / `libewf-tools` | expose an `.E01` as a raw image |
| Volatility 3 | via installer (pip) | memory analysis |
| Plaso (`log2timeline.py`, `psort.py`) | via installer (pip) | super-timeline generation |
| EZ Tools (EvtxECmd, MFTECmd, PECmd, RECmd, AmcacheParser, SBECmd) | via installer (.NET 9 builds) | Windows artifact parsing |
| YARA | `yara` | signature scanning |
| Velociraptor | staged binary (SHA-256 verified by the collector adapter's installer) | offline-collector / dead-disk adapter |

> **Why Linux only?** The forensic backend — **Plaso** (the
> `log2timeline`/`psort` super-timeline engine) and the **libyal** C libraries
> it depends on (`libewf`, `libvshadow`, …) — does not build cleanly on macOS:
> System Integrity Protection blocks the expected install paths, the bundled
> PyParsing is older than Plaso requires, and `pip`-without-virtualenv breaks
> site-packages. Plaso's own docs assume Ubuntu 22.04 and "strongly encourage"
> Docker on macOS. Rather than ship a host platform we can't stand behind, the
> installer targets Linux. **Windows host support is not on the roadmap.**

Per-platform detail (which functions run against which evidence OS) is in
[Platform support](./platform-support.md).

## One-time setup

### Fresh-clone install

For a prepared collection use the [Python installation](./QUICKSTART.md#install-the-analysis-packages).
It installs the analysis packages from the current directory. Check the
selected version before processing evidence.

```bash
python3 analyze.py --version
python3 scripts/healthcheck.py
```

The version command should print `Agentic-DFIR 3.3.0`. The health check uses
synthetic data. See [troubleshooting](./troubleshooting.md#installing-inside-a-virtual-environment-optional)
if the packages resolve to a different interpreter.

### Optional full Linux installer

`bash scripts/install.sh --help` describes the workstation setup. Read the
script before running it. The full installer can update the checkout and the
companion adapter, install system packages with elevated privileges, fetch
external tools, modify shell aliases and offer benchmark downloads. To keep a
fixed version, use the Python installation above.

Run the full installer as a regular user only on a workstation where those
changes are appropriate. Check the version again afterwards.

```bash
bash scripts/install.sh
python3 analyze.py --version
```

The CLI reads `--evidence DIR` for investigations and `case-XX/evidence_root/`
for case studies. No global
`DFIR_EVIDENCE_ROOT` export is needed for `analyze.py`. For the low-level
developer commands (`python3 -m dfir_agent`, direct `dfir_mcp` calls),
`DFIR_EVIDENCE_ROOT` must point to read-only evidence (it defaults to
`/mnt/evidence` when unset) and `DFIR_DERIVED_ROOT` (for generated Plaso
storage and other derived artifacts) should live outside the evidence tree:

```bash
export DFIR_DERIVED_ROOT="${TMPDIR:-/tmp}/agentic-dfir-derived"
```

### Verify the install

```bash
python3 scripts/healthcheck.py
# API-free readiness check: Python >= 3.10, package imports, dependency
# versions, registered tools, case layout, synthetic preflight and the missing-key check.
# The companion collector adapter is optional.

python3 -c "from dfir_mcp import list_tools; print(len(list_tools()))"
```

The tool list includes native functions and optional external adapters.
The health check summarizes binary availability. For individual paths, run
`python3 scripts/check_sift_tools.py`. It honors overrides such as
`DFIR_VOLATILITY3_BIN` and `DFIR_YARA_BIN`. A missing binary causes the
corresponding adapter to raise `SiftToolNotFoundError` at call time.
Native tools remain available. See [External tool adapters](./sift-adapter-layer.md).

Then run the test suite — see [Running the tests](#running-the-tests) below.

## Real-world investigations (your own evidence)

Use a prepared directory of artifacts from the collection method you trust.
Keep the originals read-only and choose a separate location for results.
If you already have a directory, skip the conversion step.

### Optional conversion

The [companion adapter](https://github.com/Juwon1405/agentic-dfir-collector-adapter#readme)
can prepare a collection archive or supported disk image. Install the adapter
separately if you used the Python-only setup. Choose one input.

```bash
python3 -m dfir_collector_adapter --source zip \
    --input evidence.zip --output ./case-001/evidence_root --case-id case-001

# Alternatively, prepare a supported image in a fresh directory.
python3 -m dfir_collector_adapter --source image \
    --input /evidence/disk.E01 --output ./case-002/evidence_root --case-id case-002
```

Retain the collection manifest with the original evidence. An audit of tool
calls cannot establish the integrity or completeness of the original acquisition.

### Check the directory and choose a review mode

After preparing a read-only mount, run a local check with your case path.

```bash
python3 analyze.py --evidence ./case-001/evidence_root --case-id case-001 --preflight
```

For analysis, [choose two models or an explicit single-model run](./investigations.md).
A separate reviewer must gather its own evidence before a claim can be
corroborated. Add `--self-review` to have the primary model also test each
cited claim against an alternative explanation in a fresh session, then
inspect the alternative and test in `challenges.json`. Budget for that pass
when you set it.

Use `--context` for a lead that needs testing, `--max-iterations` for the
limit per pass and `--out` for the parent directory of your private results
(default `out/custom`). Keep case outputs out of version control.

## Mounting your case as read-only

Use a read-only working copy and a separate output filesystem. The
[threat model](./threat-model.md) explains which controls the application
provides and which depend on the workstation.

### From an E01 / disk image

Prepare a directory of artifacts using a trusted forensic acquisition
workflow. Preserve acquisition hashes and document the extraction. The
investigation command takes a directory, not a raw disk image.

### From an extracted directory

Use the read-only mount provided by your workstation. Supply the mount path
directly to the investigation command with `--evidence`.

### From an artifact-collector ZIP

Extract in an isolated workspace first. Review the scope of the extracted
files before making the prepared directory available to the agent.

### Verifying the mount

On Linux, inspect the active mount options for the evidence path.

```bash
findmnt --target /mnt/case-evidence --output TARGET,OPTIONS
```

Confirm that the expected mount has the `ro` option. Check any nested
mounts separately. If you cannot establish read-only access, stop before
analysis. Never test this by creating a file inside the evidence tree.

## Running the agent

### Deterministic mode (no API key)

```bash
# Evidence root is set via env var (not a CLI flag)
export DFIR_EVIDENCE_ROOT="$PWD/examples/case-studies/self-evaluation/case-01/evidence_root"

python3 -m dfir_agent --case demo \
                     --out ./out/case-2026-001 \
                     --max-iterations 25
```

`--case` is the run label recorded in the audit log; `--out` is the output
directory; `--mode deterministic` is the default. The deterministic mode runs
the senior-analyst loop using the bundled playbook and does not call any
external service. It is suitable for CI, repeatability checks, and for
environments where network egress is forbidden. It is a scripted analyst, not
LLM reasoning — detection-skill numbers come from live runs.

### Live mode (real Claude API)

Live mode connects an actual LLM to the typed MCP surface. The MCP boundary
still applies — the model can only call functions that exist on the surface.
For a live investigation, first authorize the transfer of case context,
filenames, tool results and findings to Anthropic. Set `ANTHROPIC_API_KEY`
securely and assign two different Anthropic model IDs to `PRIMARY_MODEL` and
`REVIEW_MODEL`.

```bash
python3 analyze.py --evidence ./case-001/evidence_root --case-id case-001 \
    --live --model "$PRIMARY_MODEL" --review-model "$REVIEW_MODEL" \
    --out /path/to/private-results

# Separate live evaluation using a bundled sample.
python3 analyze.py --case self-evaluation/case-01
```

The default model is `claude-haiku-4-5-20251001`; override with `--model` or
the `DFIR_MODEL` environment variable. The separate single-agent interface is
`python3 -m dfir_agent --mode live --case X --out DIR [--model M] [--prompt P]`,
and `--dry-run` runs the same MCP plumbing with a scripted stand-in for Claude
(no key, no network).

The same MCP server can be registered in Claude Code and driven interactively:

```bash
claude mcp add agentic-dfir -s user -- python3 -m dfir_mcp.server_stdio
```

Example calls with the real argument names are in
[Live mode](./live-mode.md#registering-dfir-mcp-with-claude-code); see the same
page for the full integration, including how the
agent loop runs on top of live MCP rather than the deterministic stub, the
credential options, and token-usage accounting.

## Reading the output

For real cases, follow the [investigation output guide](./investigations.md).
The following examples describe the separate evaluation and demo paths.

A completed `python3 -m dfir_agent --mode deterministic` run writes three files into the `--out`
directory:

```
<out>/report.json      Final hypothesis, findings with audit_id citations, MITRE chain
<out>/audit.jsonl      SHA-256 chained step-by-step trace (one entry per MCP call)
<out>/progress.jsonl   Iteration-by-iteration hypothesis, confidence and open gaps
```

A `python3 analyze.py --case` evaluation writes `findings.json` (typed findings: id,
confidence, evidence summary), `report.json` and `summary.json` (run
metadata: model, evidence_root, usage) under `out/<tier>/<case-id>/<timestamp>/`,
plus the live-mode record `live_summary.json`, `live_tool_calls.jsonl` (one
line per MCP call) and `live_transcript.txt`. `audit.jsonl` and
`progress.jsonl` are written by `python3 -m dfir_agent` in deterministic mode. The committed reference run is
[`examples/out/ref-01/`](../examples/out/ref-01/).

### Verifying the audit chain

```bash
python3 -m dfir_audit verify examples/out/ref-01/audit.jsonl
# -> chain verified: <entry-count> entries, tail=<sha256-prefix>...
```

Verification recomputes each digest and checks the links between entries.
Preserve a trusted copy of the final digest and entry count separately.
A truncated or fully recomputed chain can still be internally consistent.

### Tracing a finding back to evidence

```bash
python3 -m dfir_audit trace examples/out/ref-01/audit.jsonl F-013
```

`F-013` is a finding ID from the reference report. The trace command walks
the audit chain and emits every entry whose `finding_ids` reference that
finding — the underlying MCP calls, which include the file path and byte
offset of the source artifact. `python3 -m dfir_audit lookup <audit.jsonl>
<audit_id>` returns one entry by id, and `summary` prints chain statistics.

### Reviewing unresolved contradictions

`dfir_corr` keeps its DuckDB store in memory for the duration of a call; there
is no on-disk database to open afterwards. Contradictions reach you two ways:

- as the result of the `correlate_timeline` / `correlate_events` MCP calls,
  recorded verbatim in `audit.jsonl`, each with `"status": "UNRESOLVED"`;
- as the `unresolved` list in `report.json`, which the agent must either
  resolve with additional evidence or carry into the final report with both
  sources cited.

`UNRESOLVED` rows are the reasoning forks the agent had to handle. Reviewing
them is the fastest way to gauge whether the agent's final verdict is sound.
The patterns that produce them are operator-tunable in
[`dfir_corr/correlation-rules.yaml`](../dfir_corr/correlation-rules.yaml)
(see [dfir_corr](../dfir_corr/README.md)).

## Running the tests

```bash
export DFIR_EVIDENCE_ROOT="$PWD/examples/case-studies/self-evaluation/case-01/evidence_root"

# After the editable install above:
python3 -m pytest tests/ dfir_corr/tests/
```

For a PYTHONPATH-only run without installing the packages:

```bash
export PYTHONPATH="$PWD/dfir_audit/src:$PWD/dfir_mcp/src:$PWD/dfir_agent/src:$PWD/dfir_corr/src"
pip install duckdb PyYAML python-registry "mcp>=1.30.0,<2" anthropic requests
python3 -m pytest tests/ dfir_corr/tests/
```

The same suite can also be run file-by-file while debugging:

```bash
python3 tests/test_audit_chain.py                       # chain integrity + tamper detection
python3 tests/test_mcp_surface.py                       # surface is the exact positive set
python3 tests/test_mcp_bypass.py                        # destructive ops are blocked
python3 tests/test_sift_adapters.py                     # v0.5 external adapter checks
python3 tests/test_agent_self_correction.py             # end-to-end self-correction
python3 tests/test_live_mcp.py                          # JSON-RPC stdio wire tests
python3 tests/test_live_truncation.py                   # live result truncation (24k cap)
python3 tests/test_live_usage_tracking.py               # live token-usage accounting
python3 tests/test_live_findings_extraction.py          # live-mode findings parsed from the final REPORT block
python3 tests/test_evtxecmd_oom.py                      # EvtxECmd OOM-safe streaming reads
python3 tests/test_concurrency_and_edge_cases.py        # concurrent audit writes + path safety
python3 tests/test_qa_pass_regressions.py               # QA-pass regression guard
python3 tests/test_parse_registry_hive.py               # registry hive parsing (v0.5.4 CFReDS gap closure)
python3 tests/test_v05_supply_chain.py                  # cross-platform supply-chain IOC sweeps (v0.6.0)
python3 tests/test_v06_macos_linux.py                   # macOS quarantine + Linux cron + DNS tunneling (v0.6.1)
python3 tests/test_parse_linux_dfir.py                  # Linux text-log + shell-history + cron parsing (v0.7.1)
python3 tests/test_sigma_matcher.py                     # Sigma pack matcher against the real dfir_sigma/ rules (v1.1.0)
python3 tests/test_eval_layout.py                       # tiered case-study layout + analyze.py CLI checks (no API)
python3 tests/test_download.py                          # offline tests for scripts/eval/download.py
python3 -m pytest dfir_corr/tests/                      # dfir_corr extracted engine

# Or run the whole suite at once (the authoritative count comes from here):
python3 -m pytest tests/ dfir_corr/tests/
```

The full suite passes on a clean checkout once the dependencies above are
installed. The repo also contains `tests/_pending/` — tests for Phase 2
functions not yet on the MCP surface. Those are intentionally not part of the
shipping suite. Test categories and layout notes are in
[`tests/README.md`](../tests/README.md).

## Common operational issues

| Symptom | Likely cause | Fix |
|---|---|---|
| `ToolNotFound: 'parse_X' is not exposed by dfir-mcp` | Function not registered (typo, or a function that is intentionally absent) | `python3 -c "from dfir_mcp import list_tools; print([t['name'] for t in list_tools()])"` |
| `PathTraversalAttempt: path escapes evidence root` | Path arg tried to leave the evidence tree | Check the offending tool call's input — likely a `..` or absolute path |
| Audit chain verify fails (`prev_hash mismatch` / `entry_hash mismatch`) | The audit log was edited (or written by a non-`dfir_audit` writer) | Re-run; do not edit `audit.jsonl` by hand |
| Agent loops at max-iterations without convergence | Hypothesis is too underspecified for the typed tools | Increase `--max-iterations`, or give a more specific lead with `--context` |
| `dfir_corr` returns no contradictions on a known dirty case | Time-proximity window too tight | Tune `window_seconds` in `dfir_corr/correlation-rules.yaml` |

The longer list, one section per symptom, is in
[Troubleshooting](./troubleshooting.md).

## Performance notes from the field

- A Linux analysis VM with 8 GB RAM completes the bundled IP-KVM case in ~14 seconds
  (deterministic mode), ~90 seconds (live mode with an earlier Claude Sonnet
  release, 3.7).
- Large MFT correlations (5M+ rows) finish in 3-6 seconds with DuckDB if the
  host has SSD. On HDD, count on 10x.
- Memory overhead is dominated by parsed MFT in DataFrame form; ~600 MB for a
  5M-row MFT. Free that immediately after `dfir_corr` ingests it
  (`del df; gc.collect()`).

## What the agent will *not* do for you

- **It will not modify, quarantine, or block anything.** Supervised response
  is a later roadmap phase (see [Roadmap](./roadmap.md)); the current surface
  is read-only.
- **It will not contact external services in deterministic mode.** No TI
  lookups, no IP-WHOIS, no VirusTotal hits. If you want enrichment, pipe
  `audit.jsonl` to your own enrichment tooling.
- **It will not give you a confident verdict on out-of-corpus cases.** The
  accuracy report is calibrated against the bundled corpus — 8
  self-evaluation cases and 3 external datasets. Anything outside those is
  reported with whatever the loop converges on, which may be wrong. Treat
  low-confidence verdicts as low-confidence.

## See also

- [Quick start](./QUICKSTART.md) — the copy-paste version of this page
- [Linux workstation setup](./running-on-sift.md) — optional external tools
- [Troubleshooting](./troubleshooting.md) — issues already seen and how they were resolved
- [Live mode](./live-mode.md) — credentials, agent loop over live MCP, usage accounting
- [Threat model](./threat-model.md) — what "read-only" means at each layer
- [Architecture](./architecture.md) — the five packages and the data flow between them
