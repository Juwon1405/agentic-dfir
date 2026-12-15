# Linux workstation setup for optional external tools

Use this guide on a Linux analysis workstation. For native Python
parsers, follow the [quick start](./QUICKSTART.md). A prepared evidence
directory is sufficient for the local check.

## When to install external tools

Use Volatility for memory images and Plaso for super-timelines. Check what your workstation has installed before relying on an adapter.
The [adapter guide](./sift-adapter-layer.md) covers binary selection and
missing tools.

## Step 1 — Prepare the workstation

Start with a Linux analysis workstation
and a regular user account. Use a read-only evidence mount
and a separate, private results directory.

## Step 2 — Install Agentic-DFIR

Use the [Python installation](./QUICKSTART.md#install-the-analysis-packages)
in the 3.3.0 source directory. The optional
[full installer](./operator-guide.md#optional-full-linux-installer)
can update the checkout, download external tools and change system packages.

The installer ends with an API-free health check and a table of which external
adapter binaries resolve on this host. You can re-run both anytime:

```bash
python3 scripts/healthcheck.py
python3 scripts/check_sift_tools.py
```

## Step 3 — Authenticate

Check the input locally before providing credentials.

```bash
python3 analyze.py --version
python3 analyze.py --evidence /path/to/evidence --case-id CASE-001 --preflight
```

Expect version `3.3.0`. Set `ANTHROPIC_API_KEY` securely only when authorized
to use the live API. Continue to [Step 6](#step-6--run-against-your-own-case)
to investigate your collection. Steps 4 and 5 are optional offline checks.

## Step 4 — Run the bundled demo and a case

```bash
bash examples/demo-run.sh
```

For a separate live sample evaluation, see
[Evaluate the sample cases](./QUICKSTART.md#evaluate-the-sample-cases).

Offline-demo output ends with the architectural bypass proof:

```
[dfir-agent] audit chain: chain verified: 3 entries, tail=<sha256-prefix>...
[demo] PASS — "ToolNotFound: 'execute_shell' is not exposed by dfir-mcp"
```

The demo writes to `examples/out/demo/`; the committed reference run
[`examples/out/ref-01/`](../examples/out/ref-01/) is left untouched. The full
expected output and stills from a live run are in
[Quick start](./QUICKSTART.md#offline-demo).

## Step 5 — Run the full test suite

```bash
export PYTHONPATH="$PWD/dfir_audit/src:$PWD/dfir_mcp/src:$PWD/dfir_agent/src:$PWD/dfir_corr/src"
python3 -m pytest tests/ dfir_corr/tests/
```

After the editable install the `PYTHONPATH` export is optional; it is what
makes the suite run from a bare checkout too.

## Step 6 — Run against your own case

Start with a read-only directory of collected artifacts. The
[operator guide](./operator-guide.md#real-world-investigations-your-own-evidence)
covers optional archive and image conversion.

```bash
python3 analyze.py --evidence ./case-001/evidence_root --case-id case-001 --preflight
```

Preflight is local. Before using the API, check that you may send the case
context, filenames, tool results and proposed findings to Anthropic. Set
`ANTHROPIC_API_KEY` securely, then select two different Anthropic models as
described in the [quick start](./QUICKSTART.md).

```bash
python3 analyze.py --evidence ./case-001/evidence_root --case-id case-001 \
    --live --model "$PRIMARY_MODEL" --review-model "$REVIEW_MODEL" \
    --out /path/to/private-results
```

## Step 7 — Look at what came out

For `--evidence`, see the [investigation output guide](./investigations.md).
Each live sample evaluation writes a timestamped directory:

```
out/<tier>/<case-id>/<timestamp>/
├── findings.json         typed findings (id, confidence, evidence summary)
├── report.json           full run report + primary hypothesis
├── summary.json          run metadata (model, evidence_root, usage)
├── live_summary.json     iterations, tool_call_count, token usage
├── live_tool_calls.jsonl one line per MCP call: iteration, tool, input
└── live_transcript.txt   the model's final narrative
```

`<tier>` is `self-evaluation` or `external-evaluation`. The SHA-256-chained `audit.jsonl` and the per-iteration
`progress.jsonl` are written by the deterministic runner
(`python3 -m dfir_agent --mode deterministic`, which is what the demo uses);
how live calls are recorded is in [Live mode](./live-mode.md#outputs).

Verify the audit chain of the demo run:

```bash
python3 -m dfir_audit verify examples/out/demo/audit.jsonl
# -> chain verified: 3 entries, tail=<sha256-prefix>...
```

Tracing a finding back to the MCP call that produced it, and reviewing the
`UNRESOLVED` contradictions, are covered in
[Reading the output](./operator-guide.md#reading-the-output).

## Troubleshooting the workstation

| Symptom | Fix |
|---|---|
| `ImportError: dfir_mcp` | `export PYTHONPATH="$PWD/dfir_audit/src:$PWD/dfir_mcp/src:$PWD/dfir_agent/src:$PWD/dfir_corr/src"` — or re-run `bash scripts/install.sh` from the same shell (and venv) you run from |
| Slow MFT correlation | If a VM with 4 GB of RAM is slow on an MFT with more than two million rows, try 8 GB. |
| `PathTraversalAttempt` error | One of your tool args has a `..` or absolute path. Check the call inputs. |
| Verify says `mismatch` | Audit log was edited. Re-run; never edit `audit.jsonl` by hand. |
| An external adapter raises `SiftToolNotFoundError` | The backing binary is not on `PATH`. Run `python3 scripts/check_sift_tools.py`; point the adapter at an existing binary with the matching `DFIR_*_BIN` variable (for example `DFIR_VOLATILITY3_BIN`, `DFIR_YARA_BIN`, `DFIR_MFTECMD_BIN`). |

More symptoms, one section each, are in [Troubleshooting](./troubleshooting.md).

## See also

- [Operator guide](./operator-guide.md) — distro-agnostic version of this guide
- [Quick start](./QUICKSTART.md) — the copy-paste path
- [External tool adapters](./sift-adapter-layer.md) — how the adapters call forensic tools
- [Platform support](./platform-support.md) — which functions apply to which evidence OS
- [Architecture](./architecture.md)
