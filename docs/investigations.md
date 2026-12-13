# Investigate a collection

Start with a prepared, read-only directory. Keep the originals, acquisition
hashes and collection notes separately. The operator controls what goes into
the directory. Use a copy with only the records you are allowed to process.

Check that `python3 analyze.py --version` prints `Agentic-DFIR 3.1.0`.
For scripts built around earlier versions, see the [migration guide](./migration-v3.md).

## Check the input on this machine

From the [checkout with dependencies installed](./QUICKSTART.md), try this
small synthetic export. It needs neither a collector nor a model account.

```bash
EXAMPLE=$(mktemp -d)
mkdir "$EXAMPLE/evidence"
printf '%s\n' '{"timestamp":"2025-02-10T04:01:00Z","action":"session-ended"}' \
    > "$EXAMPLE/evidence/events.jsonl"
python3 analyze.py --evidence "$EXAMPLE/evidence" --case-id EXAMPLE \
    --out "$EXAMPLE/results" --preflight
```

Expect one file in the inventory. The local JSON response includes
`mode` set to `preflight` and `agent_version` set to `3.1.0`.
Preflight creates no result directory. It checks for readable regular files,
rejects symbolic links and blocks output paths inside the collection. It lists up to 200 relative paths.
It cannot verify mount permissions, artifact completeness or parser coverage.
`metadata_sha256` covers names, sizes, modification and status change times, devices and inodes.
Use an acquisition hash to check file contents.

`suggested_tools` counts filename matches across the collection, even when the preview stops at 200 paths. Both model sessions receive these hints. They do not verify file formats or install programs. Use [collection analysis](./collection-analysis.md) to narrow the search.

To inspect the synthetic record locally, after installing the packages, run:

```bash
DFIR_EVIDENCE_ROOT="$EXAMPLE/evidence" python3 - <<'PY'
from dfir_mcp import call_tool

data = call_tool("parse_jsonl_events", {"log_path": "events.jsonl"})
print(data["events"][0])
print(data["stop_reason"])
PY
```

The first line describes the end of a session. It does not identify who
ended it. The parser returns selected fields, a physical line number and a
digest of the original line. Inspect rejection counts and the stop reason
before drawing conclusions from missing events. See the
[tool catalog](./mcp-function-catalog.md) for the parser limits.

## Check an event against the public Sigma rules

The [worked Sigma example](../dfir_sigma/README.md) passes the physical
line number and digest to `match_sigma_rules`. The matcher checks the
original line before evaluating it. The live investigation controller
forces `include_event=false` and excludes empty matches from citations.
A preview can still expose selected fields. A single line check has
`complete=false` even when the digest matches. Inspect the source type and
the scope of the scan before interpreting a match or a gap.

The investigation controller converts values that start with the evidence directory to relative paths before forwarding results. It removes binary previews from `sift_tsk_icat_extract`. Other returned fields can contain sensitive data. Review the collection and model destination before enabling live analysis.

## How review handles duplicate evidence

For a supporting verdict the reviewer must cite at least one full file SHA-256 absent from the analyst's cited file hashes. Both sessions must have a full digest. A copy, renamed file, missing digest or prefix-only scan cannot satisfy the check alone. Such a claim remains `insufficient`. The `source_comparison` field distinguishes `same_content`, `different_content` and `unverified`. Different hashes cannot establish independence. Two exports may describe one event.

The summary reports `partial_calls`, `tools_with_results` and a digest of each session's tool declarations. A changed catalog stops review. Inspect `calls.jsonl` for the `partial` flag when paging, clipping or missing coverage affects a tool result. A partial response cannot establish absence.

## Choose the review mode

**Live runs send data to the configured Anthropic API and may incur charges.**
That data includes the file inventory, your lead, tool arguments, returned
records, proposed claims and potentially sensitive paths in tool results.
Review your provider configuration and data handling permissions first.
Keep secrets out of the command line. Set `ANTHROPIC_API_KEY` securely.
Treat the results directory and its logs as sensitive.

Set `PRIMARY_MODEL` and `REVIEW_MODEL` to distinct Anthropic model IDs
available to your account. Substitute the locations of the prepared
collection and a private results directory in this command.

```bash
python3 analyze.py --evidence /path/to/evidence --case-id CASE-001 \
    --live --model "$PRIMARY_MODEL" --review-model "$REVIEW_MODEL" \
    --out /path/to/private-results --max-iterations 12
```

With `--single-model` in place of `--review-model "$REVIEW_MODEL"`, the
analyst produces candidates for human review. No candidate enters
`findings.json` in this mode. Omitting `--live` runs only the local check.

## How the review works

![How citations and a second review determine the status of each claim](./review-decisions.png)

[View full-size diagram](./review-decisions.png) | [Edit in draw.io](./review-decisions.drawio)

1. The analyst gets a file inventory and an optional lead from `--context`.
   The [investigation playbook](../dfir_playbook/investigation.yaml) asks
   the analyst to test alternative explanations and cite records.
2. The controller matches each citation to that role's tool call and checks
   for a literal excerpt in the visible result. Failed calls, invented
   references and excerpts outside the visible portion cannot support a finding.
3. The reviewer gets the inventory and the eligible claim IDs, titles and
   evidence summaries. It starts a new MCP session with its own call IDs.
   The reviewer sees the claims and checks them in a fresh session. It must retrieve evidence to support or dispute each claim.
4. The controller checks the reviewer IDs, citations, audit chains and
   collection metadata. If the analyst returns no eligible claims, it skips
   the reviewer. It never retries an investigation just to obtain a finding.

The iteration limit applies separately to each role. At the limit the loop
can request a final report without tools. The total tool budget per role is
four times the iteration limit. Neither bound is a price cap.

## Read a run

The command prints a new directory under `<out>/<case-id>/run-*`. Defaults
are `out/custom` and `investigation`. Each run has its own directory.
Start with `summary.json`. Check `agent_version` and require `stage` to be
`complete` before using a run. A partial run can retain its candidate file and audit trail.
The controller records `playbook_version` and `playbook_sha256` when it
loads `dfir_playbook/investigation.yaml`. Compare the digest with the file
used for a repeat run. Both roles use the same loaded copy.

| Run status | What to do |
|---|---|
| `reviewed` | Check the original evidence for each corroborated claim. Model agreement does not guarantee correctness. |
| `needs_review` | Inspect disputed, insufficient or unsupported items in `report.json` alongside the corroborated findings. |
| `single_model` | Check the unreviewed candidates manually. |
| `unsupported` | The controller could not validate any primary citation. Examine the calls and the coverage. |
| `no_findings` | The analyst returned an empty list. This does not establish absence of activity. |
| `incomplete` | Stop. Check the last stage, input stability, provider access and tool availability before starting another run. |

`candidates.json` holds the first pass. `report.json` separates `findings`
from `unresolved` and records limitations by role. `findings.json` contains
only claims with valid references on both sides and a supporting verdict.
An exact quote can still be irrelevant or misleading. Open the underlying
record before acting on a claim. An empty findings file alone cannot tell
you which of the above outcomes occurred.

Each role has a private `derived/` directory for tools that produce intermediate files.
In each role directory, match a citation's `call` to `calls.jsonl` and its
`audit_id` to `audit.jsonl`. The chain records arguments and output digests.
To verify both chains after a run that reached the reviewer, set `RUN` to
the printed directory and run:

```bash
python3 -m dfir_audit verify "$RUN/analyst/audit.jsonl"
python3 -m dfir_audit verify "$RUN/reviewer/audit.jsonl"
```

The chain does not authenticate the author or protect the accompanying
reports from replacement. Archive the complete result directory and its
digest separately under your evidence handling procedure.

For an offline integration check, run `python3 -m pytest -q tests/test_investigation_review.py`
with pytest installed. The test uses synthetic events, real MCP subprocesses
and scripted model responses. It does not measure live model accuracy.
