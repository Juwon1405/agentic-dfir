# Investigate a collection

Start with a prepared, read-only directory. Keep the originals, acquisition
hashes and collection notes separately. The operator controls what goes into
the directory. Use a copy with only the records you are allowed to process.

Check that `python3 analyze.py --version` prints `Agentic-DFIR 3.3.0`.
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
`mode` set to `preflight` and `agent_version` set to `3.3.0`.
Preflight creates no result directory. It checks for readable regular files,
rejects symbolic links and blocks output paths inside the collection. It lists up to 200 relative paths.
It cannot verify mount permissions, artifact completeness or parser coverage.
`metadata_sha256` covers names, sizes, modification and status change times, devices and inodes.
Use an acquisition hash to check file contents.

`suggested_tools` counts filename matches across the collection, even when the preview stops at 200 paths. Every model session receives these hints. They do not verify file formats or install programs. Use [collection analysis](./collection-analysis.md) to narrow the search.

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

The reviewer pass, and the challenge pass when `--self-review` runs it, each
compare their cited sources against the analyst's. To corroborate a claim, all three passes need full file
SHA-256 digests. Each later pass must cite at least one digest absent from
the analyst's citations. The two later passes can examine the same second
source in separate sessions. A renamed copy or a prefix digest alone
cannot meet the requirement.

The reviewer's `source_comparison` distinguishes `same_content`,
`different_content` and `unverified`. Different hashes cannot establish
independence. Two exports may describe one event.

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
primary model still tests its own claims. No candidate enters
`findings.json` in this mode. Omitting `--live` runs only the local check.

## How the review works

![How challenge evidence and reviewer citations affect a finding](./review-decisions.png)

[View full-size diagram](./review-decisions.png) | [Edit in draw.io](./review-decisions.drawio)

1. The analyst receives the inventory and an optional lead from `--context`.
   It proposes findings and cites tool results such as `A1`. The controller
   checks each excerpt against the text visible to that session. With no
   validly cited claims, the run skips the remaining model passes.
2. With `--self-review`, the primary model starts a new conversation and MCP
   session for the [challenge](#adversarial-self-review). It receives the inventory and each
   eligible claim's ID, title and evidence summary. It must collect its own
   evidence and cite results such as `C1`.
3. In dual-model mode, the reviewer receives the inventory, the claims and,
   after a challenge, its proposed alternatives and tests. The controller withholds the challenge outcomes
   and citations. The reviewer makes its own MCP calls and cites results
   such as `R1`.
4. The controller checks claim IDs, excerpts, source digests, audit chains,
   tool declarations and collection metadata. A claim enters `findings.json`
   only with valid reviewer support on different file content and, when the
   challenge ran, only if it survived the challenge.

Each pass has its own `--max-iterations` limit and up to four times that
many tool calls. At the limit the loop can request a final report without
tools. Budget for one pass with one model or two passes with two models,
plus one pass when `--self-review` is set. The iteration limit does not cap charges.

## Adversarial self-review

Self-review is off by default and runs with `--self-review`. It adds a model
pass for every run with cited claims. The design draws on [Mulder](https://github.com/calebevans/mulder), which
gives alternative explanations a separate investigation phase. Here the
primary model must use new tool calls to test a benign explanation or
another possible source of a false positive for each cited claim.

For example, a new scheduled task might look like unauthorized persistence.
An alternative is a routine software update. Check a separate installer log
for a matching task name, executable and time. A matching, authorized
installation can contradict the original interpretation. A missing log
leaves the question open.

| Challenge outcome | How to interpret it |
|---|---|
| `claim_survives` | The test did not overturn the claim. The challenge needs a literal citation from a complete result with different file content. A separate review is still required for corroboration. |
| `claim_contradicted` | The challenge found contrary evidence. The claim stays disputed even if the reviewer supports it. |
| `unresolved` | The test was inconclusive or lacked qualifying evidence. The claim cannot be corroborated. |

All citations used for corroboration require complete results with full
source digests. Inspect the [decision tests](./review-method.md) for
examples of rejected metadata, partial pages and withheld instructions. A failed call or a
quotation outside the visible output cannot support a citation. A malformed
report, invalid claim IDs or a pass without usable tool results leaves the
run incomplete. Inspect the last recorded stage before using any output.

## Read a run

The command prints a new directory under `<out>/<case-id>/run-*`. Defaults
are `out/custom` and `investigation`. Each run has its own directory.
Save the manifest digest printed at completion separately and
[verify the run](./run-verification.md) before using the findings.
Start with `summary.json`. Check `agent_version` and require `stage` to be
`complete` before using a run. A partial run can retain its candidate file and audit trail.
The controller records `playbook_version` and `playbook_sha256` when it
loads `dfir_playbook/investigation.yaml`. Compare the digest with the file
used for a repeat run. All roles use the same loaded copy of version 5.

| Run status | What to do |
|---|---|
| `reviewed` | Check the original evidence for each corroborated claim. Model agreement does not guarantee correctness. |
| `needs_review` | Inspect disputed, insufficient or unsupported items in `report.json` alongside the corroborated findings. |
| `single_model` | Check the candidates manually, with the challenge results when `--self-review` ran. No second model reviewed them. |
| `unsupported` | The controller could not validate any primary citation. Examine the calls and the coverage. |
| `no_findings` | The analyst returned an empty list. This does not establish absence of activity. |
| `incomplete` | Stop. Check the last stage, input stability, provider access and tool availability before starting another run. |

`candidates.json` holds the original proposals. `summary.json` records `self_review`. When the challenge runs and completes,
`challenges.json` records the claim ID, alternative, test, outcome, reason
and citations for each eligible claim. Compare each row with the matching
`challenge` in `report.json` and the session statistics in
`summary.json`.

`report.json` separates `findings` from `unresolved` and records limitations
by role. `findings.json` contains only corroborated claims. A literal
excerpt can still be irrelevant or misleading. Open the underlying record
before acting. An empty findings file alone cannot tell you which of the
above outcomes occurred.

Each role has a private `derived/` directory for tools that produce intermediate files.
In each role directory, match a citation's `call` to `calls.jsonl` and its
`audit_id` to `audit.jsonl`. The chain records arguments and output digests.
After a run that reached the reviewer, set `RUN` to the printed directory
and verify all three chains.

```bash
python3 -m dfir_audit verify "$RUN/analyst/audit.jsonl"
python3 -m dfir_audit verify "$RUN/challenge/audit.jsonl"
python3 -m dfir_audit verify "$RUN/reviewer/audit.jsonl"
```

The chain does not authenticate the author or protect the accompanying
reports from replacement. Archive the complete result directory and its
digest separately under your evidence handling procedure.

For an offline integration check, run `python3 -m pytest -q tests/test_investigation_review.py`
with pytest installed. The test uses synthetic events, real MCP subprocesses
and scripted model responses. It does not measure live model accuracy.
