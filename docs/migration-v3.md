# Move an investigation workflow to Agentic-DFIR 3.3.0

A successful command can mean **only the local check ran**. A live
investigation requires an explicit choice of review mode. Keep older results
with the versions that produced them.

## Changes since 3.2

Self-review is off by default. Add `--self-review` to run the challenge pass
as 3.2.0 did. Without it, a claim is corroborated by valid reviewer support on
different file content alone, and `summary.json` records `self_review: false`.

## Changes since 3.1

With `--self-review`, allow for the extra challenge pass and preserve `challenges.json` when
present. Save the SHA-256 printed after completion outside the run
directory. Check `manifest.json` using the [offline verifier](./run-verification.md).
Older runs lack this manifest. Keep the original files and their version.

## Check the version first

Follow the [installation steps](./QUICKSTART.md#install-the-analysis-packages)
in a fresh environment. Run this command from the project directory.

```bash
python3 analyze.py --version
```

Expect `Agentic-DFIR 3.3.0`. Stop if the version differs. An older
`--evidence` command may call a model immediately.

## Update commands and result readers

| Task | Earlier workflow | 3.3.0 workflow |
|---|---|---|
| Run without arguments | Started the available bundled evaluations. | Prints help. Choose `--all-samples` explicitly for live sample evaluation. |
| Inspect evidence | `--evidence DIR` started live analysis. | `--evidence DIR --preflight` prints a local JSON inventory. Preflight is the default for `--evidence` and creates no run. |
| Request analysis | A single model proposed findings. | Add `--live --model ID --review-model OTHER_ID` for a separate review session. Use `--live --single-model` to omit the second model, and `--self-review` to add the challenge pass. |
| Set a label | The label could depend on the evidence directory's parent name. | Set `--case-id` explicitly. The default is `investigation`. Use 1–80 ASCII letters, digits, dots, underscores or hyphens. Start with a letter or digit. |
| Locate results | Code could look for a timestamp under `out/custom/<case-id>/`. | Use the directory printed after `Results:`. The layout is `<out>/<case-id>/run-*`. `--out` defaults to `out/custom`. |
| Check completion | A script might read `findings.json` as soon as it appeared. | Check the process exit code and `summary.json`. Require `stage` to be `complete`. Inspect `status` and `agent_version`. |
| Read findings | A model proposal could appear in `findings.json`. | Read `candidates.json` for proposals, `challenges.json` for counterevidence, `report.json` for findings and unresolved items, and `findings.json` for corroborated claims only. |
| Follow tool calls | A live evaluation recorded calls in `live_tool_calls.jsonl`. | Use each role's `calls.jsonl` and `audit.jsonl`. Match citations to the corresponding role. |
| Interpret an empty result | Sample evaluation could retry after an empty response. | Investigations preserve an empty assessment. Inspect limitations and unresolved claims before drawing a conclusion. |

The existing `--list`, `--case` and evaluation scripts still serve the
[case studies](./dataset.md). Their scoring files and scripted demo outputs
have separate formats. Keep their readers separate from investigation readers.

## Update MCP clients

Use `mcp>=1.30.0,<2` for the SDK transport. Existing adapter names and commands remain available. Refresh tool discovery and
check the [argument reference](./mcp-reference.md). Omit unspecified fields.
Unknown arguments and malformed array elements fail validation. Use positive
page limits and nonnegative cursors. The Linux cron parser now starts at
the configured evidence directory (`.`) when no subdirectory is supplied.

Check the protocol error and the tool result's `isError` flag before
reading an output. Preserve the original evidence and record incomplete
coverage. Direct calls to `match_sigma_rules` retain the original event
by default. The investigation controller suppresses that field.

## Check the new path locally

Use the [synthetic export](./investigations.md#check-the-input-on-this-machine)
or substitute a prepared, read-only directory. Select a results parent outside
the evidence tree.

```bash
EVIDENCE=/path/to/evidence
RESULTS=/path/to/private-results
python3 analyze.py --evidence "$EVIDENCE" --case-id CASE-001 \
    --out "$RESULTS" --preflight
```

Check for `mode` equal to `preflight` and `agent_version` equal to `3.3.0`.
The inventory digest covers file metadata. Preserve the acquisition hashes
separately to check the original file contents.

## Update a 3.1 reader

With `--self-review`, the [challenge pass](./investigations.md#adversarial-self-review) uses
the primary model again when the analyst provides valid citations.
Budget for the extra calls even in single-model mode. Apply iteration
limits per pass. Look for `challenge` in `summary.json` and a separate
`challenge/` directory with `calls.jsonl` and `audit.jsonl`.

Read `challenges.json` only when the challenge ran and completed. Join
entries to candidates by `id`. A surviving claim still needs support from
the second model. Read the final status from `report.json` even when
`review.verdict` says `support`. A contradiction or an unresolved challenge
blocks corroboration. Runs without `--self-review` and runs older than 3.2.0 have no challenge records.

## Review changes since 3.0

Check `review.source_comparison` on reviewed candidates and handle `insufficient` even if the model returned `support`. Repeated file contents and missing source digests cannot establish corroboration. Check `partial_calls` and `tool_catalog_sha256` for each session. Existing commands continue to work. Install optional [packet and disk tools](./offline-adapters.md) separately.

## Opt into live review

A live run can send filenames, the lead, tool arguments, evidence excerpts
and proposed claims to Anthropic. Confirm the data handling permissions and
budget for all three passes. Supply `ANTHROPIC_API_KEY` securely and assign two
distinct Anthropic model IDs to `PRIMARY_MODEL` and `REVIEW_MODEL`.

```bash
python3 analyze.py --evidence "$EVIDENCE" --case-id CASE-001 \
    --out "$RESULTS" --live \
    --model "$PRIMARY_MODEL" --review-model "$REVIEW_MODEL"
```

For an automated reader, first require the live command to succeed. Set
`RUN` to the printed results directory before using this example.

```bash
python3 - "$RUN" <<'PY'
import json
import sys
from pathlib import Path

directory = Path(sys.argv[1])
summary = json.loads((directory / "summary.json").read_text())
if summary.get("agent_version") != "3.3.0" or summary.get("stage") != "complete":
    raise SystemExit("Check the run version and completion stage")
report = json.loads((directory / "report.json").read_text())
print(summary["status"], len(report["findings"]), len(report["unresolved"]))
PY
```

An empty list or a completed process cannot establish the absence of
suspicious activity. Check the [run status table](./investigations.md#read-a-run),
the original records and the limitations of each pass.
