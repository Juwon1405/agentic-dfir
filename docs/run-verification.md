# Verify an investigation offline

After a live investigation finishes, save the printed SHA-256 of
`manifest.json` separately in a trusted record. Keep the run directory
private. The audit logs can include tool arguments and case data.

From the project root, set `RUN` to the completed run directory and
`EXPECTED` to the digest saved when the investigation finished. On Linux or
macOS with the packages installed, run the following command.

```bash
python3 -m dfir_agent.verify "$RUN" --expected-sha256 "$EXPECTED"
```

The command reads the run locally. It makes no model requests, starts no MCP
servers and does not need the evidence directory.

A successful check returns
exit status 0 and a JSON summary. A failed check returns a nonzero status.
Treat a failure as a reason to inspect the original records before relying on
the report. Keep the files intact.

## Read the result

| Field | Meaning |
| --- | --- |
| `verified` | The recorded files and the checks below agree. |
| `anchored` | The manifest bytes match a supplied SHA-256. The caller must establish whether that digest is trustworthy. |
| `files` | Number of files covered by the manifest, excluding the manifest itself. |
| `findings`, `unresolved` | Counts in the two sections of `report.json`. |
| `unique_cited_sources` | Number of distinct recorded source digests cited by each pass, including citations on unresolved claims. |
| `challenged_claims` | Number of proposals that reached the challenge pass. |
| `claims_with_distinct_challenge_source` | Number of claims for which both passes cite a source digest and the challenge cites at least one digest absent from the analyst’s citations for that claim. |

A challenge may cite another source that contradicts the proposal or gives
only a partial result. The last count includes those cases.

Different hashes
can describe two exports of the same underlying event. These counts measure
source diversity and say nothing about accuracy or independence.

## What the check covers

The verifier compares SHA-256 digests for
`summary.json`, `candidates.json`, `report.json`, `findings.json` and, when
a challenge ran, `challenges.json`. Each recorded pass contributes its own
`audit.jsonl` and `calls.jsonl`.

The verifier checks each audit chain and
matches the sequence of tool names and audit IDs to the call register.

It checks that citations refer to usable calls in the correct session and that
the decisions, counts and published findings agree.

It refuses incomplete
runs, missing files and symbolic links in place of the run directory,
session directories or covered files.

Use `python3 -m dfir_agent.verify "$RUN"` without an external digest only
to check internal consistency. A person who can rewrite the run can also
replace its manifest.

A local manifest provides no signature or proof of
authorship. Older runs without a manifest cannot pass this check.

The manifest covers neither the original collection nor derived artifacts.
The logs retain output digests. They cannot reconstruct the exact text
shown to a model or prove that a quote supports its interpretation.

Review
the source records and the [challenge decisions](./investigations.md)
before relying on any finding.
