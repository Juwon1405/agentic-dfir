# Quick start

Use a Linux analysis workstation with Python 3.10 or newer. The CLI reads
a directory of prepared artifacts. You can use existing exports without
installing a collector or downloading a dataset.

For an offline container, start with the [Docker guide](./docker.md).

These instructions apply to the 3.3.0 source tree. If you have an existing
workflow, read the [migration guide](./migration-v3.md) before running it.

## Install the analysis packages

Open the project directory containing `analyze.py` and `requirements.txt`.
Check the version before using any evidence.

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 -m pip install -e ./dfir_audit -e ./dfir_mcp -e ./dfir_corr -e ./dfir_agent
python3 analyze.py --version
python3 analyze.py --help
```

Confirm that the version command prints `Agentic-DFIR 3.3.0`. Continue in
this directory with the same virtual environment active. The native Python
parsers work without optional external tools.
The [operator guide](./operator-guide.md) covers the full installer, which
also downloads the companion adapter and external tools. See
[Linux workstation setup](./running-on-sift.md) for adapter configuration.

## Check a collection locally

Mount the evidence read-only. Choose a private output location outside the
evidence tree. Replace these paths with your own.

```bash
EVIDENCE=/path/to/evidence
RESULTS=/path/to/private-results
python3 analyze.py --evidence "$EVIDENCE" --case-id CASE-001 --preflight --out "$RESULTS"
```

The local check prints a JSON inventory with a file count, byte count and
filename preview. Its digest covers metadata only. It requires no API key
and writes no case report. Omitting `--preflight`
has the same effect unless you select `--live`. A successful check does
not establish that the collection is complete or that a parser supports
every file.

If you have a disk image or a collection archive, first
[prepare an evidence directory](./operator-guide.md#real-world-investigations-your-own-evidence).
To try the workflow with bundled material, set
`EVIDENCE="$PWD/examples/case-studies/self-evaluation/case-01/evidence_root"`.

## Analyze and review

**Live mode sends case data to Anthropic and may incur charges.** That data can
include filenames, context, evidence excerpts returned by tools and proposed
findings. Check your authorization for both models before continuing.
Keep sensitive details out of the command line and shell history.

Supply `ANTHROPIC_API_KEY` through your normal secret manager. Set the
shell variables `PRIMARY_MODEL` and `REVIEW_MODEL` to two different Anthropic
model IDs available to your account.

```bash
python3 analyze.py --evidence "$EVIDENCE" --case-id CASE-001 --out "$RESULTS" \
    --live --model "$PRIMARY_MODEL" --review-model "$REVIEW_MODEL"
```

The primary model proposes findings. It then starts a fresh MCP session
to test whether a benign explanation could account for each cited claim.
The second model checks the claims in a third session. Each pass can
incur charges. See [Investigations](./investigations.md) for the checks
that a claim must pass.

| Option | When to use it |
|---|---|
| `--context TEXT` | Provide an initial lead that the agent can test. |
| `--max-iterations N` | Limit the loop to 1–50 iterations per pass. This does not cap the bill. |
| `--single-model` | Replace `--review-model ID` to omit the second model. No findings can be corroborated. |
| `--self-review` | Add a counterevidence pass of the analysis model before review. Off by default; one more model pass. |
| `--out DIR` | Choose a private parent directory for results. The default is `out/custom`. |

## Read a run

Open the directory printed after `Results:`. Check `summary.json` for a
complete run, then read `report.json` for corroborated findings, unresolved
claims and limitations. The `findings.json` file contains only corroborated
claims. Read `candidates.json` for the original proposals and, when the
challenge ran, `challenges.json` for alternative explanations and the
evidence used to test them. An empty result does not clear a host.

## Offline demo

For a scripted regression check, run the following without an API key.
The demo uses bundled evidence and leaves the
[reference run](../examples/out/ref-01/) intact.

```bash
bash examples/demo-run.sh
python3 -m dfir_audit verify examples/out/demo/audit.jsonl
python3 -m dfir_audit trace examples/out/demo/audit.jsonl F-013
python3 -m scripts.eval.demo
```

These commands test the scripted analyst and the audit chain. They do not
measure either model's accuracy. The [case walkthrough](./case-ip-kvm.md)
explains the individual findings.

<details>
<summary>Illustrated case study (separate from the offline demo)</summary>

<p>Follow a <a href="./case-pth-timestomp.md">hypothetical two-host investigation</a>
from the first lead to the questions that remain open.</p>

<table>
<tr>
<td width="50%"><strong>1. Test the first hypothesis</strong><br>
<img src="./screenshots/dfir-run-01-init.png" alt="Compare workstation processes with file server sign-ins"></td>
<td width="50%"><strong>2. Trace the suspected sequence</strong><br>
<img src="./screenshots/dfir-run-02-investigate.png" alt="Distinguish possible credential access from proof of reuse"></td>
</tr>
<tr>
<td width="50%"><strong>3. Revisit the timeline</strong><br>
<img src="./screenshots/dfir-run-03-contradiction.png" alt="Check clock settings and scheduled tasks against the file timestamp"></td>
<td width="50%"><strong>4. Review the evidence and audit trail</strong><br>
<img src="./screenshots/dfir-run-04-final.png" alt="Verify the audit chain and identify the remaining questions"></td>
</tr>
</table>

</details>

To exercise the MCP transport with a scripted model and no API requests, run

```bash
export DFIR_EVIDENCE_ROOT="$PWD/examples/case-studies/self-evaluation/case-01/evidence_root"
python3 -m dfir_agent --case self-evaluation/case-01 --out ./out/smoke --mode live --dry-run
```

## Evaluate the sample cases

List cases locally with `python3 analyze.py --list`. These evaluation commands
call the model API and can incur charges.

```bash
python3 analyze.py --case self-evaluation/case-01
python3 analyze.py --all-samples
```

For an external dataset, download the image, adapt it using the separately
installed [collector adapter](https://github.com/Juwon1405/agentic-dfir-collector-adapter),
then run the case. The download can require several gigabytes. Set
`IMAGE` to the path the download command prints.

```bash
python3 analyze.py --case external-evaluation/case-01 --download
python3 -m dfir_collector_adapter --source image --input "$IMAGE" \
    --output examples/case-studies/external-evaluation/case-01/evidence_root \
    --case-id CFREDS-01
python3 analyze.py --case external-evaluation/case-01
```

For the other datasets, scoring and staged downloads, see the
[evaluation suite](../scripts/eval/README.md) and
[dataset guide](./dataset.md). The [troubleshooting guide](./troubleshooting.md)
covers installation, authentication and evidence paths.
