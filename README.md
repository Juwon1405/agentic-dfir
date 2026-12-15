<p align="center">
  <img src="https://raw.githubusercontent.com/Juwon1405/agentic-dfir/18e8f4d682f82f18f09895a24f5912fd219cfbaa/agentic-dfir-hero.png" alt="Agentic-DFIR. Read-only tools. Traceable findings." width="100%">
</p>

<p align="center">
  <a href="https://github.com/Juwon1405/agentic-dfir/actions/workflows/ci.yml"><img src="https://github.com/Juwon1405/agentic-dfir/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org"><img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+"></a>
  <img src="https://img.shields.io/badge/MITRE%20ATT%26CK-aligned-4F46E5.svg" alt="MITRE ATT&CK aligned">
  <img src="https://img.shields.io/badge/MCP-read--only-1A73E8.svg" alt="MCP read-only">
  <img src="https://img.shields.io/badge/audit-SHA--256%20chained-22c55e.svg" alt="audit SHA-256 chained">
</p>

# Agentic-DFIR

**Version 3.3.0** | [Docker](./docs/docker.md) | [Self-review](./docs/review-method.md) | [Migration guide](./docs/migration-v3.md) | [Investigation guide](./docs/investigations.md)

Agentic-DFIR helps digital forensics and incident response teams examine
collected evidence with read-only tools.

Start with a local check. In a live investigation, the primary model
proposes findings, then opens a fresh tool session to look for evidence
that could disprove each claim. A second model can check the claims
against the collection. You decide what the evidence establishes.

[Check a completed investigation](./docs/run-verification.md) against its
manifest or [inspect an AI agent transcript](./docs/agent-traces.md) offline.

## Evidence you can examine

The [MCP reference](./docs/mcp-reference.md) lists **120 tools**. The 85 native tools read local files. The 35 external adapters include six for packet captures. Install only the programs needed for the artifacts in your case.

| Start with | What to check |
| --- | --- |
| [Windows artifacts](./docs/windows-artifacts.md) | Event records, shortcuts, user activity and file system changes |
| [Platform exports](./docs/platform-artifacts.md) | macOS logs, Linux services, cloud events and software inventory |
| [Collections and timelines](./docs/collection-analysis.md) | File inventory, NTFS records, message headers and web log coverage |
| [Packet captures and disk images](./docs/offline-adapters.md) | Saved network traffic, partitions and files on raw images |

A finding needs supporting evidence from different file content. Two
copies of one artifact cannot meet that requirement. Verify the origin
and meaning of each record before drawing a conclusion.

## Docker quick start

Run from the project root. Use a readable directory outside the checkout.

```bash
export EVIDENCE_DIR=/absolute/path/to/collection
docker compose build dfir
docker compose run --rm -T dfir
```

The default service inspects the read-only collection with networking
disabled. See [Docker](./docs/docker.md) for MCP and live investigations.

## Quick start

Use Python 3.10 or newer on a Linux analysis workstation. Run these commands
from the project directory. The [installation guide](./docs/QUICKSTART.md)
also covers the optional external tools.

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 -m pip install -e ./dfir_audit -e ./dfir_mcp -e ./dfir_corr -e ./dfir_agent
python3 analyze.py --version
python3 analyze.py --evidence /path/to/evidence --case-id CASE-001 --preflight
```

Check that the version command prints `Agentic-DFIR 3.3.0`. Replace
`/path/to/evidence` with a prepared, read-only evidence directory.

Preflight runs locally without an API key. Running `python3 analyze.py` on its
own prints help. You can also [try a synthetic case](./docs/QUICKSTART.md#offline-demo).

**Before using live mode**, confirm that you may share filenames, the case
context, tool results and findings with Anthropic. Keep outputs outside the
evidence directory and protect them as case material.

Set `ANTHROPIC_API_KEY`
securely and choose two distinct Anthropic model IDs for the shell variables
`PRIMARY_MODEL` and `REVIEW_MODEL`.

```bash
python3 analyze.py --evidence /path/to/evidence --case-id CASE-001 \
    --live --model "$PRIMARY_MODEL" --review-model "$REVIEW_MODEL" \
    --out /path/to/private-results
```

Open `summary.json` first to check whether the run completed. In
`report.json`, read the unresolved claims alongside the corroborated
findings. See the [investigation guide](./docs/investigations.md).

The reviewer sees the proposed claims, so agreement can still
reflect a shared error. Check the underlying records and document any gaps.

Use `--single-model` in place of `--review-model "$REVIEW_MODEL"` to skip
the second model. The primary model still challenges cited claims. This
mode leaves all candidates for human review.

## How the investigation works

- **Agent and playbook.** The [agent](./dfir_agent/README.md) chooses which
  artifacts to examine and looks for conflicting evidence. See the
  [playbooks](./dfir_playbook/README.md) and the
  [example of a timestamp conflict](./docs/case-pth-timestomp.md).

- **Read-only tools.** The [MCP server](./dfir_mcp/README.md) exposes a
  defined set of forensic functions. It has no general shell or file writer.
  The [boundary tests](./tests/test_mcp_bypass.py) check that restriction.

- **[Adversarial self-review](./docs/investigations.md#adversarial-self-review)** (optional).
  With `--self-review`, the primary model tests a benign explanation or a
  possible false positive with new MCP calls. Read `challenges.json` to see the
  test and its evidence. It is off by default: it adds a model pass.

- **Evidence review.** Follow the cited tool calls back to the artifacts.
  For a worked example, the [bundled reference case](./docs/case-ip-kvm.md)
  shows how to connect a finding to a call and an output digest.

## Architecture

![Agentic-DFIR analysis and review architecture](./docs/dfir-architecture.png)

[View full-size diagram](./docs/dfir-architecture.png) | [Edit in draw.io](./docs/dfir-architecture.drawio)

The [architecture guide](./docs/architecture.md) describes the agent, the
tool server, the correlation engine, the playbook and the audit log. The
[threat model](./docs/threat-model.md) explains their limits. Prepare the
read-only mount before starting an investigation.

## Documentation

The [documentation index](./docs/README.md) links to the guides and package references.

| Group | Page | What it covers |
|---|---|---|
| Start here | [Documentation index](./docs/README.md) | Every page in `docs/`, grouped, with a one-line description each. |
| | [Quick start](./docs/QUICKSTART.md) | Check a prepared directory, run a live investigation, or try the offline demo. |
| | [Migrate to 3.3.0](./docs/migration-v3.md) | Update commands, result paths and automated readers. |
| | [Investigations](./docs/investigations.md) | Review proposed findings, check citations and interpret the results. |
| | [Overview](./docs/overview.md) | How the agent examines evidence and checks competing explanations. |
| | [Operator guide](./docs/operator-guide.md) | Install, requirements, evidence-mounting discipline, both run modes, reading and verifying the output, running the tests. |
| | [Linux workstation setup](./docs/running-on-sift.md) | Optional tools and environment checks. |
| | [Troubleshooting](./docs/troubleshooting.md) | Known issues and resolutions, grouped by install, runtime and evidence handling. |
| | [FAQ](./docs/faq.md) | Short answers to the first questions, each linking to the page that goes deeper. |
| | [Glossary](./docs/glossary.md) | DFIR, agent and MCP terms as the project uses them. |
| Concepts | [About the name](./docs/about-the-name.md) | What the name says and the four-phase plan it is built to outlast. |
| | [The Memex bet](./docs/memex-bet.md) | Why the durable artifact is the analyst's reasoning, not the report. |
| | [Architecture-first vs prompt-first](./docs/architecture-first-vs-prompt-first.md) | The central design claim, its failure mode in prompt-first systems, and the test that makes it executable. |
| | [Threat model](./docs/threat-model.md) | What the read-only boundary makes impossible, what it does not address, what the audit chain proves. |
| | [Comparison with adjacent tools](./docs/comparison.md) | Where Agentic-DFIR sits relative to Velociraptor, KAPE, Plaso, Timesketch, SIEM/EDR and AI agent frameworks. |
| Architecture and tool surface | [Architecture](./docs/architecture.md) | The five packages, the repository layout, DuckDB and the audit chain, the three evidence-protection layers. |
| | [MCP tool reference](./docs/mcp-reference.md) | Arguments, types, defaults and bounds for every registered tool. |
| | [MCP function catalog](./docs/mcp-function-catalog.md) | Native functions, artifacts, MITRE mappings and references. |
| | [External tool adapters](./docs/sift-adapter-layer.md) | How the optional adapters invoke Volatility 3, Eric Zimmerman tools, YARA and Plaso. |
| | [Platform support](./docs/platform-support.md) | Host and target platforms, functions by platform, adapters by tool family, MITRE tactic coverage. |
| | [Live mode](./docs/live-mode.md) | Claude driving `dfir-mcp` over stdio: authentication, the loop, outputs, token accounting, wire-level tests. |
| | [`dfir_mcp`](./dfir_mcp/README.md) | The read-only MCP server: surface registration, guards, running it, the tests that hold the boundary. |
| | [`dfir_agent`](./dfir_agent/README.md) | The wrapper loop: CLI, iteration controller, deterministic and live modes, credentials, playbook wiring. |
| | [`dfir_audit`](./dfir_audit/README.md) | The SHA-256-chained audit log: entry format, integrity properties, `verify` / `lookup` / `trace` / `summary`. |
| | [`dfir_corr`](./dfir_corr/README.md) | The DuckDB correlation engine: timeline joins, `UNRESOLVED` contradictions, the rule pack. |
| | [`dfir_playbook`](./dfir_playbook/README.md) | Investigation roles, sample playbooks and the v3 schema. |
| | [`dfir_sigma`](./dfir_sigma/README.md) | The versioned Sigma detection pack matched by `match_sigma_rules`. |
| Evaluation and case studies | [Dataset](./docs/dataset.md) | The bundled self-evaluation tier and the on-demand external tier, with licenses. |
| | [Case study: IP-KVM remote-hands insider](./docs/case-ip-kvm.md) | The bundled executable case: finding → artifact → command → hash, on the committed reference run. |
| | [Investigating a timestamp conflict](./docs/case-pth-timestomp.md) | A hypothetical two-host case with competing explanations for a time discrepancy. |
| | [Writing case studies](./docs/writing-case-studies.md) | Adding a bundled case: layout, `truth.json`, validation, scoring, what a PR needs. |
| | [Evidence and case studies](./examples/README.md) | The `examples/` tree: canonical evidence, case tiers, reference output. |
| | [Evaluation suite](./scripts/eval/README.md) | `scripts/eval/`: self and external measurement, dataset download, scoring, ground-truth validation. |
| Project | [Roadmap](./docs/roadmap.md) | Version history, current work and proposals for later phases. |
| | [The self-learning loop](./docs/self-learning-loop.md) | Phase 2 design: improving analysis quality from execution traces without loosening read-only. |
| | [External skill references](./docs/external-skill-references.md) | Anthropic-Cybersecurity-Skills candidates tracked for future absorption. |
| | [Tests](./tests/README.md) | The `pytest` suite: what each file covers, how CI runs it. |
| | [Scripts](./scripts/README.md) | Repository tooling: install, health check, evaluation, asset regeneration. |
| | [Changelog](./CHANGELOG.md) | Release history. |

## Companion projects

Agentic-DFIR analyzes prepared artifacts. Collection and archive conversion
are separate tasks.

- [Collector adapter](https://github.com/Juwon1405/agentic-dfir-collector-adapter) prepares supported archives and images for analysis.
- [macOS artifact collector](https://github.com/Juwon1405/yushin-mac-artifact-collector) is an archived collection project.

See the [project roadmap](./docs/roadmap.md#companion-projects) for details.

## Contributing and security

Read the [contribution guide](./CONTRIBUTING.md) before opening a pull request.
Follow the [security policy](./SECURITY.md) to report a vulnerability privately.

## Acknowledgments

**Community contributions accepted:**

- [@Monibee-Fudgekins](https://github.com/Monibee-Fudgekins) — [PR #42](https://github.com/Juwon1405/agentic-dfir/pull/42), 1-line CI matrix expansion (added Python 3.13). Resolved good-first-issue [#7](https://github.com/Juwon1405/agentic-dfir/issues/7). Thank you for the clean PR and the link back to the issue.

## License

MIT — see [LICENSE](./LICENSE).

## Author

**Bang Juwon** (yushin)

DFIR practitioner and detection engineer based in Tokyo

[GitHub](https://github.com/Juwon1405) | [Email](mailto:juwon1405.jp@gmail.com)

This is a personal project. The views expressed here are the author's own.
