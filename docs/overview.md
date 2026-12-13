# Agentic-DFIR overview

Agentic-DFIR examines a directory of collected artifacts. A primary model
works through a playbook, calls read-only tools and proposes findings.
It starts a fresh session to test competing explanations for each cited
claim. A second model can then check those claims in its own session.
Both models can overlook the same gap. Follow the citations and make the
final assessment yourself.

Read the [quick start](./QUICKSTART.md) to check a directory locally and
the [investigation guide](./investigations.md) for the live workflow.

## What Agentic-DFIR does

Agentic-DFIR handles analysis after collection. It works alongside the
[collection, normalization and search tools](./comparison.md) you already use.
The [architecture guide](./architecture.md) describes the components.

## Why Agentic-DFIR exists

### The 30-second pitch

Suppose two logs appear to disagree about when a session ended. The
primary model proposes an event sequence, then tests whether a time zone
difference could explain the conflict. It retrieves evidence for that
test in a new session. If a record lacks an offset, the sequence may
remain unresolved.

The MCP server exposes [typed forensic functions](./mcp-function-catalog.md)
and [external adapters](./sift-adapter-layer.md). It offers no general shell or
file writer. Read about [tool restrictions](./architecture-first-vs-prompt-first.md)
and the [remaining risks](./threat-model.md), including prompt injection.

### The deeper bet — DFIR as a compounding artifact

A single forensic investigation generates dozens of intermediate findings: process trees, MFT timestamps, EVTX events, lateral-movement chains. In conventional tooling these findings vanish into a chat log or a one-off PDF. Nothing accumulates. Every new investigation re-derives the same patterns from scratch.

Agentic-DFIR takes a different bet, one we believe DFIR has been missing for thirty years:

> **The senior analyst's reasoning is the durable artifact, not the report.**
>
> Encode it once, as architecture. Let it run on every case. Let it self-correct against contradictions. Let every claim cite the audit ID of the call that produced it.

Vannevar Bush sketched the *Memex* in 1945 — a personal, curated, associative knowledge store with trails between documents. The piece he could never solve was who does the maintenance. Karpathy's [LLM Wiki pattern (2026)](https://gist.github.com/karpathy/442a6bf555914893e9891c11519de94f) revived the same idea for general knowledge work — the LLM is the maintainer that humans never were.

**Agentic-DFIR is the same bet, applied to DFIR.**

The senior analyst is the Memex. The playbook is the schema. The MCP surface is the boundary. The audit chain is the trail. The agent is the maintainer.

The long form of this argument — Bush's original problem, Karpathy's framing, the row-by-row mapping onto the project, and a reading list — is [`memex-bet.md`](./memex-bet.md).

### Three questions for each finding

| Question | What to inspect |
|---|---|
| Which records did the agent see? | Follow the citation to the tool call and the original artifact. |
| Does the event support the proposed conclusion? | Examine the quoted field in context and check the timeline. |
| Which alternatives remain plausible? | Review disputes, failed tool calls and missing sources. |

See the [comparison](./comparison.md) for the roles of adjacent tools.

### The single design principle

Limit the actions available to the model and preserve enough information
for another analyst to check its work.

The name **Agentic-DFIR** is literal. **Agentic** is the autonomous reasoning loop; **DFIR** is the domain it works in today. Later phases build on the same read-only, audit-chained core — see [`about-the-name.md`](./about-the-name.md) for the four-phase plan and [`roadmap.md`](./roadmap.md) for what is shipped and what is next.

## Target case class

Insider-threat and DPRK IT-worker-style patterns:

- IP-KVM indicators and anomalous remote-access stacks
- USB timelines contradicting authentication telemetry
- Process-tree anomalies associated with remote-hands operations
- Living-off-the-land sequencing across MFT / Amcache / Prefetch / memory

The bundled demo case exercises the IP-KVM remote-hands pattern end-to-end; its walkthrough is [`case-ip-kvm.md`](./case-ip-kvm.md). The wider set of bundled cases — 8 self-evaluation and 3 external-evaluation cases, 94 ground-truth findings — is described in [`dataset.md`](./dataset.md).

## Architectural guarantees

- [Boundary tests](../tests/test_mcp_bypass.py) check the tool list and path handling.
- [Playbooks](../dfir_playbook/README.md) describe the investigation steps.
- The [timestamp case](./case-pth-timestomp.md) illustrates a conflict between two sources.
- [Platform support](./platform-support.md) lists parsers and target systems.
- The [investigation guide](./investigations.md) explains how each role cites its own tool calls.

## Development approach

This project is developed by [Juwon Bang](https://github.com/Juwon1405) with extensive use of [Claude](https://www.anthropic.com/claude) (Anthropic's AI assistant) as a coding collaborator.

- **Human-driven**: architectural decisions, security model, threat coverage taxonomy, MITRE ATT&CK mapping, evidence-integrity invariants, and final code review.
- **AI-accelerated**: implementation, synthetic evidence generation, test scaffolding, documentation drafting.
- **Validated**: every function is reviewed and exercised against the bundled case evidence; the full test suite must pass on a clean clone before any commit lands on `main`.

This disclosure follows modern open-source practice: AI-assisted development is a tool, not a substitute for engineering judgement. Agentic-DFIR is a personal, independent project, published under the MIT license — see [`LICENSE`](../LICENSE) and the author section of the [project README](../README.md#author).

## See also

- [`architecture.md`](./architecture.md) — the five packages, the data flow between them, and the architecture diagram
- [`architecture-first-vs-prompt-first.md`](./architecture-first-vs-prompt-first.md) — the central design claim and its bypass test
- [`memex-bet.md`](./memex-bet.md) — the long form of the compounding-artifact bet
- [`threat-model.md`](./threat-model.md) — what the architecture defends against and what it does not
- [`QUICKSTART.md`](./QUICKSTART.md) — start an investigation or evaluate samples
- [`operator-guide.md`](./operator-guide.md) — install, requirements, and running on your own evidence
