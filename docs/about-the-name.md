# About the name

The [project roadmap](./roadmap.md) distinguishes the current analysis
workflow from possible future work.

## What the name says

DFIR stands for digital forensics and incident response. Agentic-DFIR
focuses on examining collected artifacts and reviewing claims about them.

## Why "Agentic"?

A model decides which forensic tool to call next based on the available
evidence. It can follow a lead, check a second source or flag a gap. The
server limits which operations the model can request. An analyst decides
what conclusions the records support.

## The four-phase plan

Project phases describe the problem being addressed. The software version
and the playbook revision have separate numbering.

### Phase 1 (current) — Agentic DFIR

The [investigation workflow](./investigations.md) in the 3.3.0 source tree
starts with a local evidence check. Live analysis can use a second model
to challenge the proposed findings. The [collection adapter](https://github.com/Juwon1405/agentic-dfir-collector-adapter)
is an optional companion for preparing artifacts.

### Phase 2 — Agentic Detection Engineering

Once the DFIR loop is solid, the same architecture-first approach extends to:

- **Detection-as-code generation** — Sigma rule synthesis from observed evidence
- **Coverage-gap reasoning** — given an environment, what tactics is the current rule set blind to?
- **Rule maintenance** — what existing rules are now firing on benign behavior, and why?

Phase 2 also carries the supply-chain IOC sweep functions ported from [yushin-mac-artifact-collector](https://github.com/Juwon1405/yushin-mac-artifact-collector) *(archived)* and generalized to cross-platform (litellm PyPI attack pattern, npm typosquat detection, install-hook abuse); they ship today in `dfir_mcp._v05_supply_chain`.

The MCP surface for Phase 2 will be additive (the existing typed surface stays intact; new functions for detection-engineering tasks are added). The architectural guarantee — read-only, audit-chained, contradiction-aware — stays the same.

### Phase 3 — Agentic SOC

Once detection is mature, the project moves into supervised SOC operations:

- **Triage** — given an alert, what is the minimum set of MCP calls needed to decide if it's worth waking a human?
- **Enrichment** — given an indicator, what is the agent allowed to look up and how does that integrate with internal threat intelligence?
- **Response orchestration** — a strict superset of the read-only surface, where *some* response actions become callable, but only through a separate "armed" MCP server with a different audit chain and human-in-the-loop confirmation.

This is where response actions first become callable — behind a separate armed server with its own audit chain and human confirmation.

### Phase 4 — Broader agentic security

Once the detection-and-response loop works, the same patterns extend to broader agentic security workflows beyond traditional detection-and-response boundaries:

- Vulnerability management (which CVEs in this codebase actually exposed?)
- Compliance evidence gathering
- Adversary emulation pre-flight checks
- Tabletop exercise generation

## Independence

See the [author information](../README.md#author) for this personal project.

## See also

- [`overview.md`](./overview.md) — what Agentic-DFIR is, why it exists, and what it guarantees
- [`memex-bet.md`](./memex-bet.md) — the bet underneath the project
- [`roadmap.md`](./roadmap.md) — implemented versus planned, phase by phase
- [`architecture-first-vs-prompt-first.md`](./architecture-first-vs-prompt-first.md) — the central design claim
- [`README.md`](./README.md) — documentation index
