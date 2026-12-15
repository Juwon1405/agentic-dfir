# Roadmap

Version 3.3.0 focuses on investigations using prepared evidence. This source
tree contains the new workflow. See the [migration guide](./migration-v3.md)
for changes to commands and report readers. The historical release table
below records earlier versions.

## At a glance

| Phase | Focus | Status |
|---|---|---|
| [Phase 1](#phase-1--agentic-dfir) | Examine collected evidence and review individual findings | Earlier releases and version 3.3.0 |
| [Phase 2](#phase-2--agentic-detection-engineering) | Examine gaps in detection coverage | Proposal |
| [Phase 3](#phase-3--agentic-soc) | Explore supervised triage and response | Design |
| [Phase 4](#phase-4--broader-agentic-security) | Explore other security workflows | Possible direction |

The phase numbers describe areas of work. They are separate from software
versions and playbook versions. Future phases have no committed delivery date.

## Phase 1 — Agentic DFIR

### In one sentence

An analyst can check a collection locally, run a model against its artifacts
and test each cited claim in a fresh session before optional second-model review.

### What "agentic DFIR" means in Phase 1

The [investigation workflow](./investigations.md) starts with a directory.
Preflight reports file metadata locally. With explicit authorization, live
analysis sends the inventory, lead, tool results and proposed findings to
the model provider. The analyst chooses two distinct model IDs or explicitly
chooses self-review without a second model.

### The architectural guarantees (cannot be loosened by any future Phase)

- **Tool access.** Models choose from the read-only MCP functions. The operator
  must mount evidence read-only and keep results separate.
- **Citations.** The controller checks a quoted excerpt against the result
  visible to that model. A valid excerpt can still be misleading.
- **Review.** The reviewer sees proposed claims and must use its own evidence
  references. A dispute, missing evidence or failed citation leaves the claim
  unresolved.
- **Audit.** Each role has its own call log and hash chain. Preserve a trusted
  digest separately. See the [threat model](./threat-model.md).

The sample studies below describe the original evaluation paths. Historical
results do not measure the accuracy of the two-model workflow.

### Phase 1 deliverables (Done)

#### Core architecture

- The typed forensic function surface (native + external adapters) across
  **broad MITRE ATT&CK enterprise tactic coverage** (10 of 12 in-scope
  tactics; TA0009 Collection and full TA0011 C2 are Phase-2, though
  `detect_dns_tunneling` already adds DNS-tunneling C2 indicators)
  ([MCP function catalog](./mcp-function-catalog.md))
- Read-only MCP boundary, asserted by the bypass suite
  ([Architecture](./architecture.md))
- SHA-256 chained audit log, replayable, tamper-evident, lock-protected
  ([dfir-audit](../dfir_audit/README.md))
- Cross-artifact correlation engine with `UNRESOLVED` contradiction surfacing
  ([dfir-corr](../dfir_corr/README.md))
- Path sandbox (`_safe_resolve`) with fuzz-validated
  traversal/null-byte/escape protection ([Threat model](./threat-model.md))
- Live mode — real Claude API + JSON-RPC stdio MCP server
  ([Live mode](./live-mode.md))

#### Cross-platform coverage

| OS | Coverage |
|---|---|
| **Windows** | EVTX, MFT, AmCache, Prefetch, ShimCache, Shellbags, USB history, Registry, Scheduled Tasks, Kerberos events, Windows logons |
| **Linux** *(added v0.4 — 2026-04-30)* | auditd, systemd-journal, bash history, web access logs, Unix auth logs |
| **macOS** *(added v0.4 — 2026-04-30)* | unified log, launchd plists, bash history |
| **Memory + Network** | process tree, open sockets, credential signals |

Broad MITRE ATT&CK enterprise tactic coverage — **10 of the 12 in-scope
tactics** covered by scoped detection rules. `detect_dns_tunneling` (added in
v0.6.1) adds DNS-tunneling C2 indicators (Iodine/dnscat2 signatures plus
Shannon-entropy and per-domain volume heuristics), but full TA0011 (Command
and Control) and TA0009 (Collection) are the two tactics deferred to Phase 2
(full C2 needs end-to-end PCAP; Collection has parsers but no scoped detection
rule yet). The per-tactic table is in
[Platform support](./platform-support.md).

#### Investigation and sample playbooks

[`investigation.yaml`](../dfir_playbook/investigation.yaml) defines the roles
for `analyze.py --evidence DIR --live`. See the [investigation guide](./investigations.md).
Sample evaluations use the following senior-analyst series.

| Playbook | Use |
|---|---|
| `senior-analyst-v1.yaml` | Introductory sample |
| `senior-analyst-v2.yaml` | Methodology baseline |
| `senior-analyst-v3.yaml` | Default for sample evaluation. Includes JSON Lines and targeted Sigma checks in the anomaly phase. |

- **v2** synthesizes Mandiant M-Trends 2026, Targeted Attack Lifecycle,
  PICERL, Lockheed Kill Chain, Bianco Pyramid of Pain + HMM, Diamond Model,
  MITRE ATT&CK v16, F3EAD, NIST SP 800-61/86/150, DFIR Report case studies,
  CISA #StopRansomware advisories, and field practice from Metcalf, Edwards,
  Wardle, Pomeranz, Zimmerman, Case, Roth, JPCERT/CC. 10 phases, 10 case
  classes, 25 references.
- **v3** adds four mature-SOC framework blocks **as YAML data scaffolds** on
  top of v2's runtime path: Palantir ADS Framework (9-section detection
  contract), MaGMa UCF (FI-ISAC NL three-tier traceability with CMMI 5-level
  maturity), TaHiTI threat hunt cycle (H1/H2/H3 with designed trigger), Bianco
  HMM (v3 yaml self-declares HMM3 Innovative). Extensive reference list — adds
  awesome-soc, awesome-incident-response, awesome-threat-detection,
  ThreatHunter-Playbook, Atomic Red Team, Sigma schema, *Crafting the InfoSec
  Playbook*, plus external Yamato Security references (Hayabusa,
  EnableWindowsLogSettings) cited as third-party prior art only. **The sample evaluator uses the senior-analyst v3 playbook.** Runtime activation of the four scaffolds in
  `dfir_agent` / `dfir_corr` is open work: the v3 keys `ads_template`,
  `magma_ucf`, `hunt_cycle` and `hunting_maturity_model` are data the agent
  reads. The senior-analyst sequence applies to sample evaluation.

See [dfir-playbook](../dfir_playbook/README.md) for the deep dive.

#### Validation

- Run [the test suite](../tests/README.md) with the documented dependencies.
- The investigation tests use synthetic input and scripted model responses.
  See [the offline check](./investigations.md#read-a-run).
- The [offline demo](./QUICKSTART.md#offline-demo) tests the scripted sample analyst.
- The [IP-KVM case](./case-ip-kvm.md) and [timestamp case](./case-pth-timestomp.md)
  illustrate sample investigations.

#### Documentation

- The documentation set under `docs/` — concept pages, package READMEs, case
  studies, operator guide, threat model, FAQ, glossary
  ([index](./README.md))
- [The Memex Bet](./memex-bet.md) — frames Agentic-DFIR in the lineage from
  Vannevar Bush 1945 → Karpathy 2026 → Agentic-DFIR 2026
- [About the name](./about-the-name.md) — what the name says
- [Threat model](./threat-model.md) — what we defend against and what we
  explicitly do NOT defend against
- Bundled demo (`bash examples/demo-run.sh`) and sample run screenshots in
  [`docs/screenshots/`](./screenshots/)

### Implemented end-to-end — the full typed read-only MCP surface, all callable from Claude Code live mode

The `dfir_mcp` package provides native forensic functions. Each function's
purpose, inputs and output shape are in the
[MCP function catalog](./mcp-function-catalog.md); this table only records
where each group lives.

| Group | Module | Functions |
|---|---|---|
| Windows execution & user activity | `dfir_mcp/__init__.py` | `get_amcache`, `parse_prefetch`, `parse_shimcache`, `get_process_tree`, `analyze_usb_history`, `parse_shellbags`, `extract_mft_timeline` |
| Windows system state & event analysis | `dfir_mcp/__init__.py` | `list_scheduled_tasks`, `detect_persistence`, `analyze_event_logs`, `parse_registry_hive` |
| Authentication, lateral movement, web/RDP attacks | `dfir_mcp/__init__.py` | `analyze_windows_logons`, `detect_lateral_movement`, `analyze_kerberos_events`, `analyze_unix_auth`, `detect_privilege_escalation`, `analyze_web_access_log`, `detect_webshell`, `detect_brute_force_rdp` |
| MITRE ATT&CK gap-fillers | `dfir_mcp/__init__.py` | `detect_credential_access`, `detect_ransomware_behavior`, `detect_defense_evasion`, `detect_discovery` |
| Browser, downloads, exfiltration | `dfir_mcp/__init__.py` | `parse_browser_history`, `analyze_downloads`, `correlate_download_to_execution`, `detect_exfiltration` |
| macOS artifacts (unified log, KnowledgeC, FSEvents) | `dfir_mcp/__init__.py` | `parse_unified_log`, `parse_knowledgec`, `parse_fsevents` |
| JSON Lines event exports | `dfir_mcp/_jsonl.py` | `parse_jsonl_events` |
| Linux text logs and shell history (v0.7.1) | `dfir_mcp/__init__.py` | `parse_linux_text_log`, `parse_linux_shell_history` |
| Cross-artifact reasoning | `dfir_mcp/__init__.py` | `correlate_events` (Python proximity join — USB ↔ logon, contradiction flagging), `correlate_timeline` (**DuckDB-backed cross-source join at scale** — N event sources, time-proximity join, KVM-precedes-logon pattern, hardened user-rule ON-clause) |
| Linux + macOS expansion (v0.4) | `dfir_mcp/_v04_expansion.py` | `parse_auditd_log`, `parse_systemd_journal`, `parse_bash_history`, `parse_launchd_plist` |
| Supply-chain IOC sweeps (v0.6.0) | `dfir_mcp/_v05_supply_chain.py` | `scan_pth_files_for_supply_chain_iocs`, `detect_pypi_typosquatting`, `detect_nodejs_install_hooks`, `detect_python_backdoor_persistence`, `detect_credential_file_access`, `grep_shell_history_for_c2` |
| macOS quarantine + Linux cron + DNS tunneling (v0.6.1) | `dfir_mcp/_v06_macos_linux.py` | `parse_macos_quarantine`, `parse_linux_cron_jobs`, `detect_dns_tunneling` |
| Sigma matcher (v1.1.0) | `dfir_mcp/_v07_sigma.py` | `match_sigma_rules` |

**external adapters (25)** *(`dfir_mcp/sift_adapters/`)* — 12
Volatility 3, 9 Eric Zimmerman (MFTECmd / EvtxECmd / PECmd / RECmd /
AmcacheParser), 2 YARA, 2 Plaso. The per-adapter table is in
[External adapter layer](./sift-adapter-layer.md). All 25 share the same
architectural guarantees as the native layer — read-only `EVIDENCE_ROOT`
inputs, persistent derived artifacts constrained to `DFIR_DERIVED_ROOT` when a
tool must write one (Plaso storage), subprocess timeout, SHA-256 of inputs and
outputs to the audit chain, typed `SiftToolNotFoundError` graceful fallback
when a binary is absent.

**Infrastructure**

| Component | What it does |
|---|---|
| `analyze.py --evidence DIR` | Local preflight, optional live analysis and review, separate audit logs per role. |
| `dfir_agent` (CLI) | Iteration controller, hypothesis tracker, self-correction loop, `--max-iterations` hard cap, `deterministic` and `live` modes |
| `dfir_audit` (CLI) | SHA-256-chained JSONL logger; `verify / lookup / trace / summary` subcommands; thread-safe under concurrent writers |
| `dfir_mcp.server_stdio` | **JSON-RPC 2.0 MCP stdio server** — `claude mcp add agentic-dfir -s user -- python3 -m dfir_mcp.server_stdio` |
| `dfir_playbook/investigation.yaml` | Shared evidence rules and separate instructions for analysis, challenge and review. |
| `dfir_playbook/senior-analyst-v3.yaml` | **Sample evaluation** — ten-phase senior-analyst methodology with ADS + MaGMa + TaHiTI + HMM industrialization. v2 (methodology baseline) and v1 (quick demo) also bundled. |
| `dfir_corr/` (extracted package) | Standalone cross-artifact JOIN engine — DuckDB `:memory:`, 9-rule operator-tunable pack. Imports cleanly without `dfir_mcp`. The dfir_mcp wrappers delegate here for backwards-compat MCP wire surface. |

### Phase 1 rollout roadmap

The following table preserves the earlier rollout plan across the analysis
project and the companion adapter. “Next” records the priorities at that
time. The current investigation workflow consumes prepared evidence.

| Step | Deliverable | Status |
|---|---|---|
| **1.0** | Analysis-PC cold workflow (read disk image → produce report) | Shipped in `dfir_agent` + `dfir_playbook` |
| **1.1** | LLM integration (Anthropic Claude via the direct API) | Shipped |
| **1.2** | Live host workflow scaffolding (SSH-driven `dfir_mcp` subprocess on remote) | Shipped |
| **1.3** | Velociraptor → `evidence_root` adapter — [agentic-dfir-collector-adapter](https://github.com/Juwon1405/agentic-dfir-collector-adapter) | **Shipped (current focus)** |
| **1.4** | `dfir-mcp` HTTP transport mode for multi-analyst central deployment | In progress |
| **1.5** | Mode selector matrix (cold / live / hybrid) baked into `dfir_agent` CLI | Next |
| **1.6** | Cross-replay verification (same case, two analysts, identical findings) | Next |
| **1.7** | Handover + analyst training pack | Next |

### Companion projects

The Agentic-DFIR ecosystem is intentionally small. Each repository owns one
job.

| Repo | Role | License |
|---|---|---|
| **[agentic-dfir](https://github.com/Juwon1405/agentic-dfir)** *(this repo)* | Autonomous DFIR analysis engine. Reads an `evidence_root/` and emits findings + audit chain. | MIT |
| **[agentic-dfir-collector-adapter](https://github.com/Juwon1405/agentic-dfir-collector-adapter)** | *Phase 1.3 — current.* Converts Velociraptor offline-collector ZIPs into the `evidence_root` layout this engine reads. Seeds the chain-of-custody (`manifest.json` + SHA-256 index). | MIT |
| **[yushin-mac-artifact-collector](https://github.com/Juwon1405/yushin-mac-artifact-collector)** *(archived)* | Single-file bash collector for macOS hosts that cannot run Velociraptor. Supply-chain IOC patterns ported into `dfir_mcp._v05_supply_chain`. | MIT |

Collection and archive conversion run separately. See the
[operator guide](./operator-guide.md) for input preparation.

### Versions shipped during Phase 1

These entries describe earlier releases. See the [changelog](../CHANGELOG.md) for version history.

| Date | Version | Highlight |
|---|---|---|
| 2026-04-28 | v0.3 | Initial 31-function MCP surface |
| 2026-04-29 | v0.3.1 | dfir-corr correlation engine GA |
| 2026-04-30 | **v0.4** | Linux + macOS expansion → 35 native functions |
| 2026-04-30 | v0.4.1 | Audit chain race condition fix (`threading.Lock()`) |
| 2026-04-30 | **Playbook v2** (v0.4.2) | 845-line methodology release |
| 2026-05-01 | **Playbook v3** | Industrialization release — Palantir ADS + MaGMa + TaHiTI + HMM |
| 2026-05-01 | Playbook v3 patch | Yamato Security external references added to v3 (no separate v3.1 file; refs merged into `senior-analyst-v3.yaml`) |
| 2026-05-02 | **v0.5** | external adapter layer → 60 functions (35 native + 25 external adapters) |
| 2026-05-03 | v0.5.1 | Evergreen visuals + full-surface QA pass (counts removed from PNG identity) |
| 2026-05-03 | **v0.5.2** | Defensive runtime guards + regression tests. `dfir_audit` JSON `default=str` consistency, `dfir_agent._report()` early-exit guard, `correlate_timeline` SQL-injection hardening |
| 2026-05-09 | v0.5.3 | Evidence variants + methodology disclosure — noise-injected realistic variant of the bundled evidence (same IOCs at ~1:30 benign ratios) |
| 2026-05-09 | **v0.5.4** | First external benchmark — NIST CFReDS Hacking Case integrated as case-08. `parse_registry_hive` shipped, recall 0.10/0.40 → 0.50/0.80 (strict/lenient) on 10 sampled findings |
| 2026-05-13 | **v0.6.0** | Supply-chain IOC sweep functions (litellm PyPI 2026-03, npm typosquat, preinstall hook abuse, credential file access) + agentic-dfir-collector-adapter |
| 2026-05-14 | **v0.6.1** | macOS QuarantineV2 (T1204 download provenance) + Linux cron enumeration with attacker-pattern flagging (T1053.003) + DNS tunneling detection (T1071.004/T1568.002/T1572) — opens TA0011 Command and Control |
| 2026-05-16 | **v0.7.0** | **case-11 supply-chain → ADCS ESC8 → DCSync → Golden Ticket** (12 findings; now `self-evaluation/case-08` after the v1.0.2 tiered layout) + every canonical evidence_root file enriched to native forensic-tool dump fidelity (EvtxECmd / Zeek conn.log / MFTECmd / PECmd / SBECmd / RECmd / Hindsight / systemd-journald / auditd / FSEventsParser / log show). 11 cases / 99 findings at that release |
| 2026-05-16 | **v0.7.1** | Linux DFIR triplet (`parse_linux_text_log` + `parse_linux_shell_history`; `parse_linux_cron_jobs` already in v0.6.1). case-09 ground-truth function-name reconciliation. 47 native + 25 external adapters = 72 typed MCP tools, 32 of 36 expected functions implemented (89% coverage) |
| 2026-06-05 | **v1.0.0** | First stable release — schema-validated MCP calls, measured case-01 baseline, full-suite QA. |
| 2026-06-10 | **v1.0.1** | Evidence isolation via `DFIR_DERIVED_ROOT`, schema-validation hardening, cross-platform overhaul. |
| 2026-06-11 | **v1.0.2** | The stable, efficient build — one-command `analyze.py` (live mode), self-contained tiered case studies (`self-evaluation/` + `external-evaluation/`, per-case `truth.json`), collector adapter `--source {zip,image}`. |
| 2026-06-15 | **v1.1.0** | External evaluation first-class (self + external in one run), **Sigma detection pack v1**, playbook technique classification (IP-KVM / scheduled-task / Kerberos), whole-disk image support (`tsk_recover` at partition offsets), append-only history ledger. |
| 2026-06-15 | **v1.2.0** | Sigma pack **v2 (11 rules)** — DCSync, Golden Ticket, ransomware shadow-copy deletion, web-shell creation, local account creation, Kerberoasting, AS-REP roasting, HID insertion, remote exec, event-log clearing — plus **model-aware authentication** (`dfir-auth`: Haiku → OAuth subscription, Sonnet/Opus → metered API), persistent install aliases (`dfir-pull`, `dfir-auth`), unified per-case ledger, case-02 ground-truth fix (Hadi #1 = Windows XAMPP; recall 0% → 60%). **73 typed MCP tools (48 native + 25 external adapters).** |
| 2026-09-05 | **v2.0.0** | Project renamed to **Agentic-DFIR**: packages `dfir_audit` / `dfir_mcp` / `dfir_agent` / `dfir_corr` / `dfir_playbook` / `dfir_sigma`, `DFIR_*` environment variables, `dfir-*` CLI aliases. Major bump because import paths changed. |
| 2026-12-14 | **v3.0.0** | Local preflight for prepared evidence, two-model review, separate audit chains, JSON Lines parsing and targeted Sigma checks. See the [migration guide](./migration-v3.md). |
| 2026-12-14 | **v3.1.0** | 120 registered tools, file-type hints, packet and disk adapters, and stronger source checks during review. |
| 2026-12-15 | **v3.3.0** | Self-review is opt-in (`--self-review`); without it the reviewer alone can corroborate. |
| 2026-12-14 | **v3.2.0** | Adversarial self-review, offline verification, transcript analysis and Docker. |

The bundled ground truth today is 11 cases (8 self-evaluation + 3
external-evaluation), 94 findings, 102 MITRE technique references, 66 unique
techniques — see [Dataset](./dataset.md). Counts quoted in the rows above are
what each release shipped at the time.

### Open Phase 1 items

| Item | Status | Reference |
|---|---|---|
| Accuracy measured on the three external datasets — NIST CFReDS, Ali Hadi #1, Digital Corpora M57 (three models) | Done 2026-06-15 | run `python3 -m scripts.eval.external` to reproduce |
| Remaining NIST CFReDS parser gaps — IE6 / Outlook Express `index.dat`, Recycle Bin INFO2 / `$I`/`$R` metadata, a bundled YARA rule library (findings F-CFR-006 / 008 / 009) | Open work, Phase 2 | [`examples/case-studies/external-evaluation/case-01/`](../examples/case-studies/external-evaluation/case-01/) |

### Remaining roadmap (honest)

| Item | Status / target |
|---|---|
| Standalone `dfir_corr` cross-artifact JOIN engine (MFT ↔ memory process tree) | **Shipped in v0.7.1** — see [`dfir_corr/`](../dfir_corr/README.md) for the package and its unit tests |
| Sigma rule matcher (`match_sigma_rules`) | **Shipped in v1.1.0** — matches parsed events against the [`dfir_sigma/`](../dfir_sigma/README.md) pack (11 rules) |
| Native EVTX binary parser (drop EvtxECmd CSV sidecar requirement) | Phase 2 — currently `analyze_event_logs` consumes JSON exports; external adapter `sift_evtxecmd_parse` covers the binary path |
| Remaining NIST CFReDS parser gaps (F-CFR-006 / 008 / 009) | Phase 2 — open work, see the table above |
| Multi-agent decomposition (Memory / Disk / Network / Synthesizer specialists) | Planned |
| TimeSketch export format | Planned |
| Cloud DFIR (CloudTrail / GuardDuty) | Phase 2 |

### What Phase 1 explicitly does NOT do (deferred by design)

These are intentional omissions, deferred by design — Phase 1 ships a tight,
defensible architecture rather than a sprawling feature surface.

| Capability | Phase | Why deferred |
|---|:---:|---|
| Live response (kill / quarantine / block) | **Phase 3** | No `kill_process`, no `quarantine`, no `block` — the agent reads evidence, never modifies it. Read-only Phase 1 cannot grow response without breaking the architectural guarantee. Response gets a *separate* armed MCP server with a *different* audit chain and human-in-the-loop confirmation. |
| Sigma rule synthesis from observed evidence | **Phase 2** | v3 cites Sigma schema and hayabusa-rules as prior art, but Agentic-DFIR does not yet *generate* Sigma rules from observed evidence. The `dfir-synth` package is scoped but unimplemented. |
| Cloud DFIR (CloudTrail / GuardDuty) | **Phase 2** | No CloudTrail, GuardDuty, or cloud-native log analysis. `analyze_aws_cloudtrail` is scoped, not implemented. |
| Native memory forensics beyond process tree + sockets | **Phase 2** | Plugin-level coverage today comes from the 12 `sift_vol3_*` adapters and needs Volatility 3 on the host; a native implementation is a separate engineering project. |
| Auto-execute YAML playbooks (no Python phase scaffold) | **Phase 2** | The v2/v3 YAML is *read* by the agent today; execution still goes through hardcoded Python phase scaffolds. |
| Enterprise multi-host orchestration | **Phase 3** | Phase 1 is single-host offline. Multi-host is a Phase 3 `dfir_responder` concern. |

---

## Phase 2 — Agentic detection engineering

Estimated window: ~Q3 2026. Extending the agent from "investigate one case" to
"improve the detection corpus from many cases".

> **Detailed design: [The self-learning loop](./self-learning-loop.md)** — Run
> → Reflect → Extract → Loop, in-context (not fine-tuned), gated by a
> recall-regression Git-rollback guard, with an always-on Haiku/OAuth cost
> model.

### Goals

- Read a corpus of historical incidents (audit logs from past runs) and
  surface coverage gaps
- Synthesize new Sigma rules from observed attacker behavior
- Quantify rule overlap, dead rules, and false-positive patterns
- Maintain a versioned detection-as-code repo separate from the agent codebase

### What changes architecturally

- **New package: `dfir_synth`** — Sigma rule synthesizer. Reads audit logs,
  emits `.yml`. Pure function: `(audit_log → rule_yaml)`.
- **No change to MCP boundary.** The synthesizer reads JSONL, not evidence.
  The boundary stays where it is.
- **New playbook: `coverage-gap-analyst-v1.yaml`** for the new reasoning
  class.

### What does **not** change

- The agent still cannot write to the evidence tree.
- The synthesizer's output is reviewed by a human before it lands in the
  production rule base. Agentic-DFIR does not auto-deploy rules.

### Measure of success

- Generate Sigma rules from 10+ historical cases
- ≥80% of generated rules pass review without modification
- Detection coverage gaps are surfaced *before* an analyst notices them in
  production

---

## Phase 3 — Agentic SOC

Estimated window: ~Q1 2027. Triage, enrichment, and **supervised** response
orchestration.

### Goals

- Ingest live SIEM alerts, route them to the right playbook
- Enrich with TI, asset context, recent case history
- Produce response drafts (containment, lateral-movement scoping, user
  notifications)
- Hand off to a human-in-the-loop for any action with side effects

### What changes architecturally

- **New package: `dfir_responder`** — proposes responses, does not execute
  them. Output is a structured action plan, not a script.
- **New boundary: response side effects.** A separate module owns the verbs
  that have effects (quarantine, isolate, kill-process, etc.). It is
  feature-flagged off by default. Enabling it requires per-environment
  configuration *and* a human approval step on every action.
- **New audit chain category: `proposed_action`** vs `taken_action`. Proposed
  actions are logged like findings. Taken actions require cryptographic
  approval from a human key.

### What does **not** change

- The DFIR boundary (Phase 1) stays as-is. SOC functions live in a different
  boundary.
- Human approval is **always** required for actions with side effects. The
  architecture refuses to be auto-deployed without a human-in-the-loop.

### Measure of success

- Mean time to triage drops by 50% on a representative SOC corpus
- Zero auto-executed actions without human approval (asserted by
  `test_responder_no_auto_execute`)
- Response plans match analyst plans on ≥70% of incidents

---

## Phase 4 — Broader agentic security

Estimated window: 2027 and beyond. Vague on purpose. The architecture is
designed to support directions we haven't picked yet:

- **Continuous detection-engineering loop** — Phase 2 + Phase 3 in a single
  closed feedback loop
- **Threat-hunting agent** — proactive hypothesis generation against cold
  storage
- **Code-review assistant for security infrastructure** — reads PRs to
  detection-as-code repos and flags rule regressions
- **Cross-environment correlation** — multi-tenant `dfir-corr` for
  organizations operating multiple SOCs

What's *constant* across Phase 4 directions:

- The architectural rules from Phase 1 still hold. Nothing has a
  general-purpose escape hatch. Every new verb is typed.
- Every action with side effects requires a human-in-the-loop.
- Every reasoning step is replayable from an audit chain.

---

## What's **not** on the roadmap

These have been considered and rejected for the foreseeable future:

### Auto-remediation without human approval

Even with high confidence, the architecture refuses to take actions with side
effects without a human approving each one. We will not ship this; if you need
it, fork and own the consequences.

### A general-purpose tool ("ask_anything")

The whole project is built on the premise that typed surfaces beat prompted
ones. A general-purpose tool would defeat that.

### Closed-source distribution

The architectural guarantees are only meaningful if the surface is auditable.
The project is MIT and will stay open source.

### Vendor-specific integrations as core packages

Splunk, Sentinel, XSOAR, etc. — these belong in *adapters*, not in the core.
We will document the adapter interface and keep core surface vendor-neutral.

---

## How to influence the roadmap

The roadmap is open to community input:

- **Issues tagged `roadmap`** — discuss direction
- **Issues tagged `phase-2`, `phase-3`, `phase-4`** — propose specific
  features for that phase
- **Pull requests with prototypes** — strong signal. A working prototype of a
  Phase 2 feature is worth more than 100 issues.

The contribution policy is in [CONTRIBUTING.md](../CONTRIBUTING.md).

---

## Anti-roadmap (what we will refuse)

To be explicit:

| Request | Response |
|---|---|
| "Can you add `execute_shell` for power users?" | No. |
| "Can the agent auto-terminate processes?" | Not without per-action human approval. |
| "Can we ship a binary blob that 'just works'?" | No. Architecture must be auditable. |
| "Can we make the prompt more permissive 'just for this case'?" | No. Guardrails are architectural. |

---

## See also

- [Architecture](./architecture.md) — why the design decisions in Phase 1 are
  load-bearing for Phases 2–4
- [Threat model](./threat-model.md) — what the boundary protects, what it
  doesn't
- [The self-learning loop](./self-learning-loop.md) — the Phase 2 design note
- [The Memex Bet](./memex-bet.md) — why this architecture
- [Linux workstation setup](./running-on-sift.md) — how to run it
- [`CHANGELOG.md`](../CHANGELOG.md) — what has actually shipped
