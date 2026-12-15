# Changelog

## [Unreleased]

## [3.3.0] — 2026-12-15 — Self-review on request

- Run the adversarial self-review only with `--self-review`. It re-asks the
  analysis model, so it shares that model's blind spots, and every run paid for
  a further model pass. The second-model review stays the default check.
- Corroborate a claim on valid reviewer support with different file content
  when no challenge ran, as 3.1 did. With `--self-review`, a claim must still
  survive the challenge as in 3.2.0.
- Record `self_review` in `summary.json`. The offline verifier checks a run
  against it and reads runs from 3.2.0, which have no such field, as challenged.
- Tell the reviewer that an alternative and test come with a claim only after a
  challenge (investigation playbook version 5).

## [3.2.0] — 2026-12-14 — Adversarial self-review and offline analysis

- Run a separate counterevidence search for cited claims, including in
  single-model investigations. Allow for an extra model pass and its cost.
- Preserve challenges, disagreements and inconclusive tests. Require fresh
  citations to complete records with source digests before corroboration.
- Withhold tool results that match selected embedded instructions. Track
  withheld calls separately from empty searches.
- Save a run manifest and check citations, audit chains and decisions
  offline. Keep the printed manifest digest separately.
- Examine exported agent transcripts without replaying tool requests.
- Build a Docker image for offline preflight, MCP and analysis of prepared
  files. See the [Docker guide](docs/docker.md) and
  [migration guide](docs/migration-v3.md).

## [3.1.0] — 2026-12-14 — Collection analysis and evidence review

- Add 36 native tools, four disk image adapters and six packet capture adapters.
  The [MCP reference](docs/mcp-reference.md) lists all 120 tools.
- Read raw NTFS file records and W3C log headers. Report incomplete coverage
  and keep process correlations separate from causal findings.
- Suggest tools from the complete filename inventory. Compare the catalog
  between the analyst and reviewer sessions and flag partial responses.
- Require different file content and full source digests for corroboration.
  Keep repeated evidence and missing digests in the unresolved list.
- Add synthetic artifact tests and the [migration guide](docs/migration-v3.md)
  for report readers.

## [3.0.0] — 2026-12-14 — Investigation and independent evidence checks

### Migration

- Running `analyze.py` without arguments prints help. Use `--all-samples`
  to request the previous bundled evaluation workflow.
- `--evidence DIR` checks a prepared collection locally. To send case data
  to the API, select `--live` and either `--review-model ID` or `--single-model`.
- Read `summary.json` first. A complete investigation can have no corroborated
  findings. Check `report.json` for unresolved claims and coverage gaps.
- See the [migration guide](docs/migration-v3.md) for the new output layout
  and the [investigation guide](docs/investigations.md) for a worked example.

### Investigation workflow

- Give the analyst and reviewer separate MCP sessions, case directories
  within the run and chained logs. The reviewer sees the proposed claims
  and gathers its own evidence.
- Verify cited call IDs and literal excerpts against the results available
  to each model. Keep disputes and insufficient evidence visible.
- Inspect JSON Lines exports with line references and digests. Distinguish
  whole-file hashes from hashes of a bounded prefix.
- Report the application version in the CLI, result metadata and both
  MCP initialization responses. Keep the protocol version independent.
- Retry without the temperature parameter when the installed SDK rejects it.
- Include editable draw.io files and PNG previews of both workflows.

### MCP and Sigma

- Apply input validation to all 74 tools, including the 25 external adapters.
  Reject unexpected keys, bad array items and invalid pagination values.
  Report failures with `isError` and keep exception text off the wire.
- Use the configured evidence root for the default Linux cron scan.
- Keep model credentials out of parser environments. Remove workstation
  identity and local paths from the sample evaluation summary.
- Verify JSONL line digests before targeted Sigma checks. Record incomplete
  scans, malformed records and unsupported rules. Keep the public pack at
  v2 with 11 rules. Omit raw events from investigation-mode Sigma results.
- Generate the [MCP reference](docs/mcp-reference.md) from tool declarations
  and verify it in CI.

### Changed
- **Documentation consolidated into `docs/`.** One page per topic, indexed by
  `docs/README.md`. New pages: `overview.md`, `about-the-name.md`,
  `memex-bet.md`, `architecture-first-vs-prompt-first.md`, `threat-model.md`,
  `glossary.md`, `faq.md`, `mcp-function-catalog.md`, `sift-adapter-layer.md`,
  `platform-support.md`, `operator-guide.md`, `running-on-sift.md`,
  `case-ip-kvm.md`, `writing-case-studies.md`, `roadmap.md`,
  `self-learning-loop.md`. The existing `architecture.md`, `comparison.md`,
  `dataset.md`, `live-mode.md`, `troubleshooting.md`, `QUICKSTART.md` and
  `case-pth-timestomp.md` absorbed the matching README sections and
  documentation pages, so each topic is described in exactly one place.
- **GitHub wiki retired.** Its pages now live under `docs/` with the same
  content; wiki-style links were rewritten as relative links into the tree.
- **README reduced to a landing page** — what it is, the guarantees, quick
  start, the architecture diagram, a grouped table of every documentation
  page, companion projects, acknowledgments, license and author. The install,
  troubleshooting, platform-support, live-mode, case-study and status
  sections moved to their `docs/` pages.
- **Package READMEs** (`dfir_mcp`, `dfir_agent`, `dfir_audit`, `dfir_corr`,
  `dfir_playbook`) are now the single description of each package; the
  per-package documentation pages were merged into them.
- **Benchmark scores are no longer published with the project.** `docs/accuracy-report.md`
  and the committed `docs/benchmarks/` ledger, renders and chart are removed;
  `scripts/eval/` still measures and now writes its ledger, per-case tables and
  run history under `out/benchmarks/` (ignored). A score is a property of the
  model, the host and the day it was measured, so shipping one made every
  improvement owe a benchmark release. The bundled cases, their `truth.json`
  ground truth, the scorer and the deterministic `scripts.eval.demo` regression
  gate in CI are unchanged.
- **`scripts/regenerate_hero.py`** draws the third image to `docs/banner.png`
  (the documentation index banner); `docs/wiki-banner.png` is removed.
- **`CONTRIBUTING.md`** points contributors at `docs/writing-case-studies.md`
  and the documentation index; **`tests/README.md`** no longer states test
  counts and describes how CI runs each file.

### Fixed
- **`dfir_mcp` rebuilds its full tool surface on every import.** Extension
  modules register through the `@tool` decorator at import time, so re-importing
  `dfir_mcp` after dropping it from `sys.modules` (or `importlib.reload`) left
  the parent with an empty registry while the children stayed cached, and the
  surface silently shrank to the functions defined in `__init__.py`. Extensions
  now load through a helper that evicts the cached child first, so any import
  order restores the complete registered tool set.

### Added
- **`tests/test_docs_consistency.py`** — keeps the documentation honest in CI,
  standard library only: every relative link and `#anchor` resolves (GitHub
  slug rules); every documented command exists (`python3 -m dfir_*` and
  `scripts.*` modules, `scripts/*.py`, `scripts/eval/*.py`, `examples/*.sh`,
  `analyze.py`), every tool count (total, native and external) equals what
  `dfir_mcp.list_tools()` registers; the newest released version in
  `CHANGELOG.md` equals the version in every `*/pyproject.toml`; and every
  "N ground-truth findings" phrase equals the number of findings in the bundled
  `truth.json` files. It runs in the pytest batch of `.github/workflows/ci.yml`.

## [2.0.0] — 2026-09-05 — Project renamed to Agentic-DFIR

### Changed
- **Project and repositories renamed** — Agentic-DFIR, `agentic-dfir` and
  `agentic-dfir-collector-adapter`. GitHub redirects the previous addresses.
- **Python packages, CLI aliases and environment variables** now use the
  `dfir_` / `dfir-` / `DFIR_` prefix (previously `dart_` / `dart-` / `DART_`).
- **Reference run** — `examples/out/ref-01` is the committed reference run
  directory.
- **Hero, thumbnail and wiki banner redesigned** — a ruled editorial page
  (bone paper, Charter wordmark, oxblood tagline, a chain-of-custody rule
  encoding SHA-256 of the name) replaces the dark banner. All three images are
  drawn from scratch by `scripts/regenerate_hero.py`; the thumbnail has its
  own 16:9 layout instead of a letterboxed hero.
- **Removed** the standalone project write-up and the slide deck from the
  tree.
- Every package version bumped to 2.0.0 — the rename changed import paths.

### Fixed
- **Version strings** — `dfir_corr.__version__` (was 1.0.2) and the MCP
  `serverInfo` version (was 0.2.0) now report 2.0.0; the `dfir_corr`
  distribution is named `dfir-corr` like its siblings.
- **Documentation drift from the June `run_eval` → `analyze` / `benchmark` →
  `eval` refactor** — the repository tree, `scripts/README.md`, the package
  README CLI for `dfir_agent`, the external case-study run commands, the
  benchmark-history file list, test counts, `dfir_mcp` layer counts (48 + 25 =
  73), ground-truth totals (94 findings / 102 technique references / 66
  techniques), and the roadmap rows for `match_sigma_rules` and the external
  datasets now match the tree and the ledger.
- **`examples/demo-run.sh` writes to `examples/out/demo/`** (ignored) instead
  of overwriting the committed reference run in `examples/out/ref-01/`.
- **Pre-commit ground-truth hook** now matches `truth.json` (the files were
  renamed from `ground-truth.json`), so it fires again on truth edits.
- **mcp SDK pinned to `>=1.0.0,<2`** in `requirements.txt`, `dfir_mcp[stdio]`
  and `dfir_agent[live]`. mcp 2.0 removed the low-level `Server.list_tools()`
  and `Server.call_tool()` decorators that `dfir_mcp.server_stdio` is built
  on, so an unpinned install failed at import time and the live-mode smoke
  tests with it.

## [1.2.0] — 2026-06-15 — Detection pack v2 + model-aware authentication

Release build on top of the v1.1.0 stable
baseline.

### Added
- **Sigma detection pack v2** — five new rules over the v1 pack (11 total):
  DCSync (EventID 4662 + DS-Replication GUID), Golden Ticket (4769 / krbtgt),
  ransomware shadow-copy deletion (vssadmin / wbadmin / bcdedit), web-shell
  file creation (inetpub / wwwroot / htdocs), and local account creation
  (4720). Each verified against synthetic events and confirmed silent on
  benign activity.
- **Model-aware authentication** (`dfir_agent.auth`) — Haiku resolves to an
  OAuth subscription token, Sonnet/Opus to a metered API key; the chosen
  source prints next to the model on every run. New `dfir-auth` command
  reports both credentials at a glance.
- **Persistent install aliases** — `install.sh` writes idempotent `dfir-pull`
  (repo + collector-adapter) and `dfir-auth` shell aliases.

### Changed
- **Unified per-case ledger** — self and external results record into one
  append-only file with per-case timestamps.

### Fixed
- **case-02 ground truth** — the Hadi Challenge #1 image is a Windows XAMPP
  stack, not Linux. Truth rewritten against the confirmed
  `xampp/apache/logs/access.log` path; recall 0% -> 60%.

## [1.1.0] — 2026-06-15 — Stable release: external first-class + Sigma pack v1

### Added
- **External evaluation is first-class** — `all.py` runs self + external in
  one shot; the installer offers to fetch the public datasets.
- **Sigma detection pack v1** — consolidated versioned rule pack and the
  `match_sigma_rules` MCP tool.
- **Playbook technique classification** — IP-KVM, scheduled-task, Kerberos
  recognition; the agent loads the senior-analyst playbook from YAML.
- **Whole-disk image support** — `tsk_recover` at partition offsets and
  `ewfmount` for E01 images; installer stages sleuthkit + ewf-tools.
- **Append-only history ledger** with `out/` rotation.

### Changed
- Pinned the host to Ubuntu Linux and documented OS, Python and library dependencies.
- Agent iteration ceiling raised to 25 (optional).

### Fixed
- `partial` detectability flags are now scorable.
- Removed Sigma rules from case evidence (they leaked answers).

## [1.0.2] — 2026-06-11 — Stable release

The stable build. v1.0.0 shipped with bugs and rough edges and was
not efficient; v1.0.1 reworked the platform, and v1.0.2 finalises it as the
**stable, efficient** release.

### Summary of what changed since v1.0.0
- **One-command UX** — `analyze.py` (live mode) replaces the old multi-flag
  flow; `--evidence` analyses your own adapter-produced `evidence_root`.
- **Self-contained, tiered case studies** — `self-evaluation/` +
  `external-evaluation/`, index-only names, per-case `truth.json`; removed the
  confusing `--variant` selector and the duplicate evidence trees.
- **Collector adapter** — module entrypoint + `--source {zip,image}`: ingests a
  Velociraptor offline-collector ZIP *or a raw forensic disk image*; explicit
  collection/analysis trust boundary.
- **Installer & checks** — OS-aware `install.sh` (`--full` one-shot),
  root `requirements.txt`, API-free `healthcheck.py`.
- **Correctness/efficiency fixes** — MCP call-arg schema validation, Plaso
  evidence isolation, honest benchmark reporting (no fabricated rows),
  downloader browser headers + streaming image reassembly, and live-mode
  findings extraction.
- **Quality** — full pytest suite green; recall 1.0 / hallucination 0 on the
  canonical bundled case; CI (benchmark-integrity + matrix) green.

## [1.0.1] — 2026-06-10 — Evidence isolation, schema validation, platform overhaul

### Added
- `analyze.py` — the primary user-facing command. Live mode only: fails fast,
  before any work, with an exact actionable message when `ANTHROPIC_API_KEY` is
  unset. Discovers cases dynamically from both tiers, writes
  `out/<tier>/<case-id>/<timestamp>/{findings,report,summary}.json`.
- `requirements.txt` at the repo root, mirroring the package pyproject bounds.
- `scripts/healthcheck.py` — API-free readiness check (imports, dependency
  versions, MCP tool surface, adapter `--help`, tiered case layout, analyze.py
  fail-fast).
- OS-aware `scripts/install.sh` (`--os auto|ubuntu|centos|macos`,
  `--install-sift/--skip-sift`, `--install-eztools/--skip-eztools`,
  `--adapter-dir`, `--yes`, `--help`); installs into the active interpreter; clones+installs the collector
  adapter and stages Eric Zimmerman Tools from the .NET 9 builds. The optional
  workstation installation requires `cast`.
- Downloader: shared browser-like `DEFAULT_HTTP_HEADERS` on every request
  (incl. resumed range requests), pure-Python streaming split-concat,
  `--dry-run` and `--check-urls`.

### Changed
- Restructured `examples/case-studies/` into `self-evaluation/case-01..08` and
  `external-evaluation/case-01..03`; index-only folder names; every
  `ground-truth.json` renamed to `truth.json`; per-case `evidence_root/`.
- Canonical bundled evidence moved to
  `self-evaluation/case-01/evidence_root/`; removed the public evidence-variant
  selector (`--variant`) from `scripts/eval/demo.py` and `scripts/eval/demo.py`. Recall
  stays 1.0 / hallucination 0 on the migrated tree.
- Resolved the M57 naming inconsistency to the M57-Patents scenario, subject Jo
  (matching the download registry `jo-2009-12-10.E01`).

### Fixed
- Enforced advertised MCP JSON Schema constraints in `call_tool()` before
  dispatch so malformed arguments cannot bypass the documented surface.
- Moved Plaso `log2timeline` storage outputs out of `DFIR_EVIDENCE_ROOT` and
  into `DFIR_DERIVED_ROOT` (or a temp-derived root), while allowing `psort` to
  read storage from either evidence or derived roots.
- Fixed live MCP subprocess tests so they preserve the caller's `PYTHONPATH`.
- Corrected Layer-1 benchmark summarization so it records only the measured
  case-01 baseline instead of fabricating rows for unexecuted case studies.
- Tightened hallucination scoring so reported `audit_id` values must resolve
  in the generated audit map.

### Changed
- Public docs now document live mode through `ANTHROPIC_API_KEY` and `--dry-run`;
  local credential fallback support remains in code but is not presented as a
  public setup path.
- Install guidance now installs `dfir_audit`, `dfir_mcp[stdio]`, `dfir_corr`,
  and `dfir_agent[live]` together.
- Test surface expanded with adapter image-source, downloader, and eval-layout
  E2E suites (run `pytest tests/ dfir_corr/tests/` for the authoritative count).

## [1.0.0] — 2026-06-05 — First stable release

First stable release. Consolidates every dated entry
below into a single versioned baseline.

### Added
- AI-assistant guides `CLAUDE.md` and `AGENTS.md` — measurement-oriented (no
  pinned counts; they point at a Verify block, so they cannot go stale).

### Changed
- `dfir_agent` live-mode Anthropic client now retries transient API errors
  (429 / 5xx): `max_retries` 0 -> 4. Deterministic mode, CI, and the test
  suite are mock-backed and unaffected.
- `dfir_agent` declares `requests` in `optional-dependencies[live]` for the
  local credential refresh path.
- `README` test listing completed to all 15 test files; per-test count
  comments dropped in favor of running `pytest` to count tests. ATT&CK coverage restated as "108 references across 69 unique
  techniques."
- Wiki MCP-function catalog synced to the live tool surface (47 native + 25
  external adapters).

### Fixed
- `README` examples tree now matches the git-tracked entries exactly.
- Removed a dead `dfir_playbook/src` entry from the `PYTHONPATH` in CI config
  and `tests/README` (`dfir_playbook` is YAML data, never imported).
- Corrected a stale tool-count glyph (35 -> 47) in a run screenshot.

### Surface at release (measured at release time; reproduce via the README Verify block)
- 72 MCP tools = 47 native pure-Python functions + 25 external tool adapters
- 116 tests (102 `tests/` + 14 `dfir_corr/tests/`), green on a clean clone
- 11 case studies, 99 ground-truth findings (108 ATT&CK references / 69 unique)
- recall 1.0 / FPR 0.0 / hallucination 0 on both reference and realistic variants

## [1.0.0] — 2026-06-05 — realistic variant: enrich the two IOC-only logs, preserve hand-curated evidence

### Changed

- The realistic evidence tree (`examples/sample-evidence-realistic/`) is
  recognized as hand-curated production-volume evidence on most surfaces
  (Windows Security EventLog ~11,530 lines, supply-chain, RDP brute-force,
  USB setupapi, memory triage). `scripts/generate_realistic_evidence.py` now
  enriches ONLY the two IOC-only logs in-place with deterministic benign
  noise — web access 27 -> 1027 (~1:37) and unix auth 17 -> 517 (~1:29) —
  and no longer `rmtree`/`copytree` the reference set over the realistic tree
  (which had destroyed hand-curated evidence with no reference counterpart,
  e.g. supply-chain events).
- `scripts/eval/demo.py --variant realistic` re-derives those two logs before
  scoring; byte-identical output keeps the working tree clean.
- CI now scores both reference and realistic variants on every build.

### Removed

- Dead code in the generator left unused by the in-place design: the
  security/process-tree mixers, their benign synthesizers, `BENIGN_PROCESSES`,
  and now-unused imports (`csv`, `json`, `shutil`).

### Fixed

- Documentation honesty: the realistic ratio table no longer claims the
  generator synthesizes security/process noise (it does not), and dropped the
  "production-shaped / production signal-to-noise" overstatement (the enriched
  ratio is ~1:30 — past toy inputs, not production scale).

## [1.0.0] — 2026-05-31 — token usage visibility in live mode

The live agent loop now reads `.usage` off every Anthropic
`messages.create` response and accumulates four counters on the
run state: `input_tokens`, `output_tokens`, `cache_read_tokens`,
`cache_creation_tokens`. The point is operational visibility — the
operator can verify, at the end of a run, that prompt caching is
actually firing (cache-hit ratio should dominate from iteration 2
onward, since the system prompt and tool definitions are identical
across iterations).

### Added

- **`LiveRunState`: four token-usage fields.** Default 0; populated
  per-iteration in `_run_with_real_claude`. All four guarded with
  `getattr(..., 0) or 0` so a missing field or a `None` value
  coerces cleanly to 0 instead of raising.

- **`live_summary.json`: new `usage` block.** Aggregated input /
  output / cache-read / cache-creation tokens. Zero in dry-run mode
  (the mock doesn't report usage), real numbers in real-claude mode.

- **Stderr summary line.** When a run actually consumed input
  tokens, the end-of-run banner adds a line like
  `[live] tokens — in=N out=N cache_read=N cache_create=N (cache-hit X% of input)`.
  Skipped automatically in dry-run mode (total_in == 0).

- **`tests/test_live_usage_tracking.py`: 5 new tests.** Pin the
  defaults, the accumulation behavior, and the three tolerant-of-
  malformed-response edge cases (missing `.usage`, partial fields,
  `None` field values).

### Changed

- **CI workflow.** The pytest-regression step now includes the new
  `tests/test_live_usage_tracking.py`, so any future change that
  drops the accumulator or breaks the schema fails CI.

- **README / project write-up / Pages.** Bumped the advertised test count
  from 111 → 116 to reflect the new tests. Split is now
  `102 dfir_mcp/agent/audit + 14 dfir_corr`.

### Not changed

- API behavior. Every existing CLI flag, exit code, and audit-log
  semantic carries over. The only on-disk schema change is the new
  `usage` key in `live_summary.json`; readers that ignore unknown
  keys see no difference.

---

## [1.0.0] — 2026-05-25 — agentic-loop hardening pass

An internal code-review pass focused on the live agent loop
surfaced several improvements. The safe, self-contained ones
landed now; the ones that need a real API key or are structural
were deferred (see below).

### Added

- **server.py: stderr traceback logging.** Tool failures now log a
  full traceback to stderr via `logging.error(..., exc_info=True)`
  while the client still gets a clean JSON-RPC error. Unregistered-tool
  requests (the guardrail working) log at INFO with no traceback.
  (commit 0cd8c6e)
- **live.py: oversized-result guardrail.** MCP tool results are capped
  at 24,000 chars before being handed back to the model, with an
  in-band notice telling it to re-call with a smaller `limit` / tighter
  filter rather than eyeballing a raw dump. Enforces the hybrid split:
  the tool does heavy filtering, the model interprets. (commit 3f5e91a)
- **evtxecmd: OOM-safe streaming read.** `_run_evtxecmd` now streams the
  CSV with a `max_rows` cap and an optional `row_filter` predicate
  pushed down into the reader, so a GB-scale Security.evtx never gets
  fully materialized. New `total_scanned` / `truncated` metadata.
  (commit d87be85)
- **live.py: prompt caching.** The system prompt and tool definitions
  carry a `cache_control: ephemeral` breakpoint, so the identical
  request prefix is cached across reasoning-loop iterations (~90%
  cheaper on the cached prefix). (commit b973d3e)

### Deferred

Needs a real API key (will be verified on the analysis host before
landing):
- **Adaptive thinking + effort.** `thinking: {type: adaptive}` +
  `output_config: {effort}` on the live API call, for deeper reasoning
  when reconciling contradictory artifacts. Verified as valid API on
  Claude 4.6/4.7; needs live confirmation that the target model
  accepts it and that interleaved thinking helps the tool loop.
- **Structured output via forced tool use.** Replace the `REPORT:`
  prefix-string parsing of the final report with a Pydantic-modeled
  schema enforced through `tool_choice` (Anthropic has no OpenAI-style
  `output_format`; forced tool use is the equivalent). Eliminates the
  JSON-decode hallucination risk on the final report.

Structural / deferred:
- **YAML-driven deterministic phases.** Drive `DeterministicAnalyst`
  from `senior-analyst-v3.yaml` instead of hardcoded `_phase_*`
  methods. Deferred because the deterministic mode underpins the
  reproducibility guarantee for the bundled case studies; changing it
  is more risk than payoff at this stage.
- **Local read-only dashboard.** A browser view of `progress.jsonl` +
  `audit.jsonl` (hypothesis / audit trail / unresolved contradictions)
  for demos. Deferred to a proper UI/UX pass;
  will not pull in a web framework that conflicts with the
  minimal-dependency design.

## [v0.7.1 patch] — 2026-05-17 — external code-review correctness pass

An external code-review pass surfaced eight correctness
issues affecting analysis integrity and a few drift / robustness
items. All were fixed in a single commit (`8e1bc43`) with a follow-up
adding four regression tests (`ede3516`) and a third commit reflecting
the new test count across surfaces (`58259ad`). A second review pass
re-verified each fix with live tool invocations and identified one
more robustness item now patched in this release.

### Fixed — analysis correctness (8 items)

- **`analyze_downloads`: Zone.Identifier suffix stripping.** `Path.with_suffix("")`
  only strips the final suffix, so `something.exe.Zone.Identifier` was
  collapsing to `something.exe.Zone`, breaking every join in
  `correlate_download_to_execution`. Now strips the full literal.
- **`get_amcache`: removed synthetic 42-record fallback.** When the
  AmcacheParser sidecar CSV was missing, the function invented 42
  records named `sample-0.exe` through `sample-41.exe`. A forensic
  tool MUST NOT invent evidence — an analyst could mistake them for
  real program executions. Now returns
  `{error: 'amcache_csv_missing', hint: '...'}` matching the existing
  sidecar-missing pattern.
- **`analyze_unix_auth`: removed hardcoded year 2026.** Syslog lines
  omit the year and the function pinned every parsed line to 2026,
  guaranteeing an off-by-one-year miss starting January 2027. New
  resolution order: explicit `assumed_year` arg → `time_window_start`
  year → evidence-file mtime year. Added to the tool schema so
  callers can pin it deterministically.
- **`detect_credential_access`: LSASS GrantedAccess bitwise check.**
  The mask comparison was string-equality against seven lowercase
  literals (`0x1010`, `0x1410`, ..., `0x1fffff`). Any spelling
  variation (uppercase `0X`, missing leading zero, integer form)
  or any other mask containing the dangerous bits silently slipped
  through. Now parses `int(mask, 16)` and checks bit-wise against
  three classes: read+query combo (0x1010), full process access
  (0x1F0FFF), and VM_READ alone (0x10). Five real-world masks the
  old code missed are now detected: `0X1010`, `0x1F0FFF`, `0x0010`,
  `0x1018`, `0x1410`.
- **`_scan_cron_file`: hourly/daily script command extraction.** For
  `/etc/cron.{hourly,daily,weekly,monthly}/*` the function emitted a
  job entry whose `command` was an arbitrary line of the script body,
  not the executed command (cron runs the whole file). New shape:
  `command: <executable script: {filename}>`, `first_lines` for
  context, `line_count`, full-file `flags` scan, full-content sha256.
- **`parse_macos_quarantine`: NULL CFAbsoluteTime handling.** NULL
  timestamps were collapsing to the CFAT epoch (2001-01-01), so an
  analyst would see "first downloads in 2001". Now emits
  `timestamp: null` and skips the window filter for those rows.
- **`detect_ransomware_behavior`: ts-less events corrupted the sort.**
  Events with missing timestamps clustered at the front of the
  sorted list, corrupting the density-window math. Filter `ts None`
  before sorting.
- **cron env-var skip: parser ambiguity.** The one-liner
  `if "=" in line.split()[0] if line.split() else False` parsed
  correctly but could mistakenly skip schedule lines whose first
  token contained `=`. Replaced with explicit tok check + schedule-
  keyword prefix exclusion.

### Fixed — robustness

- **`dfir_audit._load_tail_hash`: 4 KB tail seek truncated large
  entries.** A fixed 4 KB seek at the file end would cut a single
  entry > 4 KB in half (common when `inputs` carries a large dict),
  causing `json.loads` to raise on resume. New backward-growing-
  chunk loop doubles the read window until an embedded newline is
  visible, guaranteeing the last line is complete. Verified live
  with a 17 KB single entry that breaks the old code.
- **`parse_registry_hive.subkey_count`: generator called 3 times.**
  Old expression invoked `node.subkeys()` three times and most
  python-registry parsers expose it as a generator, so the tree was
  walked thrice plus once materialized. Now materialized once into
  `all_subkeys` and reused.
- **`sift_pecmd_run_history`: RunCount non-numeric parse.** A bare
  `int(row.get("RunCount", 0) or 0)` would crash the adapter
  mid-batch if a single CSV row had `"N/A"` or other non-numeric
  RunCount (rare but observed in older PECmd locales / corrupted
  outputs). Added `_safe_int` helper with `int → float → default`
  fallback chain.

### Surface discipline

- **Tightened `tests/test_sift_adapters.py` native-count assertion.**
  Changed `assert len(native) >= 35` to `== 47`. A floor-based check
  let the surface drift silently — exact equality now catches both
  regressions and unannounced additions.
- **Updated the MCP package description.** The count rose from 60 to 72 tools
  as the native set grew from 35 to 47. Both versions included 25 external
  adapters. The description also mentions dfir-corr.
- **Pinned `duckdb>=1.0.0,<2.0`** in both `dfir_mcp` and `dfir_corr`
  pyproject. DuckDB API evolves quickly and a 2.0 break would
  silently brick the correlation engine.
- **Documented the `sys.path` sibling-import trick** in
  `dfir_mcp/__init__.py`. Supported install path is `scripts/install.sh`
  (installs both `dfir_mcp` and `dfir_corr` editable); wheel-only
  installs without `dfir_corr` raise `ImportError` on `correlate_*`.

### Added — regression tests (4 new)

`tests/test_qa_pass_regressions.py` gains:

- `test_zone_identifier_full_suffix_strip` — asserts `target_path`
  ends in `malware.exe`, not `.Zone`.
- `test_lsass_mask_bitwise_uppercase_and_full_access` — three
  masks (`0X1010`, `0x1F0FFF`, `0x143A`) must all surface as
  `lsass_access` findings.
- `test_cron_hourly_emits_full_file_not_arbitrary_line` — asserts
  new shape (`<executable script:` marker + `first_lines` +
  `line_count` + `sha256`).
- `test_audit_chain_resume_with_large_entries` — writes one
  ~10 KB entry, opens a fresh logger, writes a second, asserts
  `AuditLogger.verify()` walks the chain end-to-end.

Test count: 93 → 97 (79 dfir_mcp/agent/audit + 14 dfir_corr +
4 new regression).

### Deferred

Structural items intentionally not touched in this pass
(no analysis-correctness impact today):

- `EVIDENCE_ROOT` import-time capture in `sift_adapters/_common.py`
  (affects monkeypatch tests; sound at runtime).
- `server.py` and `server_stdio.py` consolidation (two MCP servers
  with slightly different error formats).
- `# noqa: F841` deferred variables — should become
  `@pytest.mark.skip` with tracking issues.
- `re.compile` pre-compilation in `detect_lateral_movement` hot
  path (performance, not correctness).
- Stream-based file reads in `parse_linux_text_log` etc. (memory,
  not correctness).
- `correlate_timeline` double-normalization in the dfir_mcp wrapper
  (needs a `dfir_corr` extension point).
- JSON-or-NDJSON parsing helper extraction (8+ duplicated blocks).
- LSASS severity tier split (VM_READ alone at `critical` is
  defensible because the `lsass.exe` target filter applies first,
  but cleanup-worthy).

> **Update (2026-05-21):** the `utcfromtimestamp` / `utcnow()`
> Python 3.12 deprecation cleanup, originally deferred above, was
> landed early in `d1d617b` — at two lines with a live warning
> firing, it was cheaper to fix than to track. `analyze_unix_auth`'s
> year-resolution fallback now uses `datetime.fromtimestamp(..., timezone.utc)`
> and `datetime.now(timezone.utc)`.

## [v0.7.1] — 2026-05-16 — Linux DFIR triplet + ground-truth function-name reconciliation

Closes 6 of 10 missing-function gaps identified by post-release MCP surface audit
against the 11-case ground-truth library.

### Added — Linux DFIR triplet (2 new MCP functions; cron already shipped in v0.6.1)

- **`parse_linux_text_log`** — parses Apache/nginx combined access logs, syslog
  (RFC3164), `/var/log/messages`, `/var/log/secure`, and auditd dispatcher text
  mode. Returns parsed records plus suspicious-content tags across 10 patterns
  (T1003.008 shadow read, T1190 path traversal + SQLi, T1505.003 webshell
  patterns, T1105 remote download to shell, T1071.001 netcat, T1046 scanner
  invocation, T1222.002 dangerous chmod, T1059.004 reverse-shell oneliners,
  T1213.002 database credential use) plus a scanner-user-agent meta-rule
  (T1595.002).
- **`parse_linux_shell_history`** — parses bash/zsh history with
  HISTTIMEFORMAT awareness (epoch comment lines). Detects 11 attacker patterns
  including `T1098.004` SSH key persistence, `T1070.003` history clear,
  `T1053.003` cron mutation, `T1027` base64 obfuscation.
- (`parse_linux_cron_jobs` already existed in v0.6.1 — exposed via
  `evidence_root` + `flagged_only` schema. Not duplicated.)

### Changed — case-09 ground-truth function names reconciled

Pre-v0.7.1 case-09 (Ali Hadi Challenge 1) referenced three functions that did
not exist in the MCP surface. Now mapped to actual capabilities:

| Finding | Pre-v0.7.1 (missing) | v0.7.1 (implemented) |
|---|---|---|
| F-HADI1-002 | `detect_web_shell_indicators` | `detect_webshell` |
| F-HADI1-007 | `enumerate_filesystem_anomalies` | `parse_linux_text_log` |
| F-HADI1-009 | `detect_log_tampering_indicators` | `detect_defense_evasion` |

After this reconciliation, **of 36 expected functions referenced across all
11 cases, 32 are now implemented and 4 remain as tracked Phase 2 gaps**:
`parse_recycle_bin_metadata` (#54), `parse_ie_history` (#53),
`parse_outlook_dbx` (#55), `parse_usn_journal` (new — will file post-release).

### Added — test coverage

`tests/test_parse_linux_dfir.py` (7 tests):
- auditd dispatcher format
- http access combined format (Nikto UA + path traversal + shadow read)
- HISTTIMEFORMAT epoch parsing
- per-hit required keys contract
- missing-file error contract for both functions
- path traversal rejection (DFIR_EVIDENCE_ROOT containment)

Total test suite: **75 green** (up from 68).

### Added — sample evidence

- `examples/sample-evidence-realistic/linux/cron/sample.crontab` — fixture for
  v0.6.1 `parse_linux_cron_jobs` exercising 4 suspicious patterns
  (remote-pipe-shell, exec from world-writable, reverse-shell oneliner, base64
  obfuscation) plus 2 benign baseline jobs.

### Post-release counts

| Surface | Value |
|---|---:|
| MCP tools (47 native + 25 external adapters) | 72 |
| Total ground-truth findings | 99 |
| Ground-truth coverage (implemented / expected) | 32 / 36 (89%) |
| Bundled case studies | 11 |
| Unit tests | 75 green |

### Sub-package version sync

- `dfir_audit/pyproject.toml` 0.7.0 → 0.7.1
- `dfir_agent/pyproject.toml` 0.7.0 → 0.7.1
- `dfir_mcp/pyproject.toml` 0.7.0 → 0.7.1

---

## [v0.7.0] — 2026-05-16 — case-11 supply-chain/ADCS + evidence schema fidelity

Two major additions:
a new case-11 covering the supply-chain-to-domain-admin attack class
that defeated SolarWinds-era SOCs, and a wholesale enrichment of every
bundled evidence file to native forensic-tool dump fidelity.

### Added — case-11 supply-chain entry to AD certificate-services abuse

`examples/case-studies/case-11-supplychain-ad-zeroday/` ships 12
ground-truth findings reproduced deterministically by seven MCP
functions on bundled evidence. The chain:

- Trojanized signed vendor binary (SolarWinds SUNBURST class entry)
- Low-and-slow C2 beaconing with calibrated sub-SIEM-threshold cadence
- PetitPotam (CVE-2021-36942) coercion of `DC01$`
- ntlmrelayx `--adcs` relay to CA01 Web Enrollment endpoint
- Certificate issued for `DC01$` under DomainController template (ESC8)
- Rubeus `asktgt /certificate` + `s4u /impersonateuser:domadmin`
- 4624 type-9 NewCredentials on DC (S4U2self DA impersonation)
- PsExec / wmiexec overpass-the-hash lateral to DC, file server, endpoint
- ntdsutil `ifm create full` (T1003.003) + mimikatz `dcsync /user:krbtgt`
  (T1003.006)
- AdminSDHolder ACL modification (T1098.005 — self-healing privileged
  persistence via SDProp)
- Golden Ticket forged with KRBTGT hash (T1558.001) used next morning
- Three sequential `wevtutil cl` calls + EventID 1102 self-emission

New evidence files in `examples/sample-evidence-realistic/disk/`:
- `supplychain-security-events.json` — 22 EVTX-shaped records including
  ADCS 4886/4887 audit, AdminSDHolder 5136, type-9 NewCredentials,
  scattered_tgts PKINIT pattern
- `supplychain-processes.csv` — 21-process tree from trojan to log clear
- `supplychain-network.json` — Zeek conn.log fidelity beacons + exfil

Chain composed entirely from public references (CISA AA20-352A,
SpecterOps "Certified Pre-Owned", MS-EFSRPC CVE, MITRE T1098.005 /
T1003.006 / T1558.001). All hosts, IPs, domain (`ent.example.local`),
SIDs are RFC1918/RFC5737/RFC2606 synthetic with zero cross-reference
to any real environment.

### Changed — every sample evidence file enriched to real tool-dump fidelity

Prior versions of `sample-evidence-realistic/` files were too sparse to
look like genuine forensic-tool captures. This release replaces every
file with the on-disk schema produced by the corresponding real tool.

Detection coverage is preserved across all cases:

| Case | Detection result | Δ |
|---|---|---|
| case-05 main | kerberoasting=3, asrep=1, scattered=0 | unchanged |
| case-05 brute | failures=15, credential_stuffing=1, survivors=1 | unchanged |
| case-04 network | signals=2 (upload-to-suspicious + large-outbound) | unchanged |
| case-07 evasion | findings=2 (1102 + 104 log clearing), max=critical | unchanged |
| case-03 fsevents | mac suspicious=4, macos suspicious=2 | improved |
| case-11 supply | scattered_tgts=1, asrep=1 | unchanged |

68 unit tests green; `scripts/eval/demo.py --variant realistic` confirms
recall=1.000 / FPR=0.000 / hallucination=0 on F-001 + F-013.

Schema enrichments:
- **Windows event logs**: full EVTX field set (Channel, Computer,
  EventRecordID, SubjectUserSid, SubjectLogonId, TargetUserSid,
  TargetLogonId, LogonProcessName, AuthenticationPackageName,
  WorkstationName, LogonGuid, TransmittedServices, LmPackageName,
  KeyLength, ImpersonationLevel, RestrictedAdminMode, VirtualAccount,
  ElevatedToken, Status, FailureReason, SubStatus, TicketOptions,
  TicketEncryptionType, PreAuthType, ServiceName, ServiceSid,
  PrivilegeList). Millisecond timestamps. Consistent SID format.
- **Network**: Zeek conn.log fidelity (uid, src/dst_port, proto,
  service, duration, conn_state, history, ja3, ja3s, tls_version,
  server_name, subject, issuer, http_method, http_uri, user_agent).
- **Disk artifacts**:
  - `$MFT.csv` — MFTECmd 25-column format with both 0x10 SI and 0x30
    FN timestamp pairs, USN, LSN, SecurityId, ObjectIdFileDroid, ADS
  - shellbags — SBECmd format with BagPath, NodeSlot, AbsolutePath,
    ShellType, LastInteracted, HasExplored, Miscellaneous
  - runkeys/services/shimcache — RECmd / AppCompatCacheParser output
  - Prefetch JSON — PECmd format with Volumes, FilesLoaded, run times
  - Chrome History — Hindsight column set
- **Unified pipeline** — Sysmon process_guid, hashes (MD5/SHA256/IMPHASH),
  integrity level, USB device_class_guid + device_instance_id
- **Linux**: auditd SYSCALL+EXECVE+CWD+PATH+PROCTITLE+USER_LOGIN+CRED_ACQ
  +USER_CMD+USER_AUTH; journal ndjson with `__REALTIME_TIMESTAMP`,
  `__MONOTONIC_TIMESTAMP`, `_BOOT_ID`, `_MACHINE_ID`, `_SYSTEMD_CGROUP`,
  `_AUDIT_SESSION`, `_AUDIT_LOGINUID`; bash_history with HISTTIMEFORMAT
  epoch markers
- **macOS**: `log show`-style unified log (thread/subsystem/category/
  sender); FSEventsParser-shaped fsevents (id+mask hex+flags comma-
  separated+inode+node_id+sha256_at_event); knowledgeC with zobject_uuid
  /zstreamname/zsource_bundleid/zvaluestring
- **Memory image info** — winpmem acquisition metadata, kernel_base,
  KDBG offset, physical layout, suggested profile, per-process VAD
  anomalies, network connections, yara hits with offsets

### Fixed — setupapi.dev.log missing from realistic variant

`setupapi.dev.log` existed in `sample-evidence/` (reference variant)
but was absent from `sample-evidence-realistic/` — the agent's IP-KVM
detection (F-013) silently failed on the realistic variant, dropping
recall to 0.5 (F-001 only). Restored with full setupapi log fidelity:
BeginLog/EndLog markers, dvi/ndv install-section payloads, hardware-ID
+ compat-ID searches, friendly names, exit-status footers, plus benign-
USB noise records around the IP-KVM (VID 0557 PID 2419 ATEN) signal.

### Counts after v0.7.0

| Surface | Count |
|---|---|
| MCP tools (47 native + 25 external adapters) | 72 |
| Total ground-truth findings | 99 (Layer 1 = 69, Layer 2 = 30) |
| Bundled case studies | 11 |
| Internal cases (Layer 1) | 8 (01–07, 11) |
| External cases (Layer 2) | 3 (08–10: CFReDS, Hadi, M57) |
| Evidence files in realistic variant | 49 |
| MITRE ATT&CK tactic coverage | 11 of 12 |
| Unit tests | 68 green (excluding `test_live_mcp` which needs MCP package) |

---

## [v0.6.1] — 2026-05-14 — macOS quarantine + Linux cron + DNS tunneling

Three new native functions plus the Single-Source-of-Truth cleanup of
hardcoded counts that had been drifting across README, docs, wiki, and CI.

### Added — three new native MCP functions (`dfir_mcp/_v06_macos_linux.py`)

| Function | Purpose |
|---|---|
| `parse_macos_quarantine` | macOS `LSQuarantineEvent` SQLite reader — download provenance, non-browser downloader flagging, pastesite / raw-IP / darknet origin URL detection. Schema source: Sarah Edwards QuarantineV2 research (mac4n6.com), Apple Launch Services Reference. |
| `parse_linux_cron_jobs` | Enumerates `/etc/crontab`, `/etc/cron.d/`, `cron.{hourly,daily,weekly,monthly}/`, `/var/spool/cron/`, `/etc/anacrontab` — flags curl-pipe-shell, base64 decode, `@reboot` triggers, `/tmp/*.sh`, netcat listeners, bash `/dev/tcp` redirects, raw-IP URLs. |
| `detect_dns_tunneling` | DNS query log analysis (BIND9 / dnsmasq / generic FQDN-extraction fallback) — Shannon-entropy on subdomain labels, long-label heuristic (>50 chars), rare query-type detection (TXT/NULL/CNAME), per-parent-domain volume analysis in sliding window, and tool-signature checks for Iodine and dnscat2. **Opens TA0011 Command-and-Control coverage** that earlier releases deferred to Phase 2. |

MITRE ATT&CK additions: T1204 (User Execution), T1053.003 (Cron), T1071.004
(DNS), T1568.002 (DGA), T1572 (Protocol Tunneling), TA0011 (Command and
Control).

17 new unit tests; all pass on a clean clone.

### Changed — Calculate tool, test and playbook counts from the checkout

Hardcoded counts (`67 / 55 / 35 / 1182 / 10 of 12`) were duplicated across
README, docs, CHANGELOG, wiki, profile README, GitHub Pages, CI workflow,
demo scripts, and install scripts — meaning every release that touched any
of these required hand-editing ~25 locations. The 2026-05-13 v0.6.0 release
proved the brittleness: CI went red for ten consecutive pushes because
hardcoded assertions and stale counts drifted.

Numbers now live in exactly five places:

- README L92 + L259 (Hero slogan)
- the project write-up (reviewer-facing)
- `docs/DEMO_STORYBOARD.md` (demo script quoting real screen output)
- `tests/test_mcp_surface.py` (canonical name set — code-level invariant)
- `CHANGELOG.md` historical entries (period-specific facts)

Other sections describe native Python tools, external adapters and MITRE
ATT&CK coverage without hard-coded counts.

### Fixed — CI workflow + demo script + install script hardcoded assertions

- `.github/workflows/ci.yml`: removed `assert len(native) == 36`, replaced
  with invariant checks (count > 0, native + external == total, no forbidden
  tool names on wire). Job name no longer references a specific count.
- `examples/sift-adapter-demo.sh`: removed `assert len(tools) == 61` and
  related count assertions.
- `scripts/install.sh`: removed expected-count drift warning trio.

The exact canonical tool name set remains asserted in
`tests/test_mcp_surface.py::test_registered_tools_are_exact_set`, which is
the single source updated when adding or removing a tool.

### Changed — collector-adapter companion license alignment

[agentic-dfir-collector-adapter](https://github.com/Juwon1405/agentic-dfir-collector-adapter)
flipped from Apache-2.0 to MIT to match this repo's license. MIT is more
permissive and allows free reuse / repackaging in downstream environments
without the NOTICE-file or modified-file marking obligations that Apache
2.0 carries.

---

## [v0.6.0] — 2026-05-13 — Supply-chain IOC sweeps + Velociraptor adapter

Two cross-cutting additions that broaden Phase 1 coverage *and* seed Phase 2.

### Added — supply-chain attack IOC sweeps (6 new native functions)

Cross-platform port of the macOS-only `supply_chain` module from
[yushin-mac-artifact-collector](https://github.com/Juwon1405/yushin-mac-artifact-collector),
generalized to operate on collected evidence directories on Linux / macOS /
Windows. Built in response to the litellm PyPI supply-chain attack pattern
(2026-03) but designed for *generic* supply-chain triage.

| Function                                       | Purpose                                                          |
|------------------------------------------------|------------------------------------------------------------------|
| `scan_pth_files_for_supply_chain_iocs`         | `.pth` file scan with known-malicious basenames + content patterns |
| `detect_pypi_typosquatting`                    | Levenshtein-distance check against high-value PyPI targets       |
| `detect_nodejs_install_hooks`                  | package.json preinstall/postinstall script extraction            |
| `detect_python_backdoor_persistence`           | `~/.config/sysmon`, systemd user services, LaunchAgents, crons   |
| `detect_credential_file_access`                | SSH/AWS/GCP/Azure/kubeconfig/.env atime/mtime exposure           |
| `grep_shell_history_for_c2`                    | Shell history search for C2 patterns (litellm.cloud, pastebin, etc.) |

These six native functions extend the typed MCP surface. MITRE ATT&CK coverage now
includes T1195.002 (Compromise Software Supply Chain), T1547 (Boot/Logon
Autostart), T1552 (Unsecured Credentials), and T1059.006 (Python).

Twelve new unit tests ship with this module; all pass on a clean clone via `pytest tests/test_v05_supply_chain.py`.

### Added — Velociraptor collector adapter (separate companion repo)

[agentic-dfir-collector-adapter](https://github.com/Juwon1405/agentic-dfir-collector-adapter)
is a standalone MIT-licensed Python package that turns a Velociraptor
offline-collector ZIP into the `evidence_root` layout expected by
Agentic-DFIR. Stdlib-only, 27 tests, CI on Linux/macOS × Python 3.10/3.11/3.12.

This decouples *collection* (Velociraptor, upstream releases) from
*normalization* (this adapter) from *analysis* (Agentic-DFIR). Responders
fetch Velociraptor agent binaries via `install.sh` and ship the matching
binary to each incident host without leaving the analysis server.

### Updated counters

- Added six native functions for checking supply-chain indicators alongside the existing Python tools and external adapters.
- Tests: twelve new tests for the supply-chain module, all passing on a fresh clone
- MITRE ATT&CK tactics: enterprise tactic coverage unchanged at the existing breadth, with deeper sub-technique coverage in TA0001 / TA0003 / TA0006

---

## [v0.5.4] — 2026-05-09 — CFReDS Hacking Case integration + parse_registry_hive

Closes a real reviewer concern raised about v0.5.3: "synthetic data — even
noise-injected — is still synthetic. Where's the third-party benchmark?"

### Added

- **`parse_registry_hive`** — generic SOFTWARE/SYSTEM/SAM/NTUSER.DAT hive
  value extraction primitive. Read-only, path-canonicalized, audit-chained
  like every other dfir-mcp function. Closes CFReDS gap G-001 ([issue #52](https://github.com/Juwon1405/agentic-dfir/issues/52)).
  Extends the typed MCP surface with `parse_registry_hive`, built on `python-registry`
  (already in deps).
- **`examples/case-studies/case-08-cfreds-hacking-case/`** — first case
  study using a community-trusted, third-party dataset (NIST CFReDS
  Hacking Case, Greg Schardt / Mr. Evil, image MD5
  `AEE4FCD9301C03B3B054623CA261959A`). Includes:
  - Evidence snippets (Hacking_Case.html, TestAnswers.txt, SCHARDT.LOG)
    fetched from `cfreds-archive.nist.gov` — the 4 GB raw image is NOT
    bundled (community-fetchable).
  - `ground-truth.json` — 10 sampled NIST findings with detection status
    per dfir-mcp version.
  - `README.md` with honest accuracy disclosure: CFReDS recall jumped from
    `v0.5.3 0.10/0.40` (strict/lenient) to `v0.5.4 0.50/0.80` thanks to
    `parse_registry_hive`.
- **`scripts/measure_cfreds.py`** — empirical demonstration that v0.5.4
  unlocks 4 of 10 sampled CFReDS findings (F-CFR-001, 004, 007, 010) on
  a real Windows registry hive fixture.
- **`tests/test_parse_registry_hive.py`** — 12 new unit tests against an
  8 KB Windows hive fixture from williballenthin/python-registry's test
  corpus. Total test count: 31 → 43.
- **Phase 2 issue tracker** — issues [#52](https://github.com/Juwon1405/agentic-dfir/issues/52)
  ([G-001 closed](https://github.com/Juwon1405/agentic-dfir/issues/52),
  this release), [#53](https://github.com/Juwon1405/agentic-dfir/issues/53)
  (G-002 IE6 index.dat), [#54](https://github.com/Juwon1405/agentic-dfir/issues/54)
  (G-003 Recycle Bin), [#55](https://github.com/Juwon1405/agentic-dfir/issues/55)
  (G-004 YARA bundling). All four were opened from the CFReDS gap analysis
  — converting "we should add registry parsing someday" into "registry
  parsing unblocks 4 of 10 measured findings, ship next."

### Why this matters

> "External benchmark beats internal benchmark." A reviewer who sees `1.0`
> on bundled evidence and `0.50/0.80` on a community-verified dataset
> (with explicit gap analysis) trusts the project more than one who sees
> `1.0` everywhere with no external check.

### Verified

- The full test suite passes on a clean clone (Python 3.10/3.11/3.12/3.13 matrix)
- `python3 scripts/measure_cfreds.py` demonstrates 4/4 gap categories
  unlocked
- `parse_registry_hive` correctly handles: empty key (root access), full
  root path, specific value name, REG_SZ/REG_DWORD/REG_BINARY types,
  nonexistent key (typed error + hint), nonexistent value, file_not_found,
  path traversal (`PathTraversalAttempt` raised), null byte in path,
  forward-slash key separator, audit chain SHA-256 emission
- All 4-surface synced: README, wiki/Accuracy, profile/Juwon1405,
  pages/juwon1405.github.io

### Closed

- [#52](https://github.com/Juwon1405/agentic-dfir/issues/52) — CFReDS gap
  G-001 (Generic SOFTWARE/SYSTEM/SAM hive value extraction)

---

## [v0.5.3] — 2026-05-09 — Evidence variants + methodology disclosure

Two-tier evidence methodology to address a fair reviewer concern: that
`recall=1.0` measured on a 30-line file is not strong evidence of
production-shape detection capability.

### Added

- `examples/sample-evidence-realistic/` — noise-injected variant of the
  bundled evidence. Same IOCs (`F-001`, `F-013`) mixed with synthetic
  benign traffic at ~1:30 ratios:
  - Web access log: 27 IOC + 1000 benign = 1027 lines (1:37)
  - Security events JSON: 16 IOC + 500 benign = 516 events (1:31)
  - Unix auth.log: 17 IOC + 500 benign = 517 lines (1:29)
- `scripts/generate_realistic_evidence.py` — deterministic generator
  (seed = 20260508). Re-running produces byte-identical output. Process
  trees are not noise-injected (would collide PIDs with IOC entries and
  break `get_process_tree`'s recursive walk; the realistic-noise signal
  is demonstrated through the three log surfaces above).
- `scripts/eval/demo.py --variant {reference,realistic}` — score
  the agent on either variant. Both variants score the same ground
  truth and currently produce **identical recall=1.0 / FPR=0.0 /
  hallucination=0**, ruling out the "small-input over-fit" failure mode.

### Documented

- `docs/accuracy-report.md` — explicit "Methodology and limitations"
  section. Calls out what is not measured (detection breadth on novel
  IOCs, performance under adversarial evidence, live-mode accuracy,
  generalization to production data) and what would make the numbers
  stronger (third-party benchmarking, Sigma synthesis, native EVTX/PCAP).
- Issue #47 — Phase 2 public dataset integration (NIST CFReDS, Ali Hadi,
  DFRWS, Splunk BOTS) tracked with workstream split and acceptance criteria.

### Fixed

- `docs/accuracy-report.md` — '11 of 12 enterprise tactics' updated to
  '10 of 12 actively covered' (TA0009 Collection has parsers but no
  scoped detection rules; TA0011 C2 requires Phase 2 PCAP primitives).
  Aligns with the round-12 wiki/profile fixes.
- `README.md` — '8 files' SHA-256 evidence-integrity claim corrected to
  '61 files' (the actual measured count). Same fix in
  `docs/accuracy-report.md` and `wiki/Accuracy.md`.
- `wiki/Accuracy.md` — '12/12 ground-truth findings' corrected to '2/2'
  (the two findings are F-001 and F-013, not 12 of 12).

## [v0.5.2] — 2026-05-03 — Defensive runtime guards + regression coverage

Defensive fixes and regression coverage discovered during a full repo QA
sweep. Behavior unchanged for happy-path callers; failure modes now produce
structured errors instead of crashes or silent SQL execution.

### Fixed

- **`dfir_audit`** — `AuditLogger.log()` and `AuditLogger.verify()` were
  inconsistent about `default=str` in `json.dumps()`. The output digest
  used it; the entry serialization and the verify-time canonical recompute
  did not. A single non-JSON-native value in `inputs` (e.g. `pathlib.Path`,
  `datetime`) would either crash log() with `TypeError` or, if it survived,
  desync the chain hash so verify() reported a false tamper. All three
  serialization sites now share `default=str`. Regression test:
  `tests/test_audit_chain.py::test_chain_handles_non_json_native_inputs`.

- **`dfir_agent`** — `DeterministicAnalyst._report()` accessed
  `self._primary` / `self._alt` directly. With `--max-iterations` set
  small enough that `_phase_hypothesis()` never ran, those attributes
  were unset and the report path crashed with `AttributeError` — even
  though `_forced_exit_closeout()` already used `getattr(..., None)`
  defensively. Mirrored that pattern in `_report()` so the early-exit
  path is also crash-safe and emits a partial report.

- **`dfir_mcp.correlate_timeline`** — the `rules` parameter is
  interpolated into a DuckDB JOIN ON clause. The previous filter only
  blocked `;` and `--`. That left `/* */` comments, `UNION SELECT`,
  `ATTACH`, `PRAGMA`, and DuckDB metafunctions like `read_csv_auto()`,
  `read_parquet()`, `INSTALL httpfs` — any of which is a structurally
  valid path from a prompt-injected agent rule to filesystem read or
  extension load. Replaced with a strict allow-list regex (column
  references + comparison operators + AND/OR/NOT + parens + arithmetic)
  AND a forbidden-keyword regex covering `union/insert/update/delete/
  drop/create/alter/attach/detach/copy/pragma/read_csv*/read_parquet/
  read_json/install/load/exec/execute/describe/explain`. Regression
  test: `tests/test_mcp_bypass.py::test_correlate_timeline_rejects_sql_injection_attempts`
  validates 8 representative payloads.

- **`dfir_mcp.analyze_web_access_log`** and **`dfir_mcp._v04_expansion.parse_bash_history`**
  — both functions had a parameter named `format` which shadowed Python's
  builtin `format()`. The schemas exposed it as `"format"` too. Renamed
  to `log_format` everywhere (function signature, JSON schema, body refs,
  output field). Behavior unchanged.

- **`tests/test_live_mcp.py`** — `test_live_mode_subprocess_dryrun` had
  `assert "35 tools visible" in result.stderr`, which started failing
  in v0.5 when 25 external adapters joined the registry. Updated to 60.

### Added

- **`pytest.ini`** — pins `testpaths = tests` and excludes the
  `tests/_pending/` directory from auto-collection. Without this, a
  fresh clone hit `tests/_pending/test_extended_mcp.py` (which
  references Phase-2-only `parse_evtx`) and pytest reported a failure
  on the very first run despite the directory's README explicitly
  marking those tests as out-of-scope.

- **2 regression tests** wired into the standard pytest run:
  - `test_chain_handles_non_json_native_inputs` (audit-chain default=str)
  - `test_correlate_timeline_rejects_sql_injection_attempts` (rule guard)

### Verification

```text
$ python -m pytest tests/
============================== 31 passed in 7.08s ==============================
```

All previously-passing tests remain green; the 2 new regressions
verify the fixes do what the diff says they do.

---
## [v0.5.1] — 2026-05-03 — Evergreen visuals + full-surface QA pass

### Changed (visual identity now metric-free)

- **`agentic-dfir-hero.png` regenerated.** Removed embedded numeric stats
  (35 / 11-12 / 20-20 / 0) which had silently gone stale after the v0.5
  adapter expansion. Replaced with permanent design-principle
  words at the same visual rhythm:

      Before                          After
      ─────────────────────────────  ──────────────────────────────────
      35    MCP forensic functions   READ-ONLY      MCP boundary
      11/12 MITRE ATT&CK tactics     ARCHITECTURAL  guardrails, not prompts
      tests passing                  VERIFIABLE     SHA-256 audit chain
      0     destructive ops          ZERO           destructive ops on the wire

  The original v0.4 design was later retired; the hero is now rendered from scratch by `scripts/regenerate_hero.py`.

- **README badges** rewritten to evergreen semantics:

      Before (drifted with each release)         After (permanent)
      ─────────────────────────────────────────  ───────────────────────
      MITRE ATT&CK-11/12 tactics                 MITRE ATT&CK aligned
      MCP tools-35 native + 25 external          MCP read-only
      tests-20/20 passing                        audit SHA-256 chained

### Added

- **`scripts/regenerate_hero.py`** — reproducible PIL-based hero image
  generator. Reads the archived original as design-source, paints a
  vertical gradient over the stat-block region (sampled to match the
  original color palette exactly), then writes the four evergreen
  entries on top. Run again only if the design intent changes.

### Fixed (full-surface QA pass)

Several documents still listed the counts from before v0.5 added external
adapters. This update corrected those totals.

- **README.md** — 4 stale references to `20-test suite` / `20 tests` /
  `All 20 pass` / `20/20 count` updated to `22-test suite` /
  `22 tests` / `All 22 pass` / `22/22 count`.

- **docs/live-mode.md** and **docs/accuracy-report.md** — updated the tool
  count from 35 to 60 (35 native tools and 25 external adapters).

- **docs/case-pth-timestomp.md** — both references to `dfir-mcp, 35
  typed functions` and `enumerated to **35 typed forensic
  functions**` updated to include external adapters.

- **Wiki — 13 pages updated** (separate commit on .wiki repo):
  About-the-name, Architecture-deep-dive, Architecture-first-vs-prompt-first,
  Case-PtH-Timestomp, FAQ, Glossary, Home, Live-mode,
  MCP-function-catalog (page title), Operator-guide, Phase-1
  (added v0.5 timeline entry), Roadmap, Running-on-macOS,
  The-Memex-Bet, _Sidebar, dfir-mcp.

### Operating principle going forward

  - Counts belong in README text, CHANGELOG, test output, and
    GitHub Actions badges — surfaces that update automatically or
    are expected to be edited per release.
  - Counts do NOT belong in PNG images, icon assets, or hard-coded
    visual identity — surfaces that are touched manually and drift
    silently.
  - Hero images encode IDENTITY (architecture-first, read-only,
    audit-chained, zero destructive ops), not METRICS.

### Verified

- All 22 test files pass on fresh clone
- `python3 -c 'from dfir_mcp import list_tools; print(len(list_tools()))'`
  returns 60
- `bash examples/sift-adapter-demo.sh` exits 0
- `bash scripts/install.sh` (dry-run mode) reports 60 / 35 / 25
- `grep -nE "20/20|exposes 35|exactly 35"` returns no stale hits
  outside historic CHANGELOG entries
(docs(qa): document v0.5.1 QA hardening pass in CHANGELOG, refresh README test/package counts)

## [v0.5.0] — 2026-05-02 — External tool adapters

### Added

The MCP server gained 25 typed, read-only adapters for external forensic tools.

- **`dfir_mcp/sift_adapters/`** — new subpackage containing wrappers around:
  - **Volatility 3 v2.27** (12 plugins) — windows.{pslist, pstree, psscan,
    cmdline, netscan, malfind, dlllist, svcscan, registry.printkey} +
    linux.{pslist, bash} + mac.bash
  - **Eric Zimmerman tools (8 wrappers)** — MFTECmd (parse + timestomp
    detection), EvtxECmd (parse + EID filter), PECmd (parse + run
    history), RECmd (ASEP batch + query-key), AmcacheParser
  - **YARA (2 wrappers)** — single-file + recursive directory scan
  - **Plaso (2 wrappers)** — log2timeline + psort

- **`dfir_mcp/sift_adapters/_common.py`** — shared safety primitives:
  - `safe_evidence_input()` re-uses parent package's `_safe_resolve` for
    path-traversal blocking
  - `run_tool()` enforces subprocess timeout + captures stderr tail +
    SHA-256 hashes every output file
  - `_which()` resolves binaries via env-var override (`DFIR_VOLATILITY3_BIN`
    etc.) → PATH lookup → `SiftToolNotFoundError`
  - All errors are typed (`SiftToolFailedError`, `SiftToolNotFoundError`)
    so the agent loop can fall back to native pure-Python implementations

- **`tests/test_sift_adapters.py`** — new test file verifying:
  - All 25 adapters register via `@tool` decorator
  - No collision with native tool names
  - Every adapter has a well-formed JSON Schema
  - Both native tools and external adapters reject path traversal
  - Null bytes are blocked
  - Missing-binary error path is clean and actionable
  - Total tool count is exactly 60 (35 native + 25 external adapters)

### Architectural invariants preserved

- **Read-only boundary intact.** Adapters subprocess into binaries but
  do NOT expose `execute_shell`, `write_file`, or any path that would
  let an LLM jailbreak escape the read-only contract.
- **Shared EVIDENCE_ROOT sandbox.** External adapters use the same
  `_safe_resolve()` as native tools. The agent cannot reach `/etc`,
  `~/`, or anywhere outside `DFIR_EVIDENCE_ROOT` regardless of layer.
- **Audit chain compatible.** Every adapter returns SHA-256 of its
  input file in `metadata.{tool}_sha256` and SHA-256 of every output
  artifact in `metadata.csv_sha256` / `output_files`. dfir_audit can
  chain these into the case ledger without modification.
- **Graceful degradation.** Adapters fail loudly with
  `SiftToolNotFoundError` listing the env-var override when binaries
  aren't on PATH. The agent loop is expected to catch this and fall
  back to the native pure-Python implementation (e.g.
  `extract_mft_timeline` if `sift_mftecmd_parse` is unavailable).

### Updated

- **README.md** — the badge listed 35 native tools and 25 external adapters.
  A new section explained how the adapters fit into the MCP server.
  The banner counts changed from
  `35/20/20/0` to `60/22/22/0`.
- **`tests/test_mcp_surface.py`** — exact-set assertion expanded to
  include 25 new adapter names.
- **`tests/test_mcp_bypass.py`** — POSITIVE surface set expanded; the
  NEGATIVE surface (forbidden function names) is unchanged because
  no destructive primitive was added.
- **`tests/test_live_mcp.py`** — wire-surface expectation updated.

### Verified

- All 22 test files pass (20 native + 2 new adapter tests).
- `python3 -c "from dfir_mcp import list_tools; print(len(list_tools()))"`
  returns 60.
- No new destructive primitives. NEGATIVE surface (`execute_shell`,
  `write_file`, `mount`, etc.) remains unbreached.
- The demo used only native tools and completed in under 700 ms on a fresh
  clone without external binaries.

## [Playbook v3.1] — 2026-05-01 — Yamato Security external references

> **Note on naming.** "v3.1" is a CHANGELOG-only patch label for tracking purposes. There is **no separate `senior-analyst-v3.1.yaml` file** — the changes below were applied directly to `senior-analyst-v3.yaml`, updating the shipping `senior-analyst-v3.yaml` in place. The shipping artifact is and remains `senior-analyst-v3.yaml`.

### Added (external citations only — NO code or rules imported)

- `related_tools_for_inspiration` (NEW reference category):
  - **Hayabusa** (Yamato Security, Tokyo) — Sigma-based fast EVTX
    timeline generator. Cited as third-party tool we credit as
    inspiration; we did NOT import, bundle, fork, or wrap any of its
    code or rules. Reinforces our case for treating detection corpus
    as a first-class artifact.
  - **EnableWindowsLogSettings** (Yamato Security, Tokyo) — audit
    policy baseline yielding ~75% Sigma rule coverage on Windows
    hosts. Cited as external field calibration reference for ADS
    `technical_context` sections targeting EVTX channels.

- `vendor_research`:
  - **Zach Mathis** (Yamato Security founder, Tokyo) added with
    explicit external-community attribution: "external community
    reference (not a contributor to this project)" and "Agentic-DFIR
    is independently developed and has no affiliation with Yamato
    Security." Recognized as a voice in Tokyo / Japanese DFIR
    community on Windows event log analysis at scale.

### Why these citations matter

Tokyo-based DFIR community awareness is a credibility signal for
readers familiar with the Japanese security ecosystem. Yamato
Security ships some of the most production-grade open-source EVTX
tooling available. Crediting them as inspiration (without conflating
ownership) is the correct way to acknowledge prior art.

### What we explicitly do NOT do

- We do NOT import any Hayabusa Rust code
- We do NOT bundle the hayabusa-rules Sigma corpus
- We do NOT claim Yamato Security membership or partnership
- We do NOT use the Yamato logo, branding, or naming patterns

The architectural-first guarantees of Agentic-DFIR are independent of
any third-party detection tool we cite as inspiration.

### Verified

- 20/20 tests still passing
- Demo run still completes in ~685ms
- Total references: 42 (was 39 in v3.0)
- 2 entries in new `related_tools_for_inspiration` category
- 10 entries in `vendor_research` (was 9, +1: Zach Mathis)

## [Playbook v3] — 2026-05-01 — Industrialization release (data scaffold)

### Scope of this release

> **Honest framing.** v3 adds **data scaffolds** for four mature-SOC frameworks
> on top of v2's runtime methodology. The frameworks are **encoded as
> structured YAML** (so they're inspectable, forkable, and citable), but
> their **runtime activation** in `dfir_agent` / `dfir_corr` is a
> deferred work item tracked in issue #44. v2's 10-phase sequence,
> next_call_decisions, contradiction_triggers, and stop_conditions
> remain the runtime path in v3. Anyone reading the v3 yaml will find
> `ads_template`, `magma_ucf`, `hunt_cycle`, and `hunting_maturity_model`
> as data; anyone reading `dfir_agent/__init__.py` will find that those
> keys are not yet referenced from the iteration controller. This was
> deliberate — see "Why deferred" below.

### Added

- **`dfir_playbook/senior-analyst-v3.yaml`** (the default playbook) —
  industrialization release. Builds on v2's 10-phase Mandiant + Bianco
  + Diamond methodology by adding four framework blocks that mature
  SOCs use to ship detection at scale:

  1. **Palantir ADS Framework** — encoded as `ads_template` data
     structure. Every detection is *intended* to carry a 9-section
     documentation contract (goal, categorization, strategy abstract,
     technical context, blind spots, false positives, validation,
     priority, response). Lint mode field present (`permissive` →
     `warn` → `strict`); the lint pass itself is deferred.

  2. **MaGMa Use Case Framework** (FI-ISAC NL, Rob van Os) — encoded
     as `magma_ucf` data structure. Three-tier traceability:
       L1 business drivers (4 entries): protect data integrity,
                                         detect ransomware before recovery
                                         denial, etc.
       L2 attack patterns (8 entries, MITRE-mapped): AP-001 .. AP-008
       L3 detection coverage: MCP function mapping per L2.
     CMMI 5-level maturity scale documented; the v3 yaml self-declares
     L3 Defined as the current state. Runtime CMMI scoring is deferred.

  3. **TaHiTI threat hunt cycle** (Rob van Os et al.) — encoded as
     `hunt_cycle` data structure with H1 Initiate → H2 Hunt →
     H3 Finalize phases and a designed trigger condition
     (`confidence < 0.6 AND iter >= 8`). Runtime entry into hunt mode
     from the agent loop is deferred (issue #44).

  4. **Bianco Hunting Maturity Model (HMM 0–4)** — encoded as
     `hunting_maturity_model` data structure. Levels 0–4 documented
     with what each implies. v3 yaml self-declares HMM3 Innovative
     (analyst-formed hypotheses) as the target. Per-run self-classification
     by the agent is deferred.

### Why deferred

Activating these frameworks at runtime would shift the baseline measured
by `scripts/eval/demo.py` (more findings → either spurious
"improvement" or new false positives that read as regressions). The
release ships with a stable, reproducible baseline.
All four runtime activations land together with a single
re-baseline. Tracked at issue #44.

### Reference corpus expansion

- 42 published references (was 25 in v2 — +17 net: +15 industrialization frameworks + 2 inspiration tools + 2 vendor research; v2's primary_methodology consolidated 8 → 6):
  - **industrialization_frameworks_v3** (15 NEW) — Palantir ADS, MaGMa,
    TaHiTI, SOC-CMM, MITRE 11 Strategies, awesome-soc (cyb3rxp),
    awesome-incident-response (meirwah), awesome-threat-detection
    (0x4D31), ThreatHunter-Playbook (OTRF), Florian Roth Detection
    Engineering Cheat Sheet, *Crafting the InfoSec Playbook* (Bollinger
    et al.), Atomic Red Team, Sigma schema
  - primary_methodology (6 carried)
  - case_studies_2025 (4 carried)
  - vendor_research (9, +1 — Roberto Rodriguez OTRF)
  - standards (5 carried)

### Backward compatibility

- v2 and v1 retained. v3 is the new default.
- All architectural guarantees preserved (read-only MCP boundary, audit
  chain, contradiction enforcement, path safety).
- 35 MCP functions unchanged. v3 changes the methodology *around* the
  surface, not the surface itself.

### Wiki

- `dfir-playbook` page updated to feature v3 as default.
- Roadmap updated with Playbook v3 entry in Done section.

## [Playbook v2] — 2026-04-30 — Senior-analyst methodology

### Added

- **`dfir_playbook/senior-analyst-v2.yaml`** (the methodology-baseline playbook) —
  comprehensive senior-analyst playbook synthesizing Mandiant M-Trends
  2026 + Targeted Attack Lifecycle, the PICERL incident response cycle, Lockheed Cyber Kill
  Chain, David Bianco's Pyramid of Pain + Hunting Maturity Model,
  Diamond Model, MITRE ATT&CK v16, F3EAD framework, NIST SP 800-61/86/150,
  The DFIR Report 2024-2026 case studies (BlackSuit, Akira, Fog, Lynx,
  BlueSky), CISA #StopRansomware advisories, and field practice from
  Sean Metcalf, Sarah Edwards, Patrick Wardle, Hal Pomeranz, Eric
  Zimmerman, Andrew Case, Florian Roth, JPCERT/CC.

  v2 covers 10 case classes (was 3 in v1):
    - insider_threat_unauthorized_access
    - remote_hands_ip_kvm
    - living_off_the_land_execution
    - ransomware_response_recovery_denial      (M-Trends 2026 #1 trend)
    - identity_centric_intrusion
    - vishing_initial_access                   (M-Trends 2026 #2 vector)
    - exploit_initial_access                   (M-Trends 2026 #1 vector)
    - third_party_compromise                   (DBIR 2025 - 30%)
    - cloud_hybrid_lateral_movement
    - division_of_labour_handoff               (M-Trends 2026 - 22sec)

  Includes a `posture` block encoding M-Trends 2026 priors (14-day
  median dwell time, 22-second hand-off, 32%/11%/10% initial access
  vector probabilities), 25 `next_call_decisions` rules, 7
  `contradiction_triggers` (timestomp-predates-alert,
  vpn-kvm-overlap-violation, process-in-memory-no-evtx-creation,
  admin-privilege-no-escalation-path, ssh-auth-no-keys-no-password,
  launchd-user-writable-runatload, ransomware-without-recovery-denial),
  and 5 `stop_conditions` including the architecturally important
  `declare_complex_case_request_human` for hypothesis-revision-count >=5.

  v2 is the recommended default. v1 is kept for backward compatibility
  and short-form demos.

### Changed

- **`dfir_playbook/README.md`** — comprehensive rewrite documenting
  v2 methodology lineage, phase sequence, schema, and the six
  senior-analyst principles encoded in `operator_notes`.

### Wiki

- `dfir-playbook.md` page rewritten to reflect v2 as default, with
  full methodology citations and the case-class table.
  *(Later corrected in QA round 5/6 — v3 became default with the
  Playbook v3 release; v2 retained as methodology baseline. The wording
  here is preserved as a historical record of how the wiki looked at
  the v0.4.2 ship date.)*

## [v0.4.2] — 2026-04-30 — Senior-analyst playbook v2

### Added

- **`dfir_playbook/senior-analyst-v2.yaml`** — comprehensive playbook
  synthesizing frontline DFIR methodology (the methodology-baseline playbook, 7
  contradiction triggers, 25 grounded references). Sources:
  Mandiant M-Trends 2026, Targeted Attack Lifecycle, the PICERL incident response cycle,
  Cyber Kill Chain, MITRE ATT&CK v16, David Bianco's Pyramid of
  Pain & Hunting Maturity Model, Diamond Model, F3EAD; The DFIR
  Report 2024-2026 case studies (BlackSuit, Akira AA24-109A,
  Fog, Lynx, BlueSky); field practice from Sean Metcalf, Sarah
  Edwards, Patrick Wardle, Hal Pomeranz, Eric Zimmerman, Andrew
  Case, Florian Roth, JPCERT/CC.

  v2 covers 10 case classes vs v1's 3: adds ransomware-recovery-
  denial (M-Trends 2026 #1 trend), vishing (11% initial vector),
  exploit (32% initial vector), third-party compromise (DBIR 2025
  30%), cloud hybrid pivot, identity-centric intrusion, division-
  of-labour 22-second handoff.

  v2 is the recommended playbook for any new case in 2026; v1 is
  retained as a compact reference.

### Changed

- `dfir_playbook/README.md` — documents both v1 and v2, links to
  full methodology lineage.

### Notes

- `dfir-agent` deterministic mode still routes through hardcoded
  Python phases (Phase 1 design). Phase 2 will auto-map v2 YAML
  sequence into the agent loop. v2 today serves as the canonical
  *specification* of senior-analyst behavior.

## [v0.4.1] — 2026-04-30 — Audit chain race fix + path safety hardening

### Fixed (HIGH severity — discovered by post-v0.4 1000+-call QA pass)

- **`AuditLogger.log()` race condition**: concurrent callers could read
  the same `_prev_hash`, compute different `entry_hash`es, and append
  both — chain validation then failed because the second entry's
  `prev_hash` no longer matched its file-position predecessor's
  `entry_hash`. This breaks the architectural guarantee that the audit
  chain is tamper-evident under any access pattern.

  Fix: per-instance `threading.Lock()` around the prev_hash read /
  entry_hash compute / file append / prev_hash update critical section.
  Verified by `test_concurrent_writes_preserve_chain` (50 threads ×
  20 calls = 1000-entry chain still validates).

- **`_safe_resolve()` graceful errors**: passing `None`, an int, a list,
  or a 2000-char path raised unwrapped exceptions (`AttributeError`,
  `OSError [Errno 36] File name too long`) instead of the architectural
  `PathTraversalAttempt`. Fix: wrap `Path.resolve()` in try/except,
  re-raise as `PathTraversalAttempt`. New 1024-char path-length cap.

### Added

- `tests/test_concurrency_and_edge_cases.py` (3 tests):
  - `test_concurrent_writes_preserve_chain`
  - `test_safe_resolve_rejects_too_long_paths`
  - `test_safe_resolve_rejects_non_string_inputs`

  Test count: 17 → **20**.

## [0.4.0] — 2026-04-30

### Added — v0.4 Linux + macOS expansion (4 new functions, 31 → 35)

The original 31-function surface was Windows-heavy. v0.4 adds typed
functions for the most-asked-for Linux and macOS artifacts:

- `parse_auditd_log` — Linux kernel-level syscall audit (`/var/log/audit/audit.log`).
  Filters by syscall, key, executable, time window. Reference:
  Red Hat RHEL Security Guide ch.7, FOR577.

- `parse_systemd_journal` — Unified system log
  (`journalctl -o json --no-pager > journal.ndjson`). Filter by unit,
  priority, message. Reference: systemd.journal-fields(7),
  freedesktop.org Journal Export Format.

- `parse_bash_history` — bash/zsh history with attacker-pattern
  detection (15 named patterns, each mapped to a MITRE technique).
  Detects encoded payloads, reverse shells, SSH key insertion,
  history clearing, SUID escalation, kernel-module load.
  Reference: FOR577, MITRE ATT&CK T1059.004 / T1070.003 /
  T1098.004 / T1105.

- `parse_launchd_plist` — macOS LaunchAgent / LaunchDaemon plist
  parser with persistence-indicator scoring. Flags `RunAtLoad=true`
  in user-writable paths, executables in `/tmp/`, aggressive
  KeepAlive. Reference: Apple Developer Daemons & Services
  Programming Guide, Patrick Wardle "The Art of Mac Malware",
  MITRE ATT&CK T1543.001 / T1543.004.

### Added — wiki MCP function catalog

New wiki page [MCP-function-catalog](https://github.com/Juwon1405/agentic-dfir/wiki/MCP-function-catalog)
enumerates all 35 functions with: primary OS / artifact, MITRE
mapping, and published reference (course / paper / vendor doc /
open-source tool) so reviewers can audit where the detection logic
comes from.

### Added — Platform support matrix in README

The README's Platform support section now has explicit matrices for:
- Supported analysis targets (Windows / macOS / Linux versions)
- 35 functions grouped by primary platform
- MITRE ATT&CK 11 / 12 tactic coverage with per-tactic function list

### Verification

- 17 / 17 tests pass on a clean clone (test set unchanged; the count
  refers to assertion *count*, not function count)
- Each new function call validated against synthetic samples in
  `examples/sample-evidence/linux/` and `examples/sample-evidence/macos/`
- `parse_bash_history` matches 3 attacker patterns in a 5-line
  sample (T1098.004, T1105, T1070.003)
- `parse_launchd_plist` flags 2 indicators (T1574, T1543) in a
  RunAtLoad=true / `/tmp/` path / KeepAlive=true sample
- 1000-attempt fuzz test against the 35-function surface still
  blocks 100% of unregistered destructive calls

## [0.2.0] — 2026-04-20 (Breadth Expansion)

### Added — new MCP functions in the 0.2 expansion

Live on the 31-tool surface as of v0.3 (post-rebrand):

- `analyze_event_logs`: Windows event log analysis with event_id + time window filters (successor to the original `parse_evtx` scaffolding)
- `parse_knowledgec`: macOS KnowledgeC.db SQLite reader with Cocoa-epoch → ISO 8601 decoding (real SQLite connection, not a stub)
- `parse_fsevents`: macOS FSEvents CSV reader with flag substring filter
- `parse_unified_log`: macOS UnifiedLog (`log show --style csv`) reader with subsystem + process filters
- `correlate_timeline`: cross-source timeline join with time-proximity windowing

Scaffolded but not on the live surface (Phase 2):
- `volatility_summary`, `duckdb_timeline_correlate`, `match_sigma_rules`, `parse_evtx` (raw EVTX) —
  tests under `tests/_pending/`, will land when the corresponding
  parsers ship in Phase 2

### Added — Live mode infrastructure
- `dfir_mcp.server`: **JSON-RPC 2.0 MCP stdio server** — launchable from Claude Code via `claude mcp add agentic-dfir python3 -m dfir_mcp.server`. The server exposes exactly the 13 registered tools and refuses anything else (verified by two adversarial tests in `test_extended_mcp.py`).

### Added — Evidence fixtures
- `examples/sample-evidence/logs/security_sample.evtx.csv` (6 events: 4624 logon, 4688 process create, 4698 scheduled task, 4663 file access)
- `examples/sample-evidence/macos/KnowledgeC.db` (real SQLite, 5 app-usage + Safari-history rows in ZOBJECT)
- `examples/sample-evidence/macos/fsevents_sample.csv` (4 events including LaunchAgent creation)
- `examples/sample-evidence/macos/unified_log_sample.csv` (4 entries including Gatekeeper disable)
- `examples/sample-evidence/memory/memdump.raw.info.json` (Volatility pslist + netscan aggregated)

### Added — Tests
- `tests/test_extended_mcp.py`: 8 new tests covering all 6 new functions + stdio server initialize + stdio server destructive-call refusal

### Test suite now totals 24 tests, all passing:
- audit_chain (3) + mcp_surface (3) + mcp_bypass (6) + agent_self_correction (1) + sigma_matcher (3) + extended_mcp (8)

### Roadmap updated
- All previous Windows / memory / macOS / DuckDB / live-mode items moved from Roadmap to Implemented
- Remaining roadmap focuses on native binary parsers (drop CSV sidecar dependencies) and 2nd-dataset measured accuracy runs


### Added
- Real implementations for `extract_mft_timeline`, `parse_prefetch`,
  `list_scheduled_tasks`, and `correlate_events`. No more scaffolds.
- `dfir-audit` CLI with `verify`, `lookup`, `trace`, `summary`
  subcommands. Enables the "3 clicks from finding to raw evidence"
  claim to be executed, not just asserted.
- `scripts/eval/demo.py` — deterministic accuracy measurement
  producing the numbers committed to `docs/accuracy-report.md`.
- `tests/test_mcp_bypass.py` — six adversarial bypass scenarios
  (unregistered function, ../ traversal, absolute-path escape, NUL
  truncation, surface drift, write attempt).
- `_safe_resolve` hardened against absolute-path escape, symlink
  chains, and NUL-byte truncation.
- `--max-iterations` enforcement in the agent controller with
  forced-exit closeout report.
- `examples/case-studies/case-01-ipkvm-insider/` walkthrough for
  reviewers.
- `.github/workflows/ci.yml` — CI across Python 3.10–3.12.
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`.
- Agent audit entries now carry `finding_ids`, which is what
  `dfir-audit trace <finding_id>` relies on.

### Changed
- `docs/accuracy-report.md` rewritten to show REAL measured numbers
  (recall=1.0, FP rate=0.0, hallucination count=0 on sample case)
  instead of TBD placeholders.

## [0.1.0] — 2026-04-20

Initial MVP. See `git log` for the bootstrap commit history.
