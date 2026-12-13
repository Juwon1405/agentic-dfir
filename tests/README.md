# Tests

The suite covers the investigation workflow and the underlying tools.

- `tests/` covers the agent, tool registry, parsers, audit logs and evaluation scripts.
- `dfir_corr/tests/` checks cross-artifact correlation.

Install the runtime requirements and local packages as described in the
[quick start](../docs/QUICKSTART.md). From the repository root, run the
following offline checks.

```bash
python3 -m pip install pytest "jsonschema>=4.18"
python3 scripts/generate_mcp_reference.py --check
python3 -m pytest tests/ dfir_corr/tests/ -q
```

The [CI workflow](../.github/workflows/ci.yml) also runs the standalone
scripts and the bundled demo. The MCP tests launch local stdio processes.
The adapter tests use synthetic program output to check dispatch and parsing
without running the external binaries. The model tests use scripted responses.

## Categories

| File | Covers |
|---|---|
| `test_investigation_cli.py` | Local evidence checks, output boundaries and explicit mode selection |
| `test_investigation_review.py` | Separate MCP sessions for analysis, challenge and review with synthetic records |
| `test_challenge_gates.py` | Citation quality, source diversity and embedded instructions |
| `test_run_verification.py` | Manifest, audit and cross-file consistency checks |
| `test_agent_trace.py` | Offline transcript reconstruction and ambiguous tool results |
| `test_parse_jsonl_events.py` | Bounded JSON Lines parsing and line references |
| `test_mcp_inventory.py` | Tool schemas, handler defaults, SDK discovery and native dispatch |
| `test_mcp_protocol.py` | Transport errors, schema isolation and invalid values |
| `test_sift_dispatch.py` | Missing binary and simulated results for each adapter |
| `test_mcp_surface.py` | dfir_mcp registry shape and tool signatures |
| `test_audit_chain.py` | Audit log writes and chain verification |
| `test_concurrency_and_edge_cases.py` | Concurrent calls and malformed input |
| `test_parse_linux_dfir.py` | Linux parsers (auditd, bash_history, journald) on the realistic tree |
| `test_parse_registry_hive.py` | Windows registry hive parsing |
| `test_evtxecmd_oom.py` | EvtxECmd adapter OOM-safe truncation |
| `test_sift_adapters.py` | External analysis tool adapters |
| `test_sigma_matcher.py` | `match_sigma_rules` against the real `dfir_sigma/` pack and a synthetic event log |
| `test_v05_supply_chain.py` | v0.5 supply-chain detection |
| `test_v06_macos_linux.py` | v0.6 macOS/Linux coverage |
| `test_qa_pass_regressions.py` | regressions caught during the QA rounds |
| `test_mcp_bypass.py` | direct vs MCP function-call equivalence; path-traversal, absolute-path and null-byte escapes; exact positive/negative surface set |
| `test_agent_self_correction.py` | dfir_agent self-correction loop |
| `test_live_mcp.py`, `test_live_truncation.py`, `test_live_usage_tracking.py` | live-mode agent loop, truncation, token usage |
| `test_live_findings_extraction.py` | live-mode parsing of the final `REPORT:` block back into `state.findings` |
| `test_download.py` | `scripts/eval/download.py` offline: split-concat, browser headers, `--dry-run`, `--check-urls` (network boundary monkeypatched) |
| `test_eval_layout.py` | the sample layout and `analyze.py` arguments, without calling the API |

## Layout notes

- **`fixtures/`** — static inputs (currently `registry-hives/`) used by the
  parser tests. Not exposed via `__init__.py`; tests load directly.
- **`_pending/`** — quarantined tests staged for future inclusion (extended
  MCP coverage for functions not yet on the surface). Has its own README.

## What about the evidence trees?

Per-case scoring of the cases under
`examples/case-studies/{self-evaluation,external-evaluation}/` is **not**
part of `pytest`. That
lives under `scripts/eval/` (`scripts/eval/score.py`, `scripts/eval/demo.py`) and runs
separately as the `benchmark-integrity` workflow. See
[`scripts/eval/README.md`](../scripts/eval/README.md) and
[`docs/writing-case-studies.md`](../docs/writing-case-studies.md).

## See also

- [Operator guide](../docs/operator-guide.md) — running the tests as part of a real install
- [`dfir_corr/README.md`](../dfir_corr/README.md) — the engine tests in `dfir_corr/tests/`
- [`CONTRIBUTING.md`](../CONTRIBUTING.md) — which tests a PR must keep green
