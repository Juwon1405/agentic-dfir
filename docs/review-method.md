# How to evaluate self-review

Self-review runs only with `--self-review`. The tables below describe a run
that used it.

An event in a client log says a session ended. Log rotation might have closed
the record while the actual connection continued. A broker event for the same
session and time can distinguish those explanations. A second copy of the
client log cannot.

## What changes the decision

| Observation | Expected result when the reviewer supports the claim |
|---|---|
| A second source records termination and the challenge rules out rotation | Corroborated if the reviewer also supplies qualifying evidence |
| The broker still shows the session during rotation | Disputed |
| The second file has the same bytes under a different name | Insufficient |
| A quoted field is absent from the fresh response | Insufficient |
| Only partial results or missing file digests support the claim | Insufficient |
| No usable calls in the challenge session | Incomplete run |

The controller checks observations in structured records. It rejects
envelope labels, line hashes and source metadata as substitutes for an
observed value. It cannot decide whether a real observation is relevant,
whether two exports share an upstream source, or whether a proposed
alternative is the strongest explanation.

## Reproduce the checks

Use the [development setup](./QUICKSTART.md) and install pytest. All inputs
are synthetic. The integration cases use the real MCP server with scripted
model responses. They need no API key.

```bash
python3 -m pytest -q tests/test_investigation_review.py tests/test_challenge_gates.py \
  tests/test_run_verification.py tests/test_agent_trace.py
```

Track contradictions, unresolved tests and additional cited sources
separately. The [offline verifier](./run-verification.md) reports how many
claims gained a citation to different file content. That count cannot
measure accuracy. For model evaluation, repeat the same prepared cases with
fixed budgets and independent answer keys. Compare unsupported claims, false
positives, missed events and model usage for each run.

## Design references

- [Mulder](https://github.com/calebevans/mulder) separates alternative explanations from initial analysis. Agentic-DFIR starts a new MCP process and records a test for each eligible claim.
- [TRUDI](https://github.com/nebulae/trudi) considers competing hypotheses before collection and checks claims again before reporting. The playbook asks the analyst to start with a discriminating observation. The controller enforces the later evidence checks.
- [AgentDFIR](https://github.com/efij/AgentDFIR) distinguishes an agent's claims from observed activity. The [trace reader](./agent-traces.md) reports requests, results and errors without replaying them.
- [SIR-Bench](https://arxiv.org/abs/2604.12040) motivates measuring the discovery of evidence separately from a final verdict. A file digest is a limited measure of novelty.
- [Foundations for Investigations of Agentic AI Systems](https://arxiv.org/abs/2604.05589) examines reconstruction from multiple traces. A paired response alone cannot establish an effect on a host.
- [Prompt Injection Through Forensic Evidence](https://arxiv.org/abs/2610.29747) examines instructions embedded in evidence. The controller withholds selected instruction-like results before forwarding them to the model. Inspect `withheld_calls` in the summary and the `withheld` flag in each call log. This English pattern check can miss instructions and flag benign text. Examine the original source offline.
