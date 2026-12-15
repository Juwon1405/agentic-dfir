# FAQ

Short answers to the questions that come up first about Agentic-DFIR: what it is, how it relates to Claude and to adjacent DFIR tooling, what the architecture does and does not guarantee, and where to read further. Each answer links to the page that covers the topic in depth.

## Project basics

### What is Agentic-DFIR, in one sentence?
Agentic-DFIR uses read-only tools to examine collected artifacts and lets a second model check the proposed findings.

### How do I start with my own evidence?
Run `python3 analyze.py --evidence /path/to/evidence --case-id CASE-001 --preflight` to check the directory locally. See [Quick start](./QUICKSTART.md) before sharing case data with the API.

### What does the name mean?
It is literal: *agentic* — an autonomous, iterative, auditable loop rather than a wrapper around an LLM — plus *DFIR*, digital forensics and incident response. Nothing in the name needs decoding. See [About the name](./about-the-name.md) for the four-phase plan.

### Is this a fork of something?
No. Original work, MIT licensed. The MCP protocol is from Anthropic, and Claude is the LLM used in live mode, but the architecture and code are independent.

### Is this a personal project?
Yes. See the [author information](../README.md#author) and the [contribution guide](../CONTRIBUTING.md).

### Was AI used in the development?
Yes, openly. The "Development approach" section of the [Overview](./overview.md) discloses Claude as a coding collaborator. Architectural decisions, threat coverage taxonomy, MITRE mapping, and final review are human-driven; implementation, synthetic evidence generation, test scaffolding, and documentation drafting were AI-accelerated. Every commit is reviewed before it lands.

## Technical

### Is the MCP surface really fixed in size?
Yes. `tests/test_mcp_surface.py` asserts the exact positive set, and `tests/test_mcp_bypass.py` asserts it again together with a negative set. The tests fail when a registered name appears or disappears without a matching update to the expected list.

### Does Agentic-DFIR work without the Claude API?
Yes. Preflight runs locally without a key. The deterministic demo path (`bash examples/demo-run.sh`) runs end-to-end with no API key, and `python3 -m dfir_agent --case test --out /tmp/out --mode live --dry-run` exercises the real MCP stdio plumbing with a scripted mock model. Live mode (real Claude model + MCP stdio) is available but optional. See [Live mode](./live-mode.md).

### How big is the audit log?
One JSONL line per MCP call, roughly 570 bytes each: the committed reference run [`examples/out/ref-01/audit.jsonl`](../examples/out/ref-01/audit.jsonl) holds 3 entries in 1,704 bytes. A run that makes a few dozen calls therefore produces an audit log in the tens of kilobytes. The chain is verified at the end of every deterministic run; tampered logs are detected.

### Why DuckDB and not SQLite?
DuckDB handles columnar joins on millions of rows orders of magnitude faster than SQLite, which matters for MFT-scale timeline correlation. SQLite is fine for the audit log; DuckDB is right for `dfir-corr`. See [Architecture — Why DuckDB](./architecture.md#why-duckdb).

### Which Linux distributions can I use?
Use a Linux analysis workstation. The installer supports Ubuntu 22.04 and includes package manager steps for RHEL, Rocky Linux, AlmaLinux 8+ and Fedora. The native Python parsers run without the optional external tools. macOS and Windows are **not** supported as the host (the Plaso / libyal toolchain doesn't build cleanly on them). This is about *where the agent runs* — macOS and Windows **evidence** are fully supported as analysis targets (dedicated artifact parsers; self-evaluation case-03 is itself a macOS investigation). See [Platform support](./platform-support.md).

### Why Python and not Rust / Go?
Three reasons:
1. The MCP ecosystem is Python-first
2. DFIR tooling (Volatility, Plaso, etc.) is Python
3. The bottleneck is LLM API latency, not Python execution time

If a specific function needed to be rewritten in a faster language (e.g. an MFT parser doing 10M rows), it would still be exposed via the same MCP schema. The MCP surface is what the agent sees; the implementation is opaque.

## Safety & guarantees

### Can the agent damage evidence?
The MCP tools expose no general file writer. Mount the evidence read-only
and keep derived files and results separate. The operator controls those
mounts. See [Threat model](./threat-model.md).

### Can the agent make stuff up?

Yes. A model can quote a real event and draw the wrong conclusion. For
`--evidence` investigations the controller checks citations against tool
output. Invalid primary citations leave a claim unsupported. With `--self-review`, the analysis model also starts a fresh session to look for counterevidence.
A second model can check the claim independently. Verify the original records yourself.

### What if the LLM ignores the system prompt?

The model can only request tools registered on the MCP server. Malicious
content in the evidence can still influence which tools it chooses and
which facts it reports. Read the [tool boundary guide](./architecture-first-vs-prompt-first.md).

### What's NOT in scope for safety?

Live investigation sends case data to Anthropic. Choose local preflight
only if sharing is prohibited. Restrict access to the evidence and results
and set resource limits on your workstation. See the
[threat model](./threat-model.md#out-of-scope-be-honest).

## Comparison with adjacent tools

### Can I analyze an existing collection?

Yes. Prepare a directory of collected artifacts and run
`python3 analyze.py --evidence DIR --preflight`. Check the inventory
before selecting live analysis. No particular collector is required.

### How is this different from KAPE?
KAPE is similar — collection / triage. Same compositional answer.

### How is this different from a fine-tuned LLM?
This project doesn't fine-tune anything. The LLM is generic; the value comes from the architecture (MCP surface + correlation engine + audit chain + playbook). A fine-tuned LLM could replace the generic one, but it would still need this scaffolding to be safe and auditable.

### How is this different from "just give the LLM bash"?
The "just give the LLM bash" approach is exactly what `dfir-mcp` is designed to *not* be. See [Architecture-first vs prompt-first](./architecture-first-vs-prompt-first.md) and, for the full layer map against adjacent tools, [Comparison](./comparison.md).

## See also

- [Overview](./overview.md) — what the project is, why it exists, what it guarantees
- [Architecture](./architecture.md)
- [Threat model](./threat-model.md)
- [Glossary](./glossary.md)
- [Troubleshooting](./troubleshooting.md)
- [Documentation index](./README.md)
