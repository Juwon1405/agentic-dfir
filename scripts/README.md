# Scripts

For a prepared collection, start with the
[investigation guide](../docs/investigations.md). The repository scripts
support setup, checks, sample scoring and artwork generation.

## Local checks

- `python3 -m scripts.eval.demo` scores a scripted regression case.
- `python3 scripts/healthcheck.py` checks packages, tool registration,
  the sample layout and local preflight. It also checks that live analysis
  stops without credentials. The companion adapter is optional.

## Installation

For a fixed source version, install the [Python packages](../docs/QUICKSTART.md).
The [full Linux installer](../docs/operator-guide.md#optional-full-linux-installer)
can update the checkout, install tools and change shell aliases. Review
`bash scripts/install.sh --help` before running it.

To check which external programs are available, run
`python3 scripts/check_sift_tools.py`. Add `--json` for machine-readable
results. Install only the tools your investigation needs.

## Evaluation suite

- **`eval/`** — `self.py` / `external.py` (live measurement on the bundled and
  public datasets), `download.py` (dataset fetcher), `score.py`,
  `validate_ground_truth.py` (the CI / pre-commit gate for `truth.json`) and the
  lower-level `demo.py`. The primary user-facing runner is the repo-root
  `analyze.py`. See `scripts/eval/README.md`.

## Assets

Run `python3 scripts/regenerate_hero.py` with Pillow installed to render
`agentic-dfir-hero.png`, `agentic-dfir-thumbnail.png` and `docs/banner.png`.
The layouts share the synthetic illustration in `scripts/evidence-layers.png`.
For matching typography, use Avenir Next on macOS. Other systems use a fallback.
The application has no dependency on these assets or Pillow.

## Documentation images

Run from the project root with Pillow installed. Use Menlo and Helvetica
on macOS or DejaVu Sans and DejaVu Sans Mono on Linux.

- `python3 scripts/regenerate_doc_images.py --screenshots-only` renders the
  [illustrated case](../docs/case-pth-timestomp.md) in `docs/screenshots/`.
  The examples use fictional observations and never read case files.
- `python3 scripts/regenerate_doc_images.py --diagrams-only` exports
  [architecture](../docs/dfir-architecture.drawio) and
  [review decisions](../docs/review-decisions.drawio) to PNG. Install
  draw.io Desktop and put `drawio` or `draw.io` on PATH, or use the default
  macOS installation. Both renders must pass PNG checks before replacement.

Omit both options to regenerate both sets. Review the rendered files before
publishing.

## MCP reference

After updating a tool declaration, run
`python3 scripts/generate_mcp_reference.py`. Use
`python3 scripts/generate_mcp_reference.py --check` to check the
[reference](../docs/mcp-reference.md) without modifying it.
