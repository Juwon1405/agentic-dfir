#!/usr/bin/env python3
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

VERSION = "3.3.0"
REPO = Path(__file__).resolve().parent
CASE_ROOT = REPO / "examples" / "case-studies"
TIERS = ("self-evaluation", "external-evaluation")

DEFAULT_MODEL = "claude-haiku-4-5-20251001"

EXTERNAL_DATASET_BY_CASE = {
    "external-evaluation/case-01": "cfreds",
    "external-evaluation/case-02": "hadi1",
    "external-evaluation/case-03": "m57",
}

NO_KEY_MESSAGE = (
    "Error: ANTHROPIC_API_KEY is not set. Export it first:\n"
    "  export ANTHROPIC_API_KEY='sk-...'"
)


@dataclass
class Case:
    tier: str
    case_id: str
    ref: str
    path: Path
    truth_path: Path
    evidence_root: Path

    @property
    def has_evidence(self) -> bool:
        return self.evidence_root.is_dir() and any(self.evidence_root.iterdir())


def discover_cases(root: Path = CASE_ROOT) -> list[Case]:
    cases: list[Case] = []
    for tier in TIERS:
        tier_dir = root / tier
        if not tier_dir.is_dir():
            continue
        for case_dir in sorted(tier_dir.glob("case-*")):
            if not case_dir.is_dir():
                continue
            cases.append(Case(
                tier=tier,
                case_id=case_dir.name,
                ref=f"{tier}/{case_dir.name}",
                path=case_dir,
                truth_path=case_dir / "truth.json",
                evidence_root=case_dir / "evidence_root",
            ))
    return cases


def get_case(ref: str, root: Path = CASE_ROOT) -> Case:
    ref = ref.strip().strip("/")
    for c in discover_cases(root):
        if c.ref == ref or c.case_id == ref:
            return c
    known = ", ".join(c.ref for c in discover_cases(root))
    raise SystemExit(f"Error: unknown case '{ref}'. Known cases:\n  " +
                     "\n  ".join(known.split(", ")))


def _download_hint(case: Case) -> str:
    short = EXTERNAL_DATASET_BY_CASE.get(case.ref)
    if short:
        return (f"    python3 -m scripts.eval.download {short} "
                f"{case.evidence_root.parent}")
    return f"    (populate {case.evidence_root}/ with the case evidence)"


def _resolve_evidence(case: Case, *, allow_download: bool) -> int:
    if not case.truth_path.is_file():
        print(f"Error: {case.ref} is missing truth.json at {case.truth_path}. "
              f"This is a configuration error.", file=sys.stderr)
        return 2

    if case.has_evidence:
        return 0

    if case.tier == "external-evaluation":
        if allow_download:
            return _run_download(case)
        print(f"Error: {case.ref} has no evidence_root yet (external dataset is "
              f"not bundled).\nDownload it first, or re-run with --download:\n"
              f"{_download_hint(case)}", file=sys.stderr)
        return 3

    print(f"Error: {case.ref} has no evidence_root at "
          f"{case.evidence_root}.\nEvery self-evaluation case ships a "
          f"self-contained evidence_root committed to the repo. If it's "
          f"missing, restore it from git:\n    git checkout -- "
          f"{case.evidence_root.relative_to(REPO)}",
          file=sys.stderr)
    return 3


def _run_download(case: Case) -> int:
    short = EXTERNAL_DATASET_BY_CASE.get(case.ref)
    if not short:
        print(f"Error: no downloader mapping for {case.ref}.", file=sys.stderr)
        return 3
    sys.path.insert(0, str(REPO / "scripts"))
    from eval.download import download as fetch
    print(f"[download] fetching {short} into {case.evidence_root.parent}/ ...")
    print("[download] note: this downloads the RAW disk image only (large — "
          "this can take a while). It does not analyze. After it completes, "
          "adapt the image into an evidence_root, then re-run without "
          "--download:")
    print(f"    python3 -m dfir_collector_adapter --source image "
          f"--input <downloaded image> "
          f"--output {case.evidence_root} --case-id {case.case_id.upper()}")
    print(f"    python3 analyze.py --case {case.ref}")
    try:
        fetch(short, case.evidence_root.parent)
    except Exception as e:
        print(f"Error: download failed for {case.ref}: {e}", file=sys.stderr)
        return 3
    if not case.has_evidence:
        print(f"Error: download completed but {case.evidence_root} is still "
              f"empty; the raw image must be adapted into an evidence_root "
              f"(see the collector adapter --source image).", file=sys.stderr)
        return 3
    return 0


def _timestamp() -> str:
    return _dt.datetime.now().strftime("%Y%m%dT%H%M%S")


def _rotate_out_dirs(case_out_root: Path, keep: int = 10) -> None:
    try:
        if not case_out_root.is_dir():
            return
        runs = sorted(
            (p for p in case_out_root.iterdir()
             if p.is_dir() and p.name.isdigit() is False
             and len(p.name) == 15 and "T" in p.name),
            key=lambda p: p.name,
        )
        for old in runs[:-keep] if len(runs) > keep else []:
            shutil.rmtree(old, ignore_errors=True)
    except OSError:
        return


def _evidence_tree(root: Path, limit: int = 200) -> str:
    if not root.is_dir():
        return "(no evidence files found)"
    files = sorted(p.relative_to(root).as_posix()
                   for p in root.rglob("*") if p.is_file())
    if not files:
        return "(no evidence files found)"
    shown = files[:limit]
    out = "\n".join(f"  - {f}" for f in shown)
    if len(files) > limit:
        out += f"\n  ... and {len(files) - limit} more"
    return out


def _case_brief(case: Case) -> str:
    tree = _evidence_tree(case.evidence_root)
    return (
            "You are investigating a security incident on this host. The "
            "following evidence has been collected and is available to your "
            "tools (paths are relative to the evidence root):\n\n"
            f"{tree}\n\n"
            "Examine this evidence, form and cross-validate hypotheses against "
            "multiple data sources, and report your findings with their MITRE "
            "ATT&CK technique IDs. Report only what the evidence supports.")


def run_case(case: Case, *, model: str, max_iter: int, allow_download: bool) -> int:
    rc = _resolve_evidence(case, allow_download=allow_download)
    if rc != 0:
        return rc

    os.environ["DFIR_EVIDENCE_ROOT"] = str(case.evidence_root)
    for pkg in ("dfir_audit", "dfir_mcp", "dfir_agent", "dfir_corr"):
        p = str(REPO / pkg / "src")
        if p not in sys.path:
            sys.path.insert(0, p)

    print(f"[analyze] case={case.ref} model={model}")

    brief = _case_brief(case)

    def _one_run() -> tuple[Path, int]:
        out_dir = REPO / "out" / case.tier / case.case_id / _timestamp()
        _rotate_out_dirs(out_dir.parent, keep=10)
        out_dir.mkdir(parents=True, exist_ok=True)
        print(f"[analyze] out={out_dir}")
        from dfir_agent import main as agent_main
        rc_run = agent_main([
            "--case", case.ref,
            "--out", str(out_dir),
            "--mode", "live",
            "--model", model,
            "--max-iterations", str(max_iter),
            "--prompt", brief,
        ])
        _normalize_outputs(case, out_dir, model)
        return out_dir, rc_run

    def _findings_count(od: Path):
        try:
            return json.loads((od / "summary.json").read_text()).get("findings_count")
        except (OSError, ValueError, AttributeError):
            return None

    out_dir, rc = _one_run()
    if _findings_count(out_dir) == 0:
        print("[analyze] findings=0 — non-determinism guard: 1 retry")
        out_dir, rc = _one_run()
        print(f"[analyze] retry findings_count={_findings_count(out_dir)}")

    print(f"[analyze] done: {out_dir}")
    return rc


def _normalize_outputs(case: Case, out_dir: Path, model: str) -> None:
    live_summary = out_dir / "live_summary.json"
    findings, usage, iters = [], {}, None
    if live_summary.is_file():
        data = json.loads(live_summary.read_text())
        findings = data.get("findings", [])
        usage = data.get("usage", {})
        iters = data.get("iterations")
        (out_dir / "report.json").write_text(json.dumps(data, indent=2))
    (out_dir / "findings.json").write_text(json.dumps(findings, indent=2))
    (out_dir / "summary.json").write_text(json.dumps({
        "case": case.ref,
        "model": model,
        "agent_version": VERSION,
        "findings_count": len(findings),
        "iterations": iters,
        "usage": usage,
    }, indent=2))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="analyze.py",
        description="Check your evidence locally. Use --live for model analysis.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  python3 analyze.py --evidence ./evidence --preflight\n"
               "  python3 analyze.py --evidence ./evidence --live "
               "--model PRIMARY --review-model REVIEWER\n"
               "  python3 analyze.py --case self-evaluation/case-01\n",
    )
    p.add_argument("--version", action="version", version=f"Agentic-DFIR {VERSION}")
    target = p.add_mutually_exclusive_group()
    target.add_argument("--evidence", metavar="DIR", help="Prepared, read-only evidence directory.")
    target.add_argument("--case", help="Run one sample evaluation (live mode only).")
    target.add_argument("--all-samples", action="store_true",
                        help="Run all available bundled samples using the API.")
    target.add_argument("--list", action="store_true", help="List sample cases offline.")
    p.add_argument("--case-id", help="Short investigation label, e.g. CASE-001.")
    p.add_argument("--out", type=Path, metavar="DIR",
                   help="Parent of new investigation runs (default: out/custom).")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--preflight", action="store_true",
                      help="Inspect inputs offline without writing results (default for --evidence).")
    mode.add_argument("--live", action="store_true",
                      help="Send data to the API for analysis and optional second-model review. Charges may apply.")
    review = p.add_mutually_exclusive_group()
    review.add_argument("--review-model", help="Distinct Anthropic model ID for a fresh review session.")
    review.add_argument("--single-model", action="store_true",
                        help="Run analysis without a second model. No automatic corroboration.")
    p.add_argument("--self-review", action="store_true",
                   help="Also test each cited claim against an alternative explanation in a "
                        "fresh session of the analysis model. One more model pass and its "
                        "cost. Off by default.")
    p.add_argument("--model", default=os.environ.get("DFIR_MODEL", DEFAULT_MODEL),
                   help=f"Anthropic model id (default: {DEFAULT_MODEL}).")
    p.add_argument("--download", action="store_true",
                   help="Fetch the external dataset first if its evidence_root "
                        "is not present.")
    p.add_argument("--max-iterations", type=int, default=25,
                   help="Maximum iterations per pass (1 to 50). Self-review, when on, has its own budget.")
    p.add_argument("--context", metavar="TEXT", help="Optional lead to check against your evidence.")
    return p


def _investigate(args: argparse.Namespace) -> int:
    for package in ("dfir_agent", "dfir_audit", "dfir_mcp", "dfir_corr"):
        sys.path.insert(0, str(REPO / package / "src"))
    from dfir_agent.investigation import investigate
    return investigate(
        evidence=Path(args.evidence), case_id=args.case_id,
        output=args.out or REPO / "out" / "custom",
        context=args.context, live=args.live, model=args.model,
        review_model=args.review_model, single=args.single_model,
        self_review=args.self_review, iterations=args.max_iterations,
    )


def _print_case_list() -> int:
    for c in discover_cases():
        if c.has_evidence:
            evid = "bundled"
        elif c.ref in EXTERNAL_DATASET_BY_CASE:
            evid = "download"
        else:
            evid = "spec-only"
        print(f"  {c.ref:32s} evidence={evid}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 1 <= args.max_iterations <= 50:
        parser.error("--max-iterations must be between 1 and 50")
    if args.download and not args.case:
        parser.error("--download requires a sample --case")
    if args.evidence is not None:
        if not args.evidence.strip():
            parser.error("Specify a nonempty evidence directory")
        return _investigate(args)
    if any((args.preflight, args.live, args.single_model, args.self_review,
            args.review_model is not None,
            args.case_id is not None, args.out is not None, args.context is not None)):
        parser.error("Investigation options require --evidence DIR")
    if args.list:
        return _print_case_list()
    if not (args.case or args.all_samples):
        parser.print_help()
        return 0

    download_only = bool(args.download and args.case)
    if not download_only and not os.environ.get("ANTHROPIC_API_KEY"):
        print(NO_KEY_MESSAGE, file=sys.stderr)
        return 1

    if args.case:
        targets = [get_case(args.case)]
    else:
        targets = [c for c in discover_cases()
                   if c.tier == "self-evaluation" and c.has_evidence]
        if not targets:
            print("Error: no bundled self-evaluation cases found.", file=sys.stderr)
            return 2
        skipped = [c.ref for c in discover_cases()
                   if c.tier == "self-evaluation" and not c.has_evidence]
        if skipped:
            print(f"[analyze] skipping {len(skipped)} self-eval scenario "
                  f"spec(s) without bundled evidence: {', '.join(skipped)}")

    rc_total = 0
    for case in targets:
        if download_only:
            rc = _resolve_evidence(case, allow_download=True)
            if rc == 3 and case.tier == "external-evaluation":
                rc = 0
            rc_total |= rc
        else:
            rc_total |= run_case(case, model=args.model,
                                 max_iter=args.max_iterations,
                                 allow_download=args.download)
    return rc_total


if __name__ == "__main__":
    raise SystemExit(main())
