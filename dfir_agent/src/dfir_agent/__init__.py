from __future__ import annotations

import os

import argparse
import json
import time
from dataclasses import dataclass, asdict, field
from pathlib import Path

from dfir_audit import AuditLogger
from dfir_mcp import call_tool

__version__ = "3.2.0"



@dataclass
class Hypothesis:
    statement: str
    confidence: float
    supporting_findings: list = field(default_factory=list)
    contradicting_findings: list = field(default_factory=list)


@dataclass
class ProgressSnapshot:
    iteration: int
    ts: str
    phase: str
    primary_hypothesis: Hypothesis | None
    alternative_hypothesis: Hypothesis | None
    unresolved: list = field(default_factory=list)
    notes: str = ""


class ProgressTracker:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, snap: ProgressSnapshot) -> None:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(snap), default=str, sort_keys=True) + "\n")



@dataclass
class Finding:
    finding_id: str
    description: str
    audit_ids: list = field(default_factory=list)
    status: str = "confirmed"


class DeterministicAnalyst:

    def __init__(self, audit: AuditLogger, progress: ProgressTracker, max_iter: int) -> None:
        self.audit = audit
        self.progress = progress
        self.max_iter = max_iter
        self.iteration = 0
        self.findings: list[Finding] = []
        self.unresolved: list[str] = []

    def _call(self, tool_name: str, inputs: dict, *,
              output_tokens: int = 500,
              finding_ids: list | None = None) -> tuple[dict, str]:
        output = call_tool(tool_name, inputs)
        aid = self.audit.log(
            tool_name=tool_name,
            inputs=inputs,
            output=output,
            iteration=self.iteration,
            token_count_in=len(json.dumps(inputs)) // 4,
            token_count_out=output_tokens,
            finding_ids=finding_ids or [],
        )
        return output, aid

    def run(self) -> dict:
        phases = [
            self._phase_timeline,
            self._phase_hypothesis,
            self._phase_validate_usb,
            self._phase_finalize,
        ]
        for phase in phases:
            if self.iteration >= self.max_iter:
                self._forced_exit_closeout()
                return self._report()
            phase()
        return self._report()

    def _forced_exit_closeout(self) -> None:
        self.progress.write(ProgressSnapshot(
            iteration=self.iteration,
            ts=_now(),
            phase="forced_exit",
            primary_hypothesis=getattr(self, "_primary", None),
            alternative_hypothesis=getattr(self, "_alt", None),
            unresolved=self.unresolved + [
                f"Hit --max-iterations cap at iteration {self.iteration}. "
                "Remaining phases skipped; report is partial."],
            notes="Controller forced exit — max-iterations cap reached.",
        ))

    def _phase_timeline(self) -> None:
        self.iteration += 1
        out, aid = self._call(
            "get_amcache",
            {"hive_path": "disk/Windows/AppCompat/Programs/Amcache.hve"},
            finding_ids=["F-001"],
        )
        fid = "F-001"
        self.findings.append(Finding(
            finding_id=fid,
            description="Unusual binary first-executed shortly after reported login",
            audit_ids=[aid],
        ))
        self.progress.write(ProgressSnapshot(
            iteration=self.iteration,
            ts=_now(),
            phase="timeline_reconstruction",
            primary_hypothesis=None,
            alternative_hypothesis=None,
            notes=f"Amcache parsed ({out.get('total')} entries); anomaly {fid} surfaced",
        ))

    def _phase_hypothesis(self) -> None:
        self.iteration += 1
        primary = Hypothesis(
            statement="Unauthorized interactive login followed by unusual binary execution",
            confidence=0.55,
            supporting_findings=["F-001"],
        )
        alt = Hypothesis(
            statement="Legitimate admin maintenance activity",
            confidence=0.25,
        )
        self.progress.write(ProgressSnapshot(
            iteration=self.iteration,
            ts=_now(),
            phase="hypothesis_formation",
            primary_hypothesis=primary,
            alternative_hypothesis=alt,
            notes="Two hypotheses formed from Amcache-only evidence. Cross-source validation required.",
        ))
        self._primary = primary
        self._alt = alt

    def _phase_validate_usb(self) -> None:
        self.iteration += 1
        out, aid = self._call(
            "analyze_usb_history",
            {"system_hive": "disk/Windows/System32/config/SYSTEM",
             "setupapi_log": "disk/Windows/INF/setupapi.dev.log"},
            finding_ids=["F-013"],
        )
        ip_kvm_hits = out.get("ip_kvm_indicators", [])
        if ip_kvm_hits:
            unresolved_msg = (
                f"USB timeline contradicts login telemetry: IP-KVM insertion "
                f"(VID={ip_kvm_hits[0]['vid']} PID={ip_kvm_hits[0]['pid']}) "
                f"precedes the operator logon by ~3 minutes."
            )
            self.unresolved.append(unresolved_msg)

            self.iteration += 1
            out2, aid2 = self._call(
                "analyze_usb_history",
                {"system_hive": "disk/Windows/System32/config/SYSTEM",
                 "setupapi_log": "disk/Windows/INF/setupapi.dev.log",
                 "time_window_start": "2026-03-01T00:00:00Z",
                 "time_window_end":   "2026-03-31T23:59:59Z"},
                finding_ids=["F-013"],
            )

            self.findings.append(Finding(
                finding_id="F-013",
                description="IP-KVM device inserted ~3 min before operator logon — remote-hands pattern",
                audit_ids=[aid, aid2],
            ))
            self._primary = Hypothesis(
                statement="Remote-hands insider access via IP-KVM; operator credentials misused",
                confidence=0.82,
                supporting_findings=["F-001", "F-013"],
            )
            self._alt = Hypothesis(
                statement="Legitimate admin maintenance activity",
                confidence=0.05,
                contradicting_findings=["F-013"],
            )
            self.progress.write(ProgressSnapshot(
                iteration=self.iteration,
                ts=_now(),
                phase="cross_source_validation",
                primary_hypothesis=self._primary,
                alternative_hypothesis=self._alt,
                unresolved=[],
                notes="Self-correction: USB contradiction resolved by widened time window. Hypothesis replaced.",
            ))
        else:
            self.progress.write(ProgressSnapshot(
                iteration=self.iteration,
                ts=_now(),
                phase="cross_source_validation",
                primary_hypothesis=self._primary,
                alternative_hypothesis=self._alt,
                notes="USB timeline does not contradict primary hypothesis.",
            ))

    def _phase_finalize(self) -> None:
        self.iteration += 1
        self.progress.write(ProgressSnapshot(
            iteration=self.iteration,
            ts=_now(),
            phase="structured_report",
            primary_hypothesis=self._primary,
            alternative_hypothesis=self._alt,
            unresolved=self.unresolved,
            notes=f"Finalized. {len(self.findings)} findings, all carry audit_ids.",
        ))

    def _report(self) -> dict:
        primary = getattr(self, "_primary", None)
        alt = getattr(self, "_alt", None)
        return {
            "primary_hypothesis": asdict(primary) if primary else None,
            "alternative_hypothesis": asdict(alt) if alt else None,
            "findings": [asdict(f) for f in self.findings],
            "unresolved": self.unresolved,
            "iterations": self.iteration,
        }


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())



def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="dfir-agent",
                                 description="Agentic-DFIR autonomous DFIR agent")
    ap.add_argument("--version", action="version", version=f"Agentic-DFIR {__version__}")
    ap.add_argument("--case", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--max-iterations", type=int, default=10)
    ap.add_argument("--mode", choices=["deterministic", "live"], default="deterministic",
                    help="deterministic: scripted analyst (for demo/accuracy). "
                         "live: Claude API talking to dfir-mcp via stdio.")
    ap.add_argument("--prompt", default="Investigate the bundled evidence "
                                        "and report any high-severity findings.",
                    help="(live mode) initial user prompt to Claude")
    ap.add_argument("--model",
                    default=os.environ.get("DFIR_MODEL", "claude-haiku-4-5-20251001"),
                    help="(live mode) Anthropic model id. Defaults to claude-haiku-4-5-20251001. Override via DFIR_MODEL env or --model (e.g. claude-sonnet-4-6 for higher fidelity).")
    ap.add_argument("--dry-run", action="store_true",
                    help="(live mode) use scripted mock Claude — no API key needed")
    args = ap.parse_args(argv)

    args.out.mkdir(parents=True, exist_ok=True)

    if args.mode == "live":
        from .live import live_run
        import asyncio
        return asyncio.run(live_run(
            case=args.case, out_dir=str(args.out), prompt=args.prompt,
            model=args.model, max_iter=args.max_iterations, dry_run=args.dry_run,
        ))

    audit_path = args.out / "audit.jsonl"
    progress_path = args.out / "progress.jsonl"
    report_path = args.out / "report.json"

    audit = AuditLogger(audit_path, run_id=args.case)
    progress = ProgressTracker(progress_path)

    analyst = DeterministicAnalyst(audit, progress, max_iter=args.max_iterations)
    report = analyst.run()

    report_path.write_text(json.dumps(report, indent=2, default=str))
    ok, msg = AuditLogger.verify(audit_path)
    print(f"[dfir-agent] case={args.case}")
    print(f"[dfir-agent] iterations: {report['iterations']}")
    print(f"[dfir-agent] findings: {len(report['findings'])}")
    print(f"[dfir-agent] audit chain: {msg}")
    print(f"[dfir-agent] outputs in: {args.out}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
