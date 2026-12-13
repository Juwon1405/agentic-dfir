from __future__ import annotations

import datetime as _dt
import json as _json
from pathlib import Path

_REPO = Path(__file__).resolve().parents[2]
_HISTORY_MD = _REPO / "out" / "benchmarks" / "HISTORY.md"
_HISTORY_JSONL = _REPO / "out" / "benchmarks" / "HISTORY.jsonl"

_HEADER = (
    "# Benchmark run history\n\n"
    "Append-only ledger. Every `python3 -m scripts.eval.self` and "
    "`python3 -m scripts.eval.external` run adds one row at the bottom — "
    "rows are never overwritten, so this is the trend over time. The "
    "snapshot tables (`MODEL-COMPARISON.md`, `SUMMARY.md`) always hold the "
    "latest run only.\n\n"
    "| Run (UTC) | Tier | Models | Cases | Mean recall | Per-model recall |\n"
    "|---|---|---|---|---|---|\n"
)


def _mean_recall(rows: list[dict]) -> float | None:
    vals = [r["recall"] for r in rows
            if isinstance(r.get("recall"), (int, float))]
    return sum(vals) / len(vals) if vals else None


def _per_model(rows: list[dict], models: list[str]) -> dict[str, float | None]:
    out: dict[str, float | None] = {}
    for m in models:
        vals = [r["recall"] for r in rows
                if r.get("model") == m and isinstance(r.get("recall"), (int, float))]
        out[m] = sum(vals) / len(vals) if vals else None
    return out


def _fmt_pct(v: float | None) -> str:
    return "—" if v is None else f"{v * 100:.1f}%"


def append_run(tier: str, rows: list[dict], models: list[str]) -> None:
    try:
        _HISTORY_MD.parent.mkdir(parents=True, exist_ok=True)

        ts = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        n_cases = len({r.get("case") for r in rows})
        mean = _mean_recall(rows)
        per_model = _per_model(rows, models)

        per_model_str = ", ".join(
            f"{m.split('-')[1] if '-' in m else m}={_fmt_pct(v)}"
            for m, v in per_model.items()
        ) or "—"
        models_str = ", ".join(
            m.split("-")[1] if "-" in m else m for m in models
        ) or "—"

        if not _HISTORY_MD.exists():
            _HISTORY_MD.write_text(_HEADER)
        row_md = (f"| {ts} | {tier} | {models_str} | {n_cases} | "
                  f"{_fmt_pct(mean)} | {per_model_str} |\n")
        with _HISTORY_MD.open("a") as f:
            f.write(row_md)

        record = {
            "timestamp": ts,
            "tier": tier,
            "models": models,
            "cases": n_cases,
            "mean_recall": mean,
            "per_model_recall": per_model,
        }
        with _HISTORY_JSONL.open("a") as f:
            f.write(_json.dumps(record) + "\n")
    except Exception:
        pass
