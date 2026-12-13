from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

__version__ = "3.1.0"

_TS_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
)


def _parse_ts(s: str | None) -> datetime | None:
    if not s:
        return None
    s = s.strip().rstrip("Z")
    for fmt in _TS_FORMATS:
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None



_RULES_PATH = Path(__file__).resolve().parent.parent.parent / "correlation-rules.yaml"


def load_rules(path: Path | None = None) -> dict[str, Any]:
    p = path or _RULES_PATH
    if not p.exists():
        return {"rules": [], "_loaded_from": None}
    try:
        import yaml
    except ImportError:
        return {"rules": [], "_loaded_from": None,
                "_error": "pyyaml not installed; rule pack ignored"}
    try:
        data = yaml.safe_load(p.read_text()) or {}
        data["_loaded_from"] = str(p)
        return data
    except Exception as exc:
        return {"rules": [], "_loaded_from": str(p), "_error": str(exc)}



def correlate_events(
    hypothesis_id: str,
    usb_events: list[dict] | None = None,
    logon_events: list[dict] | None = None,
    proximity_seconds: int = 600,
) -> dict[str, Any]:
    usb_events = usb_events or []
    logon_events = logon_events or []
    flags = []
    for logon in logon_events:
        l_ts = _parse_ts(logon.get("ts", ""))
        if l_ts is None:
            continue
        for u in usb_events:
            u_ts = _parse_ts(u.get("ts", ""))
            if u_ts is None:
                continue
            delta = (l_ts - u_ts).total_seconds()
            if 0 <= delta <= proximity_seconds and u.get("is_ip_kvm"):
                flags.append({
                    "rule": "ip_kvm_precedes_logon",
                    "usb_event": u,
                    "logon_event": logon,
                    "delta_seconds": int(delta),
                    "severity": "high",
                    "status": "UNRESOLVED",
                })
    return {
        "hypothesis_id": hypothesis_id,
        "usb_event_count": len(usb_events),
        "logon_event_count": len(logon_events),
        "contradictions": flags,
        "clean_correlations": max(
            0, len(usb_events) * len(logon_events) - len(flags)),
    }



def correlate_timeline(
    events: list[dict],
    rules: list[dict] | None = None,
    window_seconds: int = 300,
) -> dict[str, Any]:
    import duckdb

    normalized = []
    for e in events:
        if not isinstance(e, dict):
            continue
        ts = _parse_ts(str(e.get("ts", "") or e.get("timestamp", "")))
        if ts is None:
            continue
        normalized.append({
            "ts": ts,
            "source": e.get("source", ""),
            "actor": e.get("actor", "") or e.get("user", ""),
            "target": (e.get("target", "")
                       or e.get("path", "")
                       or e.get("image", "")),
            "type": e.get("type", "") or e.get("event_type", ""),
            "raw": json.dumps(e, default=str, sort_keys=True)[:2000],
        })

    if not normalized:
        return {
            "normalized_event_count": 0,
            "correlations": [],
            "contradictions": [],
            "window_seconds": window_seconds,
        }

    con = duckdb.connect(":memory:")
    con.execute("""
        CREATE TABLE ev (
            ts TIMESTAMP, source VARCHAR, actor VARCHAR,
            target VARCHAR, type VARCHAR, raw VARCHAR
        )
    """)
    con.executemany(
        "INSERT INTO ev VALUES (?, ?, ?, ?, ?, ?)",
        [(e["ts"], e["source"], e["actor"], e["target"],
          e["type"], e["raw"]) for e in normalized],
    )
    con.execute("CREATE INDEX ev_ts ON ev(ts)")

    correlations = con.execute(f"""
        SELECT e1.source AS s1, e1.ts AS ts1, e1.actor AS a1,
               e1.target AS t1, e1.type AS ty1,
               e2.source AS s2, e2.ts AS ts2, e2.actor AS a2,
               e2.target AS t2, e2.type AS ty2,
               date_diff('second', e1.ts, e2.ts) AS delta_s
        FROM ev e1 JOIN ev e2
          ON e1.source <> e2.source
          AND e2.ts BETWEEN e1.ts AND e1.ts + INTERVAL {int(window_seconds)} SECOND
          AND ((e1.actor <> '' AND e1.actor = e2.actor)
               OR (e1.target <> '' AND e1.target = e2.target))
        LIMIT 1000
    """).fetchall()

    contradictions = []
    seen_pairs: set[tuple] = set()
    for row in correlations:
        s1, ts1, a1, t1, ty1, s2, ts2, a2, t2, ty2, delta = row
        if ty1 and ty2 and ty1 != ty2 and a1 and a1 == a2:
            key = (a1, ty1, ty2)
            if key in seen_pairs:
                continue
            seen_pairs.add(key)
            contradictions.append({
                "rule": "actor_concurrent_disagreement",
                "actor": a1,
                "source_a": s1, "type_a": ty1, "ts_a": str(ts1),
                "source_b": s2, "type_b": ty2, "ts_b": str(ts2),
                "delta_seconds": int(delta),
                "status": "UNRESOLVED",
            })

    rules = rules if rules is not None else load_rules().get("rules", [])
    for rule in rules:
        src_a = rule.get("source_a")
        src_b = rule.get("source_b")
        if not (src_a and src_b):
            continue
        rule_window = int(rule.get("window_seconds", window_seconds))
        matches = con.execute(f"""
            SELECT e1.actor, e1.ts, e2.ts,
                   date_diff('second', e1.ts, e2.ts) AS delta_s
            FROM ev e1 JOIN ev e2
              ON e1.source = ? AND e2.source = ?
              AND e2.ts BETWEEN e1.ts AND e1.ts + INTERVAL {rule_window} SECOND
              AND e1.actor <> '' AND e1.actor = e2.actor
        """, [src_a, src_b]).fetchall()
        for actor, ts_a, ts_b, delta in matches:
            contradictions.append({
                "rule": rule.get("name", f"{src_a}_vs_{src_b}"),
                "actor": actor,
                "source_a": src_a, "ts_a": str(ts_a),
                "source_b": src_b, "ts_b": str(ts_b),
                "delta_seconds": int(delta),
                "severity": rule.get("severity", "medium"),
                "status": "UNRESOLVED",
            })

    con.close()
    return {
        "normalized_event_count": len(normalized),
        "correlations": [
            {"source_a": r[0], "ts_a": str(r[1]), "actor_a": r[2],
             "target_a": r[3], "type_a": r[4],
             "source_b": r[5], "ts_b": str(r[6]), "actor_b": r[7],
             "target_b": r[8], "type_b": r[9],
             "delta_seconds": int(r[10])}
            for r in correlations[:100]
        ],
        "correlations_truncated_at": 100 if len(correlations) > 100 else None,
        "contradictions": contradictions,
        "window_seconds": window_seconds,
    }



def correlate_download_to_execution(
    downloads: list[dict],
    executions: list[dict],
    window_seconds: int = 86400,
) -> dict[str, Any]:
    corroborated = []
    uncorroborated = []
    for ex in executions:
        ex_ts = _parse_ts(str(ex.get("ts", "") or ex.get("timestamp", "")))
        if ex_ts is None:
            continue
        ex_image = (ex.get("image", "") or ex.get("path", "")
                    or ex.get("name", ""))
        ex_basename = ex_image.replace("\\", "/").rsplit("/", 1)[-1].lower()
        match = None
        for dl in downloads:
            dl_ts = _parse_ts(str(dl.get("ts", "") or dl.get("timestamp", "")))
            if dl_ts is None:
                continue
            delta = (ex_ts - dl_ts).total_seconds()
            if not (0 <= delta <= window_seconds):
                continue
            dl_path = (dl.get("path", "") or dl.get("name", "")
                       or dl.get("file", ""))
            dl_basename = dl_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if dl_basename and ex_basename and (
                    dl_basename == ex_basename
                    or dl_basename in ex_image.lower()
                    or ex_basename in dl_path.lower()):
                match = {
                    "download": dl, "execution": ex,
                    "delta_seconds": int(delta),
                    "status": "CORROBORATED",
                }
                break
        if match:
            corroborated.append(match)
        else:
            uncorroborated.append({
                "execution": ex,
                "image": ex_image,
                "status": "UNCORROBORATED — no matching download in window",
                "window_seconds": window_seconds,
            })
    return {
        "execution_count": len(executions),
        "download_count": len(downloads),
        "corroborated": corroborated,
        "uncorroborated": uncorroborated,
        "window_seconds": window_seconds,
        "revision_required": len(uncorroborated) > 0,
    }


__all__ = [
    "correlate_events",
    "correlate_timeline",
    "correlate_download_to_execution",
    "load_rules",
    "__version__",
]
