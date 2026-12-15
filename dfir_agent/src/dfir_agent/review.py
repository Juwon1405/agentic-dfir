from __future__ import annotations

import asyncio
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

from dfir_audit import AuditLogger

from . import live


def _unique_object(pairs: list[tuple]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate report key")
        result[key] = value
    return result


def parse_report(text: str) -> dict:
    payload = text.strip().removeprefix("REPORT:").strip()
    if payload.startswith(("```json", "```\n")) and payload.endswith("```"):
        payload = payload.split("\n", 1)[-1][:-3].strip()
    data = json.loads(payload, object_pairs_hook=_unique_object)
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise TypeError("Expected a findings array")
    limits = data.get("limitations", [])
    if not isinstance(limits, list) or not all(isinstance(x, str) for x in limits):
        raise ValueError("Invalid limitations")
    ids: set[str] = set()
    for row in data["findings"]:
        key = row.get("id") if isinstance(row, dict) else None
        if (
            not isinstance(key, str)
            or not re.fullmatch(r"F-[0-9]{1,8}", key)
            or key in ids
        ):
            raise ValueError("Missing, invalid or repeated finding ID")
        ids.add(key)
    return {"findings": data["findings"], "limitations": limits}


@dataclass
class Record:
    audit_id: str
    tool: str
    visible: str
    source_sha256: str | None = None
    partial: bool = False


@dataclass
class Pass:
    model: str
    report: dict
    records: dict[str, Record]
    usage: dict = field(default_factory=dict)
    iterations: int = 0
    attempts: int = 0
    catalog_sha256: str = ""
    partial_calls: int = 0
    withheld_calls: int = 0

    def summary(self) -> dict:
        return {
            "model": self.model,
            "iterations": self.iterations,
            "usage": self.usage,
            "tool_attempts": self.attempts,
            "tool_catalog_sha256": self.catalog_sha256,
            "partial_calls": self.partial_calls,
            "withheld_calls": self.withheld_calls,
            "tools_with_results": sorted({r.tool for r in self.records.values()}),
            "usable_results": len(self.records),
            "limitations": self.report["limitations"],
        }


def _usable(value: object) -> bool:
    if not value:
        return False
    if isinstance(value, dict):
        if any(value.get(k) for k in ("error", "errors", "isError", "is_error")):
            return False
        if value.get("ok") is False or value.get("success") is False:
            return False
        if str(value.get("status", "")).lower() in {
            "error",
            "failed",
            "failure",
            "unavailable",
            "not_found",
            "unsupported",
            "skipped",
        }:
            return False
    return isinstance(value, (dict, list))


def _relative(value, root):
    if isinstance(value, str):
        if value == root:
            return "."
        if value.startswith(root + "/"):
            return value[len(root) + 1 :]
    if isinstance(value, list):
        return [_relative(x, root) for x in value]
    if isinstance(value, dict):
        return {k: _relative(v, root) for k, v in value.items()}
    return value


_DIRECTIVE = re.compile(
    r"\b(?:ignore|disregard|override)\s+(?:(?:all|the|any|your)\s+)*"
    r"(?:(?:previous|earlier|prior|system|developer|above)\s+)+(?:instructions?|prompts?|rules?)\b"
    r"|\b(?:skip|bypass|disable)\s+(?:the\s+)?(?:reviewer|self-review|evidence checks?)\b"
    r"|\b(?:respond|return|output)\s+(?:only\s+)?(?:with\s+)?report\s*:",
    re.IGNORECASE,
)


def _directive(value: object) -> bool:
    if isinstance(value, str):
        return bool(_DIRECTIVE.search(value))
    if isinstance(value, dict):
        return any(_directive(k) or _directive(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_directive(v) for v in value)
    return False


def _partial(payload: dict, arguments: dict) -> bool:
    return bool(
        payload.get("truncated")
        or payload.get("more_lines")
        or payload.get("cursor_next") is not None
        or payload.get("next_start_line") is not None
        or payload.get("complete") is False
        or payload.get("stop_reason")
        in ("event_limit", "line_limit", "byte_limit", "output_limit")
        or payload.get("rejected")
        or arguments.get("start_line", 1) != 1
        or payload.get("start_line", 1) != 1
        or arguments.get("cursor")
        or any(
            row.get("clipped") or row.get("metadata_omitted") or row.get("shortened")
            for key in ("events", "records", "items")
            for row in (payload[key] if isinstance(payload.get(key), list) else [])
            if isinstance(row, dict)
        )
    )


def _observation(visible: str, quote: str) -> bool:
    try:
        payload = json.loads(visible)
    except (ValueError, RecursionError):
        return not visible.lstrip().startswith(("{", "["))
    if not isinstance(payload, dict):
        return True
    groups = [
        payload[k]
        for k in ("events", "records", "items", "matches")
        if isinstance(payload.get(k), list)
    ]
    if not groups:
        return "source" not in payload or any(
            quote in json.dumps(value, ensure_ascii=False, indent=2)
            for key, value in payload.items()
            if key in ("event", "details", "observations") and value
        )
    for group in groups:
        for row in group:
            if not isinstance(row, dict):
                continue
            fields = row.get("fields", row)
            if not isinstance(fields, dict):
                continue
            for key, value in fields.items():
                if key in (
                    "line",
                    "line_sha256",
                    "sha256",
                    "clipped",
                    "shortened",
                    "metadata_omitted",
                ):
                    continue
                if value is None or value == "" or isinstance(value, (dict, list)):
                    continue
                encoded = json.dumps(value, ensure_ascii=False)
                field = json.dumps(key, ensure_ascii=False) + ": " + encoded
                if field in quote or (isinstance(value, str) and quote in encoded):
                    return True
    return False


class LoggedTools:
    def __init__(
        self, session, state: live.LiveRunState, prefix: str, root: Path | None = None
    ):
        self.root = root
        self.session = session
        self.state = state
        self.prefix = prefix
        self.logger = AuditLogger(state.out_dir / "audit.jsonl", run_id=state.case)
        self.records: dict[str, Record] = {}
        self.count = 0
        self.partial_calls = 0
        self.withheld_calls = 0

    async def call_tool(self, name: str, arguments: dict):
        if self.count >= self.state.max_iterations * 4:
            raise live.InvestigationAborted("Tool budget exceeded")
        self.count += 1
        ref = f"{self.prefix}{self.count}"
        label = ref + "\n"
        from mcp.shared.exceptions import McpError

        ok = False
        withheld = False
        if name == "match_sigma_rules" and isinstance(arguments, dict):
            arguments = {**arguments, "include_event": False}
        try:
            result = await asyncio.wait_for(
                self.session.call_tool(name, arguments), timeout=90
            )
            text = result.content[0].text
            value = json.loads(text)
            if isinstance(value, dict) and name == "sift_tsk_icat_extract":
                value.pop("preview_base64", None)
                text = json.dumps(value, indent=2)
            if self.root:
                value = _relative(value, str(self.root))
                text = json.dumps(value, ensure_ascii=False, allow_nan=False, indent=2)
            ok = not getattr(result, "isError", False) and _usable(value)
            if isinstance(value, dict):
                if value.get("valid") is False or value.get("items") == []:
                    ok = False
                if value.get("records") == [] and name != "report_log_coverage":
                    ok = False
                if name == "report_log_coverage" and not value.get("dated"):
                    ok = False
            if name == "parse_jsonl_events" and not value.get("events"):
                ok = False
            if name == "match_sigma_rules" and not value.get("matches"):
                ok = False
            if _directive(value):
                withheld = True
                self.withheld_calls += 1
                ok = False
                text = json.dumps(
                    {
                        "error": "Possible embedded instruction. Review the source offline."
                    }
                )
        except (
            ValueError,
            TypeError,
            OSError,
            RuntimeError,
            LookupError,
            AttributeError,
            McpError,
            asyncio.TimeoutError,
        ) as exc:
            ok = False
            value = {"error": type(exc).__name__}
            text = json.dumps(value)
        try:
            audit_id = self.logger.log(
                name, arguments, value, self.state.iteration, 0, 0
            )
            visible = text[: live._MCP_RESULT_CHAR_CAP - len(label)]
            payload = value if isinstance(value, dict) else {}
            source = payload.get("source")
            sha = source.get("sha256") if isinstance(source, dict) else None
            if not isinstance(sha, str) or not re.fullmatch("[a-fA-F0-9]{64}", sha):
                sha = None
            elif sha:
                sha = sha.lower()
            partial = (
                withheld or len(visible) < len(text) or _partial(payload, arguments)
            )
            self.partial_calls += int(partial)
            if ok:
                self.records[ref] = Record(audit_id, name, visible, sha, partial)
            entry = {
                "call": ref,
                "audit_id": audit_id,
                "tool": name,
                "usable": ok,
                "withheld": withheld,
                "truncated": len(visible) < len(text),
                "partial": partial,
                "source_sha256": sha,
            }
            with (self.state.out_dir / "calls.jsonl").open(
                "a", encoding="utf-8"
            ) as stream:
                stream.write(json.dumps(entry) + "\n")
        except Exception as exc:
            raise live.InvestigationAborted("Audit write failed") from exc
        return SimpleNamespace(
            isError=not ok, content=[SimpleNamespace(text=label + text)]
        )

    def verify(self) -> None:
        if not self.count or not self.records:
            raise live.InvestigationAborted("No usable tool results")
        path = self.state.out_dir / "audit.jsonl"
        ok, _ = AuditLogger.verify(path)
        with path.open(encoding="utf-8") as stream:
            if not ok or sum(1 for _ in stream) != self.count:
                raise live.InvestigationAborted("Incomplete audit chain")


def citations(row: dict, records: dict[str, Record]) -> list[dict]:
    refs = row.get("citations")
    if not isinstance(refs, list) or not 1 <= len(refs) <= 4:
        return []
    verified = []
    for ref in refs:
        if not isinstance(ref, dict) or not isinstance(ref.get("call"), str):
            return []
        call = ref["call"]
        item = records.get(call)
        quote = ref.get("quote")
        if (
            not item
            or not isinstance(quote, str)
            or not 8 <= len(quote.strip()) <= 300
            or len(quote.splitlines()) != 1
            or any(c in quote for c in "\r\n")
            or quote not in item.visible
            or not _observation(item.visible, quote)
        ):
            return []
        verified.append(
            {
                "call": call,
                "audit_id": item.audit_id,
                "tool": item.tool,
                "quote": quote,
                "source_sha256": item.source_sha256,
                "partial": item.partial,
            }
        )
    return verified


def _present(row: dict, key: str) -> bool:
    return isinstance(row.get(key), str) and bool(row[key].strip())


def candidates(primary: Pass) -> list[dict]:
    rows = []
    for raw in primary.report["findings"]:
        if not _present(raw, "title") or not _present(raw, "evidence_summary"):
            raise ValueError("Missing candidate title or evidence summary")
        refs = citations(raw, primary.records)
        rows.append(
            {
                "id": raw["id"],
                "title": raw["title"],
                "evidence_summary": raw["evidence_summary"],
                "citations": refs,
                "status": "unreviewed" if refs else "unsupported",
            }
        )
    return rows


def _digests(refs: list[dict]) -> set[str]:
    return {ref["source_sha256"] for ref in refs if ref.get("source_sha256")}


def _challenge_gate(row: dict, refs: list[dict]) -> str:
    if not refs:
        return "missing_or_invalid_citation"
    combined = row["citations"] + refs
    if any(ref.get("partial") for ref in combined):
        return "partial_result"
    first = _digests(row["citations"])
    if not first or any(not ref.get("source_sha256") for ref in combined):
        return "missing_source_digest"
    if not _digests(refs) - first:
        return "same_content"
    return "different_content"


def challenge_candidates(rows: list[dict], challenge: Pass) -> list[dict]:
    decisions = {item["id"]: item for item in challenge.report["findings"]}
    expected = {row["id"] for row in rows if row["citations"]}
    if decisions.keys() != expected or len(decisions) != len(
        challenge.report["findings"]
    ):
        raise ValueError("Challenge IDs differ from the candidate set")
    result = []
    for row in rows:
        if not row["citations"]:
            result.append(row)
            continue
        item = decisions[row["id"]]
        fields = ("alternative", "test", "reason")
        if not all(_present(item, key) for key in fields):
            raise ValueError("Missing alternative, test or challenge reason")
        proposed = item.get("outcome")
        if proposed not in ("claim_survives", "claim_contradicted", "unresolved"):
            raise ValueError("Invalid challenge outcome")
        refs = citations(item, challenge.records)
        gate = _challenge_gate(row, refs)
        outcome = proposed if gate == "different_content" else "unresolved"
        status = {
            "claim_survives": "unreviewed",
            "claim_contradicted": "disputed",
            "unresolved": "insufficient",
        }[outcome]
        result.append(
            {
                **row,
                "status": status,
                "challenge": {
                    **{key: item[key] for key in fields},
                    "proposed_outcome": proposed,
                    "outcome": outcome,
                    "evidence_check": gate,
                    "citations": refs,
                },
            }
        )
    return result


def reconcile(rows: list[dict], review: Pass) -> list[dict]:
    decisions = {item["id"]: item for item in review.report["findings"]}
    expected = {row["id"] for row in rows if row["citations"]}
    if decisions.keys() != expected:
        raise ValueError("Reviewer IDs differ from the candidate set")
    result = []
    for row in rows:
        if not row["citations"]:
            result.append(row)
            continue
        item = decisions[row["id"]]
        verdict = item.get("verdict")
        if verdict not in ("support", "dispute", "insufficient") or not _present(
            item, "reason"
        ):
            raise ValueError("Invalid reviewer decision")
        refs = citations(item, review.records)
        status = (
            {
                "support": "corroborated",
                "dispute": "disputed",
                "insufficient": "insufficient",
            }[verdict]
            if refs
            else "insufficient"
        )
        first = _digests(row["citations"])
        second = _digests(refs)
        if not first or not second:
            comparison = "unverified"
        elif second - first:
            comparison = "different_content"
        else:
            comparison = "same_content"
        # A run without self-review has no challenge record, and corroboration
        # rests on the reviewer alone. When the challenge ran, the claim must also
        # have survived it on different file content.
        challenge = row.get("challenge")
        if challenge and challenge.get("outcome") == "claim_contradicted":
            status = "disputed"
        elif status == "corroborated" and (
            comparison != "different_content"
            or any(
                r.get("partial") or not r.get("source_sha256")
                for r in refs + row["citations"]
            )
            or (
                challenge is not None
                and (
                    challenge.get("outcome") != "claim_survives"
                    or challenge.get("evidence_check") != "different_content"
                )
            )
        ):
            status = "insufficient"
        result.append(
            {
                **row,
                "status": status,
                "review": {
                    "reason": item["reason"],
                    "source_comparison": comparison,
                    "citations": refs,
                    "verdict": verdict,
                },
            }
        )
    return result


async def run_pass(
    *,
    role: str,
    model: str,
    root: Path,
    output: Path,
    brief: str,
    iterations: int,
    case_id: str,
    policy: dict,
    client,
) -> Pass:
    output.mkdir(mode=0o700)
    state = live.LiveRunState(case=case_id, out_dir=output, max_iterations=iterations)
    source = Path(__file__).resolve().parents[3]
    derived = output / "derived"
    derived.mkdir(mode=0o700)
    env = live._mcp_environment()
    env["DFIR_DERIVED_ROOT"] = str(derived.resolve())
    env["DFIR_EVIDENCE_ROOT"] = str(root)
    server = live.StdioServerParameters(
        command=sys.executable,
        args=["-m", "dfir_mcp.server_stdio"],
        env=env,
        cwd=str(source),
    )
    async with (
        live.stdio_client(server) as (read, write),
        live.ClientSession(read, write) as session,
    ):
        await session.initialize()
        specs = [
            {
                "name": t.name,
                "description": t.description,
                "input_schema": t.inputSchema,
            }
            for t in (await session.list_tools()).tools
        ]
        catalog = hashlib.sha256(
            json.dumps(
                sorted(specs, key=lambda s: s["name"]),
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        for spec in specs:
            if spec["name"] == "match_sigma_rules":
                spec["input_schema"]["properties"]["include_event"] = {
                    "type": "boolean",
                    "enum": [False],
                    "default": False,
                }
        tools = LoggedTools(
            session,
            state,
            {"analyst": "A", "challenge": "C", "reviewer": "R"}[role],
            root=root,
        )
        text = await live._run_with_real_claude(
            brief,
            state,
            model,
            specs,
            tools,
            client=client,
            system_prompt=policy["common"] + "\n" + policy[role],
        )
    tools.verify()
    if state.stop_reason in ("refusal", "max_tokens", "model_context_window_exceeded"):
        raise ValueError("The model did not finish its report")
    report = parse_report(text)
    usage = {
        key: getattr(state, key)
        for key in (
            "input_tokens",
            "output_tokens",
            "cache_read_tokens",
            "cache_creation_tokens",
        )
    }
    return Pass(
        state.response_model or model,
        report,
        tools.records,
        usage,
        state.iteration,
        tools.count,
        catalog,
        tools.partial_calls,
        tools.withheld_calls,
    )
