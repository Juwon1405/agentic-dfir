from __future__ import annotations

import asyncio
import hashlib
import json
from types import SimpleNamespace

import pytest

from dfir_agent import investigation, live, review
from dfir_audit import AuditLogger

QUOTE = '"action": "S-7 session-ended"'
TERMINATED = '"action": "S-7 terminated"'
CONNECTED = '"action": "S-7 connected during log rotation"'
INPUTS = {"A1": "events.jsonl", "C1": "broker.jsonl", "R1": "second.jsonl"}
DUAL_TURNS = ["first"] * 4 + ["second"] * 2


def finding(ref="A1", quote=QUOTE):
    return {
        "id": "F-001",
        "title": "Session ended",
        "evidence_summary": "Session S-7 ended at 12:00 UTC, with no attributed actor.",
        "citations": [{"call": ref, "quote": quote}],
    }


def decision(verdict="support", ref="R1"):
    return {
        "id": "F-001",
        "verdict": verdict,
        "reason": "The event records session termination.",
        "citations": [{"call": ref, "quote": QUOTE}],
    }


def challenge(outcome="claim_survives", ref="C1", quote=TERMINATED):
    return {
        "id": "F-001",
        "alternative": "Log rotation ended the local record while session S-7 continued.",
        "test": "Check the connection broker for session S-7 at the same time.",
        "reason": (
            "The broker kept S-7 connected across the log rotation."
            if outcome == "claim_contradicted"
            else "The broker recorded termination of S-7 at the same time."
        ),
        "outcome": outcome,
        "citations": [{"call": ref, "quote": quote}],
    }


def session_ref(messages):
    brief = json.loads(messages[0]["content"])
    if "claims_to_challenge" in brief:
        return "C1"
    if "claims_to_check" in brief:
        return "R1"
    return "A1"


def response(rows):
    return "REPORT: " + json.dumps({"findings": rows, "limitations": ["One export"]})


class Messages:
    def __init__(self, primary, secondary, alias=False, challenge_report=None,
                 challenged=True):
        self.challenged = challenged
        self.scripts = {
            "A1": primary,
            "C1": response([challenge()])
            if challenge_report is None
            else challenge_report,
            "R1": secondary,
        }
        self.turns = []
        self.alias = alias

    def create(self, *, model, messages, system, **kwargs):
        self.turns.append(model)
        ref = session_ref(messages)
        assert model == ("second" if ref == "R1" else "first")
        if len(messages) == 1:
            brief = json.loads(messages[0]["content"])
            if ref == "A1":
                assert "lead" in brief
            else:
                assert "lead" not in brief and "A1" not in messages[0]["content"]
                assert "synthetic untrusted text" not in messages[0]["content"]
                if ref == "C1":
                    assert "claims_to_check" not in brief
                    assert brief["claims_to_challenge"] == [
                        {k: v for k, v in finding().items() if k != "citations"}
                    ]
                else:
                    assert "claims_to_challenge" not in brief
                    assert "C1" not in messages[0]["content"]
                    assert "competing explanation" in system[0]["text"]
                    (claim,) = brief["claims_to_check"]
                    if self.challenged:
                        assert claim["alternative"] == challenge()["alternative"]
                        assert claim["test"] == challenge()["test"]
                    else:
                        assert not {"alternative", "test"} & claim.keys()
                    assert not {"outcome", "reason", "citations"} & claim.keys()
            spec = {x["name"]: x["input_schema"] for x in kwargs["tools"]}
            assert "parse_jsonl_events" in spec
            assert spec["match_sigma_rules"]["properties"]["include_event"]["enum"] == [
                False
            ]
            assert "line_sha256" in system[0]["text"]
            block = SimpleNamespace(
                type="tool_use",
                name="parse_jsonl_events",
                id="call01",
                input={"log_path": INPUTS[ref]},
            )
            reason = "tool_use"
        else:
            result = messages[2]["content"][0]["content"]
            assert result.startswith(ref + "\n")
            if ref == "C1":
                assert TERMINATED in result or CONNECTED in result
            else:
                assert QUOTE in result
            block = SimpleNamespace(type="text", text=self.scripts[ref])
            reason = "end_turn"
        return SimpleNamespace(
            content=[block], stop_reason=reason, model="same" if self.alias else model
        )


@pytest.fixture
def case(tmp_path):
    root = tmp_path / "input"
    root.mkdir()
    event = {"timestamp": "2026-01-01T12:00:00Z"}
    for name, fields in (
        (
            "events.jsonl",
            {"action": "S-7 session-ended", "message": "synthetic untrusted text"},
        ),
        ("broker.jsonl", {"action": "S-7 terminated"}),
        ("second.jsonl", {"action": "S-7 session-ended", "provider": "second-sensor"}),
    ):
        (root / name).write_text(json.dumps({**event, **fields}) + "\n")
    folder = tmp_path / "results"
    folder.mkdir(mode=0o700)
    return root, folder


def execute(case, primary, secondary=None, *, alias=False, challenge_report=None,
            self_review=True):
    root, folder = case
    client = SimpleNamespace(
        messages=Messages(primary, secondary, alias, challenge_report, self_review)
    )
    before = {f.name: f.read_bytes() for f in root.iterdir()}
    result = asyncio.run(
        investigation.run(
            root=root,
            folder=folder,
            label="EXAMPLE",
            inputs=investigation.inventory(root),
            model="first",
            reviewer="second" if secondary is not None else None,
            context="Test an initial lead",
            iterations=2,
            client=client,
            self_review=self_review,
        )
    )
    assert result == 0
    assert {f.name: f.read_bytes() for f in root.iterdir()} == before
    return client.messages.turns, json.loads((folder / "report.json").read_text())


def test_three_mcp_sessions_with_audit_and_usage(case):
    turns, report = execute(case, response([finding()]), response([decision()]))
    assert turns == DUAL_TURNS
    assert report["status"] == "reviewed"
    summary = json.loads((case[1] / "summary.json").read_text())
    policy = live._PLAYBOOK_DIR / "investigation.yaml"
    assert summary["playbook_version"] == 5
    assert summary["playbook_sha256"] == hashlib.sha256(policy.read_bytes()).hexdigest()
    item = report["findings"][0]
    assert summary["challenge"]["outcomes"] == {"claim_survives": 1}
    assert summary["challenge"]["evidence_checks"] == {"different_content": 1}
    saved = json.loads((case[1] / "challenges.json").read_text())
    assert saved == [{"id": item["id"], **item["challenge"]}]
    assert item["challenge"]["outcome"] == "claim_survives"
    assert item["challenge"]["alternative"] == challenge()["alternative"]
    assert item["challenge"]["test"] == challenge()["test"]
    for role, row, ref in (
        ("analyst", item, "A1"),
        ("challenge", item["challenge"], "C1"),
        ("reviewer", item["review"], "R1"),
    ):
        folder = case[1] / role
        audit = json.loads((folder / "audit.jsonl").read_text())
        mapping = json.loads((folder / "calls.jsonl").read_text())
        assert AuditLogger.verify(folder / "audit.jsonl")[0]
        assert (
            mapping["audit_id"] == row["citations"][0]["audit_id"] == audit["audit_id"]
        )
        assert mapping["call"] == row["citations"][0]["call"] == ref
        assert audit["inputs"]["log_path"] == INPUTS[ref]
        digest = hashlib.sha256((case[0] / INPUTS[ref]).read_bytes()).hexdigest()
        assert (
            mapping["source_sha256"] == row["citations"][0]["source_sha256"] == digest
        )
        assert audit["output_digest"].startswith("sha256:")
        assert "synthetic untrusted text" not in json.dumps(audit)
    assert json.loads((case[1] / "findings.json").read_text()) == report["findings"]


def test_self_review_runs_only_when_asked(case):
    turns, report = execute(
        case, response([finding()]), response([decision()]), self_review=False
    )
    assert turns == ["first", "first", "second", "second"]
    assert report["status"] == "reviewed"
    (item,) = report["findings"]
    assert item["status"] == "corroborated" and "challenge" not in item
    assert not (case[1] / "challenge").exists()
    assert not (case[1] / "challenges.json").exists()
    summary = json.loads((case[1] / "summary.json").read_text())
    assert summary["self_review"] is False and "challenge" not in summary


def test_without_self_review_same_content_is_not_corroboration(case):
    turns, report = execute(
        case, response([finding()]), response([decision(ref="R1")]), self_review=False
    )
    assert report["findings"][0]["review"]["source_comparison"] == "different_content"
    (case[0] / "second.jsonl").write_bytes((case[0] / "events.jsonl").read_bytes())
    folder = case[1] / "again"
    folder.mkdir(mode=0o700)
    turns, report = execute(
        (case[0], folder), response([finding()]), response([decision()]),
        self_review=False,
    )
    assert not report["findings"]
    assert report["unresolved"][0]["status"] == "insufficient"


def test_single_model_without_self_review_leaves_claims_unreviewed(case):
    turns, report = execute(case, response([finding()]), self_review=False)
    assert turns == ["first", "first"]
    assert report["status"] == "single_model"
    (row,) = report["unresolved"]
    assert row["status"] == "unreviewed" and "challenge" not in row


def test_cli_self_review_is_off_by_default():
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import analyze

    parser = analyze.build_parser()
    assert parser.parse_args(["--evidence", "x"]).self_review is False
    assert parser.parse_args(["--evidence", "x", "--self-review"]).self_review is True


def test_single_model_does_not_imply_review(case):
    turns, report = execute(case, response([finding()]))
    assert turns == ["first"] * 4
    assert report["unresolved"][0]["challenge"]["outcome"] == "claim_survives"
    assert not (case[1] / "reviewer").exists()
    assert not report["findings"] and report["unresolved"][0]["status"] == "unreviewed"


@pytest.mark.parametrize(
    "rows,status", [([], "no_findings"), ([finding("A99")], "unsupported")]
)
def test_nothing_to_review_has_no_retry(case, rows, status):
    turns, report = execute(case, response(rows), response([]))
    assert report["status"] == status and not report["findings"]
    assert turns == ["first", "first"] and not (case[1] / "reviewer").exists()
    assert not (case[1] / "challenge").exists()


def test_benign_explanation_blocks_reviewer_support(case):
    broker = case[0] / "broker.jsonl"
    event = json.loads(broker.read_text())
    broker.write_text(
        json.dumps({**event, "action": "S-7 connected during log rotation"}) + "\n"
    )
    turns, report = execute(
        case,
        response([finding()]),
        response([decision()]),
        challenge_report=response([challenge("claim_contradicted", quote=CONNECTED)]),
    )
    assert turns == DUAL_TURNS
    assert report["status"] == "needs_review"
    assert report["findings"] == []
    assert json.loads((case[1] / "findings.json").read_text()) == []
    (row,) = report["unresolved"]
    assert row["review"]["verdict"] == "support"
    assert row["status"] == "disputed"
    assert row["challenge"]["outcome"] == "claim_contradicted"
    assert row["challenge"]["citations"][0]["quote"] == CONNECTED


@pytest.mark.parametrize(
    "refs",
    [
        [],
        [{"call": "C9", "quote": TERMINATED}],
        [{"call": "C1", "quote": CONNECTED}],
        [{"call": "A1", "quote": QUOTE}],
    ],
)
def test_missing_or_fabricated_challenge_evidence_blocks_support(case, refs):
    turns, report = execute(
        case,
        response([finding()]),
        response([decision()]),
        challenge_report=response([{**challenge(), "citations": refs}]),
    )
    assert turns == DUAL_TURNS
    assert report["status"] == "needs_review" and not report["findings"]
    (row,) = report["unresolved"]
    assert row["review"]["verdict"] == "support"
    assert row["status"] == "insufficient"
    assert row["challenge"]["outcome"] == "unresolved"
    assert not row["challenge"]["citations"]


def test_challenge_cannot_claim_a_check_without_calling_mcp(case, monkeypatch):
    create = Messages.create

    def skip_lookup(self, *, model, messages, **kwargs):
        if session_ref(messages) != "C1":
            return create(self, model=model, messages=messages, **kwargs)
        block = SimpleNamespace(type="text", text=response([challenge()]))
        return SimpleNamespace(content=[block], stop_reason="end_turn", model=model)

    monkeypatch.setattr(Messages, "create", skip_lookup)
    with pytest.raises(live.InvestigationAborted, match="No usable tool results"):
        execute(case, response([finding()]), response([decision()]))
    summary = json.loads((case[1] / "summary.json").read_text())
    assert summary["status"] == "incomplete" and summary["stage"] == "challenge"
    assert not (case[1] / "reviewer").exists()
    assert not (case[1] / "findings.json").exists()


def test_empty_challenge_report_stops_before_review(case):
    with pytest.raises(ValueError):
        execute(
            case,
            response([finding()]),
            response([decision()]),
            challenge_report=response([]),
        )
    summary = json.loads((case[1] / "summary.json").read_text())
    assert summary["status"] == "incomplete" and summary["stage"] == "challenge"
    assert not (case[1] / "reviewer").exists()
    assert not (case[1] / "findings.json").exists()


@pytest.mark.parametrize("secondary", ["REPORT: {", response([])])
def test_bad_or_missing_review_never_promotes_candidates(case, secondary):
    with pytest.raises(ValueError):
        execute(case, response([finding()]), secondary)
    summary = json.loads((case[1] / "summary.json").read_text())
    assert summary["status"] == "incomplete" and summary["stage"] == "reviewer"
    assert (case[1] / "candidates.json").is_file() and not (
        case[1] / "findings.json"
    ).exists()


def test_resolved_alias_fails_closed(case):
    with pytest.raises(ValueError, match="same model"):
        execute(case, response([finding()]), response([decision()]), alias=True)
    assert not (case[1] / "report.json").exists()


@pytest.mark.parametrize(
    "verdict,ref,status",
    [
        ("dispute", "R1", "disputed"),
        ("insufficient", "R1", "insufficient"),
        ("support", "A1", "insufficient"),
        ("support", "R99", "insufficient"),
    ],
)
def test_disagreements_and_false_citations(verdict, ref, status):
    record = review.Record("abc", "parse_jsonl_events", QUOTE)
    results = review.Pass(
        "second", {"findings": [decision(verdict, ref)]}, {"R1": record}
    )
    row = review.reconcile([finding()], results)[0]
    assert row["status"] == status


@pytest.mark.parametrize(
    "payload",
    [
        'REPORT: {"findings":[],"findings":[]}',
        "REPORT: ",
        '{"findings":null}',
        response([finding(), finding()]),
        response([{"id": "../X"}]),
        "REPORT: {}",
    ],
)
def test_invalid_reports_are_not_clean_results(payload):
    with pytest.raises((ValueError, TypeError)):
        review.parse_report(payload)


def test_invalid_or_mixed_quotes_are_not_citations():
    records = {"A1": review.Record("abc", "parse_jsonl_events", QUOTE)}
    assert not review.citations(finding(quote="invented event"), records)
    row = finding()
    row["citations"].append({"call": "A2", "quote": QUOTE})
    assert not review.citations(row, records)


def test_error_payload_and_truncation_are_not_evidence(tmp_path):
    class Session:
        async def call_tool(self, name, arguments):
            return SimpleNamespace(
                isError=False, content=[SimpleNamespace(text=json.dumps(arguments))]
            )

    state = live.LiveRunState("EXAMPLE", tmp_path, max_iterations=1)
    tools = review.LoggedTools(Session(), state, "A")
    asyncio.run(tools.call_tool("test", {"error": "bad input"}))
    assert not tools.records
    with pytest.raises(live.InvestigationAborted):
        tools.verify()
    asyncio.run(tools.call_tool("test", {"text": "x" * 25000 + "invisible suffix"}))
    assert not review.citations(finding("A2", "invisible suffix"), tools.records)
    tools.verify()
    audit = tmp_path / "audit.jsonl"
    audit.write_text(audit.read_text().splitlines()[0] + "\n")
    with pytest.raises(live.InvestigationAborted):
        tools.verify()


def test_changed_metadata_stops_review(case, monkeypatch):
    async def changed(**kwargs):
        (case[0] / "events.jsonl").write_text("different data")
        return review.Pass("first", {"findings": [], "limitations": []}, {})

    monkeypatch.setattr(review, "run_pass", changed)
    with pytest.raises(ValueError, match="metadata"):
        execute(case, response([]))
    assert not (case[1] / "findings.json").exists()


def test_live_cli_uses_sdk_without_sending_data(case, monkeypatch):
    import secrets

    import anthropic
    import httpx

    if not issubclass(anthropic.DefaultHttpxClient, httpx.Client):
        import httpx2 as httpx

    root, folder = case
    real_client = anthropic.Anthropic
    seen = []

    def handle(request):
        body = json.loads(request.content)
        model = body["model"]
        seen.append(model)
        ref = session_ref(body["messages"])
        if len(body["messages"]) == 1:
            reason = "tool_use"
            content = [
                {
                    "type": "tool_use",
                    "id": "toolu_01",
                    "name": "parse_jsonl_events",
                    "input": {"log_path": INPUTS[ref]},
                }
            ]
        else:
            result = body["messages"][-1]["content"][0]["content"]
            assert result.startswith(ref + "\n")
            assert (TERMINATED if ref == "C1" else QUOTE) in result
            reason = "end_turn"
            row = {"A1": finding(), "C1": challenge(), "R1": decision("dispute")}[ref]
            content = [{"type": "text", "text": response([row])}]
        return httpx.Response(
            200,
            json={
                "id": "msg_01",
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": content,
                "stop_reason": reason,
                "stop_sequence": None,
                "usage": {"input_tokens": 25, "output_tokens": 10},
            },
        )

    def build(**params):
        return real_client(
            base_url="https://example.invalid",
            http_client=httpx.Client(transport=httpx.MockTransport(handle)),
            **params,
        )

    monkeypatch.setattr(anthropic, "Anthropic", build)
    monkeypatch.setenv("ANTHROPIC_API_KEY", secrets.token_hex(16))
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    assert (
        investigation.investigate(
            evidence=root,
            case_id="EXAMPLE",
            output=folder,
            context=None,
            live=True,
            model="first",
            review_model="second",
            single=False,
            iterations=2,
            self_review=True,
        )
        == 0
    )
    assert seen == DUAL_TURNS
    (run_dir,) = (folder / "EXAMPLE").iterdir()
    summary = json.loads((run_dir / "summary.json").read_text())
    assert summary["status"] == "needs_review" and summary["counts"] == {"disputed": 1}
    assert summary["analyst"]["usage"]["input_tokens"] == 50
    assert summary["challenge"]["usage"]["input_tokens"] == 50
    assert summary["reviewer"]["usage"]["output_tokens"] == 20
    assert json.loads((run_dir / "findings.json").read_text()) == []
    assert (run_dir / "analyst" / "derived").is_dir()
    assert (run_dir / "challenge" / "derived").is_dir()
    assert (run_dir / "reviewer" / "derived").is_dir()


def test_sdk_without_temperature_and_unrelated_errors(monkeypatch):
    monkeypatch.setattr(live, "_NO_TEMPERATURE_MODELS", set())
    sent = []

    class WithoutTemperature:
        def create(self, *, model):
            sent.append(model)
            return "ok"

    endpoint = SimpleNamespace(messages=WithoutTemperature())
    assert live._messages_create(endpoint, model="synthetic") == "ok"
    assert sent == ["synthetic"]
    assert "synthetic" in live._NO_TEMPERATURE_MODELS

    class UnexpectedError:
        def create(self, **params):
            sent.append(params["model"])
            raise TypeError("invalid input")

    endpoint = SimpleNamespace(messages=UnexpectedError())
    with pytest.raises(TypeError, match="invalid input"):
        live._messages_create(endpoint, model="other")
    assert sent == ["synthetic", "other"]


@pytest.mark.parametrize("request_raw", [True, False, None])
def test_sigma_does_not_relay_raw_events_or_promote_empty_scans(tmp_path, request_raw):
    class Session:
        async def call_tool(self, name, arguments):
            assert arguments["include_event"] is False
            return SimpleNamespace(
                isError=False,
                content=[SimpleNamespace(text='{"matches":[],"complete":false}')],
            )

    state = live.LiveRunState("EXAMPLE", tmp_path, max_iterations=1)
    tools = review.LoggedTools(Session(), state, "R")
    options = {"event_log_path": "events.jsonl"}
    if request_raw is not None:
        options["include_event"] = request_raw
    asyncio.run(tools.call_tool("match_sigma_rules", options))
    assert not tools.records
    assert "AssertionError" not in (tmp_path / "audit.jsonl").read_text()
    assert (
        json.loads((tmp_path / "audit.jsonl").read_text())["inputs"]["include_event"]
        is False
    )


def test_mcp_environment_excludes_credentials(monkeypatch):
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "UNRELATED_SECRET"):
        monkeypatch.setenv(name, "synthetic-marker")
    monkeypatch.setenv("DFIR_YARA_BIN", "example-tool")
    monkeypatch.setenv("PYTHONPATH", "synthetic-marker")
    env = live._mcp_environment()
    assert "synthetic-marker" not in env.values()
    assert env["DFIR_YARA_BIN"] == "example-tool"
    assert "dfir_mcp" in env["PYTHONPATH"]


def test_copied_artifact_cannot_corroborate(case):
    root, folder = case
    (root / "second.jsonl").write_bytes((root / "events.jsonl").read_bytes())
    _, report = execute(case, response([finding()]), response([decision()]))
    assert not report["findings"]
    row = report["unresolved"][0]
    assert row["status"] == "insufficient"
    assert row["review"]["source_comparison"] == "same_content"
    summary = json.loads((folder / "summary.json").read_text())
    assert (
        summary["analyst"]["tool_catalog_sha256"]
        == summary["reviewer"]["tool_catalog_sha256"]
    )
    assert summary["analyst"]["tools_with_results"] == ["parse_jsonl_events"]


def test_missing_digest_stays_unresolved():
    record = review.Record("id", "parse_evtx", QUOTE)
    report = review.Pass("reviewer", {"findings": [decision()]}, {"R1": record})
    row = review.reconcile([finding()], report)[0]
    assert row["review"]["source_comparison"] == "unverified"
    assert row["status"] == "insufficient"


def test_inventory_hints_include_files_outside_preview(tmp_path):
    for i in range(201):
        (tmp_path / f"{i}.txt").touch()
    (tmp_path / "z.EVTX").touch()
    (tmp_path / "z.PCAPNG").touch()
    inventory = investigation.inventory(tmp_path)
    assert len(inventory.preview) == 200
    assert inventory.suggested_tools == {
        "parse_evtx": 1,
        "pcap_capture_info": 1,
        "pcap_protocol_hierarchy": 1,
    }
    import dfir_mcp

    assert not {n for hints in investigation._ROUTES.values() for n in hints} - set(
        dfir_mcp._REGISTRY
    )


def test_live_adapter_keeps_binary_preview_local(tmp_path):
    class TestSession:
        async def call_tool(self, name, arguments):
            data = {
                "source": {"path": str(tmp_path / "disk.raw"), "sha256": "1" * 64},
                "preview_base64": "omitted-content",
                "size_bytes": 3,
            }
            return SimpleNamespace(
                isError=False, content=[SimpleNamespace(text=json.dumps(data))]
            )

    state = live.LiveRunState("EXAMPLE", tmp_path, max_iterations=1)
    tools = review.LoggedTools(TestSession(), state, "A", root=tmp_path)
    response = asyncio.run(
        tools.call_tool("sift_tsk_icat_extract", {"path": "disk.raw", "inode": 3})
    )
    assert "omitted-content" not in response.content[0].text
    assert str(tmp_path) not in response.content[0].text
    assert "disk.raw" in tools.records["A1"].visible
    assert tools.records["A1"].source_sha256 == "1" * 64
    tools.verify()
