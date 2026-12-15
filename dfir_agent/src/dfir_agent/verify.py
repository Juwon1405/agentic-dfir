from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

from dfir_audit import AuditLogger

from .review import _challenge_gate, _unique_object

_ROLES = {"analyst": "A", "challenge": "C", "reviewer": "R"}
_CORE = ("summary.json", "candidates.json", "report.json", "findings.json")


def _require(valid: object) -> None:
    if not valid:
        raise ValueError("Invalid investigation record")


@contextmanager
def _directory(path: Path | str, parent: int | None = None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _read(directory: int, name: str) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(name, flags, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        _require(stat.S_ISREG(os.fstat(fd).st_mode))
        if name == "audit.jsonl":
            _require(AuditLogger.verify(Path("/dev/fd") / str(fd))[0])
            stream.seek(0)
        return stream.read()


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _parse(raw: bytes):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)


def _logs(directory: int, role: str, info: dict, hashes: dict) -> dict:
    def lines(name: str) -> list:
        raw = _read(directory, name)
        hashes[f"{role}/{name}"] = _digest(raw)
        return [_parse(line) for line in raw.splitlines()]

    calls = lines("calls.jsonl")
    audit = lines("audit.jsonl")
    _require(len(calls) == info["tool_attempts"] and calls)
    _require(sum(c["usable"] is True for c in calls) == info["usable_results"] > 0)
    _require(sum(c["partial"] is True for c in calls) == info["partial_calls"])
    _require(
        sum(c.get("withheld") is True for c in calls) == info.get("withheld_calls", 0)
    )
    for i, (call, entry) in enumerate(zip(calls, audit, strict=True), 1):
        _require(call["call"] == f"{_ROLES[role]}{i}")
        _require(call["audit_id"] == entry["audit_id"] and call["audit_id"])
        _require(call["tool"] == entry["tool_name"] and call["tool"])
        _require(type(call["usable"]) is bool and type(call["partial"]) is bool)
        _require(type(call.get("withheld", False)) is bool)
        _require(not call.get("withheld") or (call["partial"] and not call["usable"]))
        sha = call["source_sha256"]
        _require(sha is None or re.fullmatch("[0-9a-f]{64}", sha))
    return {c["call"]: c for c in calls if c["usable"]}


def _sources(row: dict, calls: dict) -> set[str]:
    refs = row["citations"]
    _require(isinstance(refs, list) and len(refs) <= 4)
    digests = set()
    for ref in refs:
        call = calls[ref["call"]]
        for field in ("tool", "audit_id", "source_sha256", "partial"):
            _require(ref[field] == call[field])
        quote = ref["quote"]
        _require(isinstance(quote, str) and 8 <= len(quote.strip()) <= 300)
        _require(
            len(quote.splitlines()) == 1 and "\r" not in quote and "\n" not in quote
        )
        if call["source_sha256"]:
            digests.add(call["source_sha256"])
    return digests


def _by_id(items: list) -> dict:
    _require(isinstance(items, list))
    indexed = {item["id"]: item for item in items}
    _require(len(indexed) == len(items))
    _require(all(re.fullmatch("F-[0-9]{1,8}", key) for key in indexed))
    return indexed


def _claims(data: dict, calls: dict) -> dict:
    summary = data["summary.json"]
    report = data["report.json"]
    findings = data["findings.json"]
    _require(report["case_id"] == summary["case_id"])
    _require(
        findings == report["findings"] and len(findings) == summary["findings_count"]
    )
    _require(all(row["status"] == "corroborated" for row in findings))
    _require(all(row["status"] != "corroborated" for row in report["unresolved"]))
    rows = _by_id(findings + report["unresolved"])
    candidates = _by_id(data["candidates.json"])
    challenges = _by_id(data.get("challenges.json", []))
    cited_ids = {k for k, v in candidates.items() if v["citations"]}
    # Runs from 3.2.0 record no switch; they always challenged their cited claims.
    self_review = summary.get("self_review", True)
    _require(isinstance(self_review, bool))
    _require(rows.keys() == candidates.keys())
    _require(challenges.keys() == (cited_ids if self_review else set()))
    _require(bool(challenges) == ("challenge" in calls))
    _require(("reviewer" in calls) == bool(cited_ids and summary["review_model"]))
    _require(dict(Counter(row["status"] for row in rows.values())) == summary["counts"])
    if not rows:
        status = "no_findings"
    elif not cited_ids:
        status = "unsupported"
    elif "reviewer" not in calls:
        status = "single_model"
    else:
        status = "needs_review" if report["unresolved"] else "reviewed"
    _require(report["status"] == summary["status"] == status)
    cited: dict[str, set[str]] = {role: set() for role in calls}
    distinct = 0
    for key, row in rows.items():
        original = candidates[key]
        for field in ("title", "evidence_summary", "citations"):
            _require(row[field] == original[field])
        first = _sources(row, calls["analyst"])
        cited["analyst"].update(first)
        if key not in cited_ids:
            _require(row["status"] == original["status"] == "unsupported")
            _require("challenge" not in row and "review" not in row)
            continue
        _require(original["status"] == "unreviewed")
        if self_review:
            challenge = row["challenge"]
            _require("id" not in challenge and challenges[key] == {"id": key, **challenge})
            other = _sources(challenge, calls["challenge"])
            cited["challenge"].update(other)
            distinct += int(bool(first and other - first))
            gate = _challenge_gate(row, challenge["citations"])
            _require(challenge["evidence_check"] == gate)
            _require(
                challenge["proposed_outcome"]
                in ("claim_survives", "claim_contradicted", "unresolved")
            )
            outcome = (
                challenge["proposed_outcome"]
                if gate == "different_content"
                else "unresolved"
            )
            _require(challenge["outcome"] == outcome)
            expected = {
                "claim_survives": "unreviewed",
                "claim_contradicted": "disputed",
                "unresolved": "insufficient",
            }[outcome]
        else:
            _require("challenge" not in row)
            outcome = None
            expected = "unreviewed"
        if "reviewer" in calls:
            review = row["review"]
            last = _sources(review, calls["reviewer"])
            cited["reviewer"].update(last)
            if not first or not last:
                comparison = "unverified"
            else:
                comparison = "different_content" if last - first else "same_content"
            _require(review["source_comparison"] == comparison)
            verdict = review["verdict"]
            _require(verdict in ("support", "dispute", "insufficient"))
            if outcome == "claim_contradicted" or (
                verdict == "dispute" and review["citations"]
            ):
                expected = "disputed"
            elif (
                outcome in ("claim_survives", None)
                and verdict == "support"
                and comparison == "different_content"
                and not any(
                    ref["partial"] or not ref["source_sha256"]
                    for ref in review["citations"] + row["citations"]
                )
            ):
                expected = "corroborated"
            else:
                expected = "insufficient"
        else:
            _require("review" not in row)
        _require(row["status"] == expected)
    return {
        "findings": len(findings),
        "unresolved": len(report["unresolved"]),
        "unique_cited_sources": {role: len(values) for role, values in cited.items()},
        "challenged_claims": len(challenges),
        "claims_with_distinct_challenge_source": distinct,
    }


def _inspect(root: int) -> tuple[dict, dict]:
    hashes: dict[str, str] = {}
    data = {}
    for name in _CORE:
        raw = _read(root, name)
        hashes[name] = _digest(raw)
        data[name] = _parse(raw)
    summary = data["summary.json"]
    _require(summary["stage"] == "complete" and "analyst" in summary)
    entries = set(os.listdir(root))
    _require(("challenges.json" in entries) == ("challenge" in summary))
    if "challenge" in summary:
        raw = _read(root, "challenges.json")
        hashes["challenges.json"] = _digest(raw)
        data["challenges.json"] = _parse(raw)
    calls = {}
    for role in _ROLES:
        _require((role in entries) == (role in summary))
        if role in summary:
            with _directory(role, root) as directory:
                calls[role] = _logs(directory, role, summary[role], hashes)
    return {"version": 1, "files": hashes}, _claims(data, calls)


def seal_run(folder: Path) -> str:
    with _directory(folder) as root:
        manifest, _ = _inspect(root)
        raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
        fd = os.open(
            "manifest.json",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=root,
        )
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
        return _digest(raw)


def verify_run(folder: Path, expected_sha256: str | None = None) -> dict:
    with _directory(folder) as root:
        raw = _read(root, "manifest.json")
        if expected_sha256 is not None:
            _require(_digest(raw) == expected_sha256.lower())
        expected = _parse(raw)
        manifest, stats = _inspect(root)
        _require(expected == manifest)
    return {
        "verified": True,
        "anchored": expected_sha256 is not None,
        "files": len(manifest["files"]),
        **stats,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a completed investigation offline."
    )
    parser.add_argument("run", type=Path)
    parser.add_argument("--expected-sha256", metavar="HEX")
    args = parser.parse_args(argv)
    try:
        result = verify_run(args.run, args.expected_sha256)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        OverflowError,
    ):
        print("Run verification failed.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
