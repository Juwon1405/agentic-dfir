from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

from . import __version__


@dataclass(frozen=True)
class Inventory:
    files: int
    size_bytes: int
    preview: list[str]
    metadata_sha256: str
    suggested_tools: dict[str, int]


_ROUTES = {
    ".evtx": ("parse_evtx",),
    ".lnk": ("parse_lnk_files",),
    ".pcap": ("pcap_capture_info", "pcap_protocol_hierarchy"),
    ".pcapng": ("pcap_capture_info", "pcap_protocol_hierarchy"),
    ".jsonl": ("parse_jsonl_events", "report_log_coverage"),
    ".ndjson": ("parse_jsonl_events", "report_log_coverage"),
    ".service": ("parse_systemd_units",),
    ".timer": ("parse_systemd_units",),
    ".eml": ("parse_email_archive",),
    ".mbox": ("parse_email_archive",),
    ".pf": ("parse_prefetch",),
    "consolehost_history.txt": ("parse_powershell_history",),
    "ntuser.dat": ("parse_userassist", "parse_shellbags"),
    "system": ("list_windows_services", "get_windows_system_info"),
    "software": ("get_windows_system_info",),
    "sam": ("parse_sam_accounts",),
    "$mft": ("extract_mft_timeline",),
    "$j": ("parse_usn_journal",),
    "mft.csv": ("extract_mft_timeline",),
    "cloudtrail.json": ("analyze_aws_cloudtrail",),
    "access.log": ("analyze_web_access_log",),
}


def suggested(path: Path) -> tuple[str, ...]:
    label = path.name.casefold()
    if label.startswith("$i") and len(label) >= 8:
        return ("parse_recycle_bin",)
    return _ROUTES.get(label, _ROUTES.get(path.suffix.casefold(), ()))


def _fail(exc: OSError) -> None:
    raise exc


def inventory(root: Path) -> Inventory:
    count = size = 0
    preview: list[str] = []
    counts: Counter[str] = Counter()
    digest = hashlib.sha256()
    for parent, dirs, files in os.walk(root, onerror=_fail):
        dirs.sort()
        for name in dirs:
            if (Path(parent) / name).is_symlink():
                raise ValueError("Symlink in evidence directory")
        for name in sorted(files):
            path = Path(parent) / name
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or not os.access(path, os.R_OK):
                raise ValueError("Evidence must contain only readable regular files")
            rel = path.relative_to(root).as_posix()
            digest.update(
                json.dumps(
                    [
                        rel,
                        info.st_size,
                        info.st_mtime_ns,
                        info.st_dev,
                        info.st_ino,
                        info.st_ctime_ns,
                    ]
                ).encode()
                + b"\n"
            )
            counts.update(suggested(path))
            count += 1
            size += info.st_size
            if count <= 200:
                preview.append(rel)
    if not count:
        raise ValueError("Empty evidence directory")
    return Inventory(
        count, size, preview, digest.hexdigest(), dict(sorted(counts.items()))
    )


def _paths(evidence: Path, output: Path, label: str) -> tuple[Path, Path]:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", label):
        raise ValueError(
            "Invalid --case-id. Use a short alphanumeric label with . _ or -"
        )
    evidence = evidence.expanduser()
    if evidence.is_symlink() or not evidence.is_dir():
        raise ValueError("Expected an existing evidence directory, not a link")
    root = evidence.resolve(strict=True)
    base = output.expanduser().resolve()
    parent = base / label
    if parent.is_symlink() or root in (base, parent) or root in parent.parents:
        raise ValueError("Choose an output directory outside the evidence tree")
    for directory in (parent, *parent.parents):
        if directory.exists() and root.samefile(directory):
            raise ValueError("The output path resolves inside the evidence directory")
    for directory in (base, parent):
        if directory.exists() and not directory.is_dir():
            raise ValueError("Output path must be a directory")
    return root, parent


def _save(folder: Path, name: str, data: object) -> None:
    path = folder / name
    temp = path.with_suffix(".tmp")
    temp.write_text(
        json.dumps(data, indent=2, allow_nan=False) + "\n", encoding="utf-8"
    )
    temp.replace(path)


def _check_models(model: str, reviewer: str | None, single: bool) -> None:
    if (reviewer is not None) == single:
        raise ValueError("Choose --review-model ID or --single-model for live analysis")
    if any(not x.strip() or x != x.strip() for x in (model, reviewer) if x is not None):
        raise ValueError("Model IDs must be nonempty and have no surrounding spaces")
    if reviewer and reviewer.casefold() == model.casefold():
        raise ValueError("Specify distinct analyst and reviewer model IDs")


def _policy() -> dict:
    import yaml

    file = Path(__file__).resolve().parents[3] / "dfir_playbook" / "investigation.yaml"
    raw = file.read_bytes()
    policy = yaml.safe_load(raw)
    if not isinstance(policy, dict) or type(policy.get("version")) is not int:
        raise ValueError("Missing investigation playbook version")
    policy["sha256"] = hashlib.sha256(raw).hexdigest()
    if not all(
        isinstance(policy.get(k), str) and policy[k].strip()
        for k in ("common", "analyst", "challenge", "reviewer")
    ):
        raise ValueError("Incomplete investigation playbook")
    return policy


async def run(
    *,
    root: Path,
    folder: Path,
    label: str,
    inputs: Inventory,
    model: str,
    reviewer: str | None,
    context: str | None,
    iterations: int,
    client,
    self_review: bool = False,
) -> int:
    from .review import candidates, challenge_candidates, reconcile, run_pass
    from .verify import seal_run

    summary: dict = {
        "agent_version": __version__,
        "case_id": label,
        "model": model,
        "review_model": reviewer,
        "self_review": self_review,
        "metadata_sha256": inputs.metadata_sha256,
        "file_count": inputs.files,
        "suggested_tools": inputs.suggested_tools,
        "status": "incomplete",
        "stage": "analyst",
    }
    _save(folder, "summary.json", summary)
    policy = _policy()
    summary["playbook_version"] = policy["version"]
    summary["playbook_sha256"] = policy["sha256"]
    _save(folder, "summary.json", summary)
    source = {
        "files": inputs.preview,
        "suggested_tools": inputs.suggested_tools,
        "total_files": inputs.files,
        "inventory_truncated": inputs.files > len(inputs.preview),
    }
    brief = json.dumps({**source, "lead": context or ""})
    primary = await run_pass(
        role="analyst",
        model=model,
        root=root,
        output=folder / "analyst",
        brief=brief,
        iterations=iterations,
        case_id=label,
        policy=policy,
        client=client,
    )
    if inventory(root) != inputs:
        raise ValueError("Evidence metadata changed during analysis")
    rows = candidates(primary)
    _save(folder, "candidates.json", rows)
    summary["analyst"] = primary.summary()
    checks = [
        {key: row[key] for key in ("id", "title", "evidence_summary")}
        for row in rows
        if row["citations"]
    ]
    if checks and self_review:
        summary["stage"] = "challenge"
        _save(folder, "summary.json", summary)
        challenge = await run_pass(
            role="challenge",
            model=model,
            root=root,
            output=folder / "challenge",
            brief=json.dumps({**source, "claims_to_challenge": checks}),
            iterations=iterations,
            case_id=label,
            policy=policy,
            client=client,
        )
        if inventory(root) != inputs:
            raise ValueError("Evidence metadata changed during challenge")
        if primary.model.casefold() != challenge.model.casefold():
            raise ValueError("The analyst model changed during self-review")
        if primary.catalog_sha256 != challenge.catalog_sha256:
            raise ValueError("Tool declarations changed during challenge")
        rows = challenge_candidates(rows, challenge)
        challenges = [
            {"id": row["id"], **row["challenge"]} for row in rows if "challenge" in row
        ]
        _save(folder, "challenges.json", challenges)
        summary["challenge"] = {
            **challenge.summary(),
            "outcomes": dict(Counter(item["outcome"] for item in challenges)),
            "evidence_checks": dict(
                Counter(item["evidence_check"] for item in challenges)
            ),
        }
        for check, item in zip(checks, challenges, strict=True):
            check.update(alternative=item["alternative"], test=item["test"])
    if reviewer and checks:
        summary["stage"] = "reviewer"
        _save(folder, "summary.json", summary)
        review = await run_pass(
            role="reviewer",
            model=reviewer,
            root=root,
            output=folder / "reviewer",
            brief=json.dumps({**source, "claims_to_check": checks}),
            iterations=iterations,
            case_id=label,
            policy=policy,
            client=client,
        )
        if inventory(root) != inputs:
            raise ValueError("Evidence metadata changed during review")
        if primary.model.casefold() == review.model.casefold():
            raise ValueError("Both model IDs resolved to the same model")
        if primary.catalog_sha256 != review.catalog_sha256:
            raise ValueError("Tool declarations changed between passes")
        rows = reconcile(rows, review)
        summary["reviewer"] = review.summary()
    supported = [r for r in rows if r["status"] == "corroborated"]
    unresolved = [r for r in rows if r["status"] != "corroborated"]
    if not rows:
        status = "no_findings"
    elif not checks:
        status = "unsupported"
    elif not reviewer:
        status = "single_model"
    else:
        status = "needs_review" if unresolved else "reviewed"
    _save(
        folder,
        "report.json",
        {
            "case_id": label,
            "status": status,
            "findings": supported,
            "unresolved": unresolved,
            "limitations": {
                r: summary[r]["limitations"]
                for r in ("analyst", "challenge", "reviewer")
                if r in summary
            },
        },
    )
    _save(folder, "findings.json", supported)
    summary.update(
        status=status,
        stage="complete",
        findings_count=len(supported),
        counts=dict(Counter(r["status"] for r in rows)),
    )
    _save(folder, "summary.json", summary)
    try:
        digest = seal_run(folder)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, IndexError):
        summary.update(status="incomplete", stage="verification")
        _save(folder, "summary.json", summary)
        raise
    print(f"Manifest SHA-256: {digest}")
    print(f"{status}: {len(supported)} corroborated, {len(unresolved)} unresolved")
    return 0


def investigate(
    *,
    evidence: Path,
    case_id: str | None,
    output: Path,
    context: str | None,
    live: bool,
    model: str,
    review_model: str | None,
    single: bool,
    iterations: int,
    self_review: bool = False,
) -> int:
    label = "investigation" if case_id is None else case_id
    try:
        root, parent = _paths(evidence, output, label)
        if live or single or self_review or review_model is not None:
            _check_models(model, review_model, single)
        inputs = inventory(root)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Input check failed: {exc}", file=sys.stderr)
        return 2
    if not live:
        print(
            json.dumps(
                {
                    "mode": "preflight",
                    "agent_version": __version__,
                    "case_id": label,
                    **asdict(inputs),
                    "inventory_truncated": inputs.files > len(inputs.preview),
                },
                indent=2,
            )
        )
        return 0
    key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if not key:
        print("Set ANTHROPIC_API_KEY for live investigations.", file=sys.stderr)
        return 1
    try:
        import anthropic
        from mcp.shared.exceptions import McpError

        if sys.version_info < (3, 11):
            from exceptiongroup import ExceptionGroup as RunErrorGroup
        else:
            from builtins import ExceptionGroup as RunErrorGroup
    except ImportError:
        print("Install the live investigation dependencies.", file=sys.stderr)
        return 4
    try:
        parent.mkdir(parents=True, exist_ok=True)
        folder = Path(tempfile.mkdtemp(prefix="run-", dir=parent))
        print(f"Results: {folder}", flush=True)
        with anthropic.Anthropic(api_key=key, max_retries=1, timeout=120.0) as client:
            return asyncio.run(
                run(
                    root=root,
                    folder=folder,
                    label=label,
                    inputs=inputs,
                    model=model,
                    reviewer=review_model,
                    context=context,
                    iterations=iterations,
                    client=client,
                    self_review=self_review,
                )
            )
    except (
        anthropic.AnthropicError,
        McpError,
        RunErrorGroup,
        ImportError,
        LookupError,
        OSError,
        RuntimeError,
        TypeError,
        ValueError,
        AttributeError,
        ArithmeticError,
        asyncio.TimeoutError,
    ) as exc:
        print(
            f"Investigation incomplete ({type(exc).__name__}). "
            "Check dependencies, provider access and the last recorded stage.",
            file=sys.stderr,
        )
        return 4
