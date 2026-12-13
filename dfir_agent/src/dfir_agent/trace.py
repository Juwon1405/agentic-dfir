from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import sys
from collections import Counter, defaultdict
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024
MAX_LINE_BYTES = 128 * 1024
MAX_LINES = 10_000
MAX_BLOCKS = 10_000
KINDS = ("said", "requested", "returned", "error")
PAIRING = ("paired", "unpaired", "ambiguous", "out_of_order", "unscoped")


def _read(path: Path) -> bytes:
    if os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("A system with no-follow directory access is required")
    parts = path.parts
    if not path.name or ".." in parts:
        raise ValueError("Use a direct path to a regular file")
    flags = os.O_RDONLY | os.O_NOFOLLOW
    directory = os.open(path.anchor or ".", flags | os.O_DIRECTORY)
    try:
        for component in parts[int(path.is_absolute()) : -1]:
            child = os.open(component, flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
        if not stat.S_ISREG(
            os.stat(path.name, dir_fd=directory, follow_symlinks=False).st_mode
        ):
            raise ValueError("Expected a regular file")
        fd = os.open(path.name, flags | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
            raise ValueError("Invalid file type or size")
        data = stream.read(MAX_BYTES + 1)
        after = os.fstat(fd)
        if (
            len(data) != before.st_size
            or after.st_size != before.st_size
            or after.st_mtime_ns != before.st_mtime_ns
            or after.st_ctime_ns != before.st_ctime_ns
        ):
            raise ValueError("File changed during inspection")
        return data


def _unique(pairs: list[tuple]) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate key")
    return obj


def _invalid_number(_: str) -> None:
    raise ValueError("Invalid number")


def _identifier(value: object) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 512 and value.strip() == value


def _unwrap(row: dict) -> tuple[str, str, str, list]:
    if row.get("type") == "response_item":
        item = row.get("payload")
    else:
        item = row.get("message", row)
    if not isinstance(item, dict):
        return "", "", "", []
    sessions = [
        obj[k] for obj in (row, item) for k in ("session_id", "sessionId") if k in obj
    ]
    if sessions and any(not _identifier(x) or x != sessions[0] for x in sessions):
        return "", "", "", []
    session = sessions[0] if sessions else ""
    role = item.get("role", row.get("type"))
    if item.get("type") in ("function_call", "function_call_output"):
        if (
            "message" in row
            or item.get("role", "assistant") != "assistant"
            or row.get("role", "assistant") != "assistant"
        ):
            return "", "", "", []
        return "responses", session, "", [item]
    blocks = item.get("content")
    if not isinstance(blocks, list) or role not in ("assistant", "user"):
        return "", "", "", []
    if row.get("role", role) != role:
        return "", "", "", []
    if row.get("type") in ("user", "assistant") and row["type"] != role:
        return "", "", "", []
    protocol = "responses" if row.get("type") == "response_item" else "messages"
    return protocol, session, role, blocks


def _classify(protocol: str, role: str, block: dict) -> tuple[str, str]:
    kind = block.get("type")
    if (
        role == "assistant"
        and kind in ("text", "output_text")
        and isinstance(block.get("text"), str)
    ):
        return "said", ""
    if protocol == "messages" and role == "assistant" and kind == "tool_use":
        valid = _identifier(block.get("name")) and isinstance(block.get("input"), dict)
        return "requested" if valid else "", block.get("id", "")
    if protocol == "responses" and not role and kind == "function_call":
        valid = (
            _identifier(block.get("name"))
            and isinstance(block.get("arguments"), str)
            and block.get("status", "completed") == "completed"
        )
        return "requested" if valid else "", block.get("call_id", "")
    if protocol == "messages" and role == "user" and kind == "tool_result":
        identifier, content = block.get("tool_use_id", ""), block.get("content")
    elif protocol == "responses" and not role and kind == "function_call_output":
        identifier, content = block.get("call_id", ""), block.get("output")
    else:
        return "", ""
    error = block.get("is_error", False)
    if (
        not isinstance(error, bool)
        or not isinstance(content, (str, list))
        or block.get("status") in ("incomplete", "in_progress")
    ):
        return "", identifier
    failed = error or block.get("status") in ("failed", "error")
    return ("error" if failed else "returned"), identifier


def _pair(
    events: list[dict], indexes: list[int], blocked: bool, unscoped: bool
) -> None:
    requests = [i for i in indexes if events[i]["kind"] == "requested"]
    responses = [i for i in indexes if events[i]["kind"] != "requested"]
    if blocked or len(requests) > 1 or len(responses) > 1:
        state = "ambiguous"
    elif unscoped:
        state = "unscoped"
    elif not requests or not responses:
        state = "unpaired"
    elif events[requests[0]]["line"] >= events[responses[0]]["line"]:
        state = "out_of_order"
    else:
        state = "paired"
        events[requests[0]]["partner"] = responses[0] + 1
        events[responses[0]]["partner"] = requests[0] + 1
    for i in indexes:
        events[i]["pairing"] = state


def assess(path: Path) -> dict:
    data = _read(path)
    events: list[dict] = []
    groups: dict[tuple, list[int]] = defaultdict(list)
    blocked: set[tuple] = set()
    coverage = dict.fromkeys(
        (
            "lines",
            "recognized",
            "mixed",
            "unsupported",
            "invalid_json",
            "unsupported_blocks",
        ),
        0,
    )
    count = 0
    scoped = False
    for line, raw in enumerate(io.BytesIO(data), 1):
        if line > MAX_LINES or len(raw) > MAX_LINE_BYTES:
            raise ValueError("Line count or size limit exceeded")
        coverage["lines"] += 1
        try:
            row = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_unique,
                parse_constant=_invalid_number,
            )
        except (ValueError, RecursionError):
            coverage["invalid_json"] += 1
            continue
        if not isinstance(row, dict):
            coverage["unsupported"] += 1
            continue
        protocol, session, role, blocks = _unwrap(row)
        if (
            row.get("type") == "session_meta"
            or "session_id" in row
            or "sessionId" in row
        ):
            scoped = True
        count += len(blocks)
        if count > MAX_BLOCKS:
            raise ValueError("Block count limit exceeded")
        scoped |= bool(session)
        digest = hashlib.sha256(raw).hexdigest()
        recognized = 0
        for index, block in enumerate(blocks, 1):
            kind, identifier = _classify(
                protocol, role, block if isinstance(block, dict) else {}
            )
            if kind != "said":
                if not _identifier(identifier):
                    continue
                key = (protocol, session, identifier)
                if not kind:
                    blocked.add(key)
                    continue
                groups[key].append(len(events))
            shape = "responses" if block.get("type") == "output_text" else protocol
            events.append(
                {
                    "event": len(events) + 1,
                    "line": line,
                    "line_sha256": digest,
                    "block": index,
                    "format": shape,
                    "kind": kind,
                }
            )
            recognized += 1
        coverage["unsupported_blocks"] += len(blocks) - recognized
        if not recognized:
            coverage["unsupported"] += 1
        elif recognized == len(blocks):
            coverage["recognized"] += 1
        else:
            coverage["mixed"] += 1
    for key, indexes in groups.items():
        _pair(events, indexes, key in blocked, scoped and not key[1])
    kinds = Counter(event["kind"] for event in events)
    pairings = Counter(event.get("pairing") for event in events)
    return {
        "schema_version": 1,
        "source": {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)},
        "coverage": coverage,
        "counts": {k: kinds[k] for k in KINDS},
        "pairing_counts": {k: pairings[k] for k in PAIRING},
        "execution_verified": False,
        "events": events,
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0].startswith("-"):
        print("Usage: python3 -m dfir_agent.trace FILE.jsonl", file=sys.stderr)
        return 0 if args in (["-h"], ["--help"]) else 2
    try:
        result = assess(Path(args[0]))
    except (ValueError, OSError, OverflowError):
        print(
            "Cannot inspect the trace. Check the file type, path and size limits.",
            file=sys.stderr,
        )
        return 2
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
