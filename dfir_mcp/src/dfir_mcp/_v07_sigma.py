"""Corroborate event observations with the public pack's supported Sigma subset."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
from pathlib import Path

from dfir_mcp import _safe_resolve, tool

_PACK_ROOT_ENV = "DFIR_SIGMA_DIR"
_DEFAULT_PACK_ROOT = Path(__file__).resolve().parents[3] / "dfir_sigma"
_MAX_BYTES = 1 << 20
_MAX_LINES = 4096
_MAX_RECORD = 64 << 10
_MAX_OUTPUT = 22_000


def _pack_root() -> Path:
    override = os.environ.get(_PACK_ROOT_ENV)
    return Path(override) if override else _DEFAULT_PACK_ROOT


def _load_yaml(path):
    import yaml

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _field_matches(event, field, expected):
    name, _, op = field.partition("|")
    value = event.get(name)
    if not isinstance(value, (str, int, float)):
        return False
    value, expected = str(value).lower(), str(expected).lower()
    if op == "contains":
        return expected in value
    if op == "endswith":
        return value.endswith(expected)
    if op == "startswith":
        return value.startswith(expected)
    return op == "" and value == expected


def _compile(detection):
    """Validate the entire expression once, including unused OR branches."""
    if not isinstance(detection, dict):
        raise TypeError("Expected a detection map")
    condition = detection.get("condition")
    if not isinstance(condition, str) or not re.fullmatch(
        r"[\s()A-Za-z0-9_]{1,1024}", condition
    ):
        raise ValueError("Unsupported condition")
    tokens = iter(re.findall(r"[()]|[A-Za-z0-9_]+", condition))
    token = next(tokens, None)
    fields = set()

    def take():
        nonlocal token
        current, token = token, next(tokens, None)
        return current

    def atom():
        name = take()
        if name == "(":
            expr = either()
            if take() != ")":
                raise ValueError("Unclosed expression")
            return expr
        if name in (None, "and", "or", "condition", ")") or name not in detection:
            raise ValueError("Missing selection")
        selection = detection[name]
        choices = selection if isinstance(selection, list) else [selection]
        if not choices:
            raise ValueError("Empty selection")
        for clause in choices:
            if not isinstance(clause, dict) or not clause:
                raise ValueError("Expected a non-empty field map")
            for key, value in clause.items():
                if not isinstance(key, str) or not re.fullmatch(
                    r"[^|\s]+(?:\|(?:contains|startswith|endswith))?", key
                ):
                    raise ValueError("Unsupported field modifier")
                if not isinstance(value, (str, int, float)) or value == "":
                    raise ValueError("Expected a scalar value")
                if isinstance(value, str) and ("*" in value or "?" in value):
                    raise ValueError("Unsupported wildcard")
                fields.add(key.split("|")[0])

        return lambda event: any(
            all(_field_matches(event, k, v) for k, v in clause.items())
            for clause in choices
        )

    def both():
        parts = [atom()]
        while token == "and":
            take()
            parts.append(atom())
        return lambda event: all(part(event) for part in parts)

    def either():
        parts = [both()]
        while token == "or":
            take()
            parts.append(both())
        return lambda event: any(part(event) for part in parts)

    check = either()
    if token is not None:
        raise ValueError("Unexpected trailing expression")
    return check, fields


def _load_rules():
    root = _pack_root()
    manifest = _load_yaml(root / "pack.yml")
    directory = manifest.get("rules_dir", "rules")
    if not manifest or not isinstance(directory, str):
        return None, [], []
    rules, skipped = [], []
    for path in sorted((root / directory).glob("*.yml")):
        rule = _load_yaml(path)
        try:
            check, fields = _compile(rule.get("detection"))
        except (ValueError, TypeError, RecursionError):
            skipped.append(path.name)
            continue
        tags = rule.get("tags", [])
        metadata = {
            "rule_id": rule.get("id"),
            "rule_title": rule.get("title"),
            "rule_file": path.name,
            "level": rule.get("level"),
            "mitre": [t for t in tags if str(t).startswith("attack.t")]
            if isinstance(tags, list)
            else [],
        }
        rules.append((check, fields, metadata))
    return manifest.get("version"), rules, skipped


def _decode(raw):
    # Import lazily so the package's extension loader owns registration.
    from ._jsonl import (
        _bounded_integer,
        _finite_number,
        _reject_nonfinite,
        _unique_object,
    )

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_nonfinite,
        parse_float=_finite_number,
        parse_int=_bounded_integer,
    )


def _fits_output(result):
    # Avoid building a large indented string from nested, untrusted records.
    remaining = _MAX_OUTPUT
    try:
        for chunk in json.JSONEncoder(indent=2, default=str).iterencode(result):
            remaining -= len(chunk)
            if remaining < 0:
                return False
    except RecursionError:
        return False
    return True


def _records(data, clipped, limit, line, digest, result):
    """Yield raw event objects with independently derived source coordinates."""
    if line is None and data.lstrip().startswith(b"["):
        if clipped:
            raise ValueError("array_byte_limit")
        try:
            array = _decode(data)
        except (ValueError, RecursionError):
            raise ValueError("invalid_array") from None
        result["array_sha256"] = hashlib.sha256(data).hexdigest()
        for i, obj in enumerate(array):
            if i >= _MAX_LINES or result["event_count"] >= limit:
                result["stop_reason"] = (
                    "record_limit" if i >= _MAX_LINES else "event_limit"
                )
                break
            if not isinstance(obj, dict):
                result["rejected"] += 1
                continue
            yield obj, {"array_index": i}
        return

    if clipped:
        result["stop_reason"] = "byte_limit"
        data = data[: data.rfind(b"\n") + 1]
    for number, raw in enumerate(io.BytesIO(data), 1):
        if line is not None and number != line:
            continue
        if number > _MAX_LINES or result["event_count"] >= limit:
            result["stop_reason"] = (
                "record_limit" if number > _MAX_LINES else "event_limit"
            )
            break
        actual = hashlib.sha256(raw).hexdigest()
        if line is not None and actual != digest:
            raise ValueError("line_digest_mismatch")
        try:
            obj = _decode(raw) if len(raw) <= _MAX_RECORD else None
        except (ValueError, RecursionError):
            obj = None
        if not isinstance(obj, dict):
            if line is not None:
                raise ValueError("invalid_selected_line")
            result["rejected"] += 1
            continue
        yield obj, {"line": number, "line_sha256": actual}
        if line is not None:
            result["stop_reason"] = "selected_line"
            return
    if line is not None:
        raise ValueError("line_outside_window" if clipped else "line_not_found")


@tool(
    name="match_sigma_rules",
    description=(
        "Check JSONL events or a JSON array against the public Sigma pack. "
        "To check one original JSONL event, pass both line and line_sha256 "
        "from parse_jsonl_events. Set include_event=false to omit raw events. "
        "Review coverage, skipped rules and source references before drawing conclusions."
    ),
    schema={
        "type": "object",
        "properties": {
            "event_log_path": {"type": "string"},
            "limit": {"type": "integer", "default": 200, "minimum": 1, "maximum": 2000},
            "line": {"type": "integer", "minimum": 1, "maximum": _MAX_LINES},
            "line_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "include_event": {"type": "boolean", "default": True},
        },
        "required": ["event_log_path"],
        "additionalProperties": False,
    },
)
def match_sigma_rules(
    event_log_path, limit=200, line=None, line_sha256=None, include_event=True
):
    path = _safe_resolve(event_log_path)
    if (line is None) != (line_sha256 is None) or (
        line is not None and not re.fullmatch("[0-9a-f]{64}", line_sha256)
    ):
        return {"error": "invalid_line_reference", "complete": False}
    if not path.is_file():
        return {"error": "file_not_found", "path": event_log_path, "complete": False}

    try:
        version, rules, skipped = _load_rules()
    except ImportError:
        return {"error": "missing_yaml_dependency", "complete": False}
    if not rules:
        return {"error": "no_rules_loaded", "skipped_rules": skipped, "complete": False}
    try:
        with path.open("rb") as stream:
            data = stream.read(_MAX_BYTES + 1)
    except OSError:
        return {"error": "read_failed", "complete": False}

    result = {
        "pack_version": version,
        "rule_count": len(rules),
        "skipped_rules": skipped,
        "event_count": 0,
        "rejected": 0,
        "stop_reason": "eof",
        "match_count": 0,
        "matches_truncated": False,
        "matches": [],
    }
    needed = set().union(*(fields for _, fields, _ in rules))
    unseen = needed.copy()
    try:
        records = _records(
            data[:_MAX_BYTES], len(data) > _MAX_BYTES, limit, line, line_sha256, result
        )
        for event, reference in records:
            # Use the real event, never the projected fields sent by the client.
            normalized = event.copy()
            nested = event.get("Event")
            system = nested.get("System") if isinstance(nested, dict) else None
            if isinstance(system, dict) and "EventID" in system:
                if "EventID" in event and str(event["EventID"]) != str(
                    system["EventID"]
                ):
                    result["rejected"] += 1
                    continue
                normalized.setdefault("EventID", system["EventID"])
            result["event_count"] += 1
            unseen.difference_update(
                k for k in needed if isinstance(normalized.get(k), (str, int, float))
            )
            for check, _, metadata in rules:
                if not check(normalized):
                    continue
                result["match_count"] += 1
                if result["matches_truncated"]:
                    continue
                hit = {**metadata, **reference}
                if include_event:
                    hit["event"] = event
                result["matches"].append(hit)
                if not _fits_output(result):
                    if "event" in hit:
                        del hit["event"]
                        hit["event_omitted"] = True
                    if not _fits_output(result):
                        result["matches"].pop()
                        result["matches_truncated"] = True
    except ValueError as exc:
        return {"error": str(exc), "complete": False}

    result["unobserved_fields"] = sorted(unseen)
    result["complete"] = (
        result["stop_reason"] == "eof"
        and result["rejected"] == 0
        and not skipped
        and not result["matches_truncated"]
    )
    return result
