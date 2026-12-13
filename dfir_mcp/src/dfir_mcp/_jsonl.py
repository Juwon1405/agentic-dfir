"""Read a bounded window of exported JSON Lines events with line-level provenance."""

from __future__ import annotations

import hashlib
import io
import json
import math

from dfir_mcp import _safe_resolve, tool

_MAX_BYTES = 1 << 20
_MAX_LINE = 64 << 10
_MAX_LINES = 4096
_MAX_FIELD = 120
_MAX_PREVIEW = 22_000  # Reserve space for stop metadata under the live result cap.
_FIELDS = (
    "timestamp",
    "@timestamp",
    "time",
    "event_id",
    "EventID",
    "event.code",
    "host",
    "hostname",
    "Computer",
    "source",
    "provider",
    "action",
    "level",
    "Event.System.EventID",
    "Event.System.Channel",
    "Event.System.Computer",
    "Event.System.TimeCreated.#attributes.SystemTime",
    "Event.System.TimeCreated.@SystemTime",
)


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Ambiguous duplicate key")
        obj[key] = value
    return obj


def _reject_nonfinite(value):
    raise ValueError("Invalid JSON number")


def _bounded_integer(text):
    if len(text) > 40:
        raise ValueError("Integer outside supported range")
    return int(text)


def _finite_number(text):
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("Number outside supported range")
    return number


def _project(obj: dict) -> tuple[dict, list[str]]:
    """Expose selected scalar metadata. Leave free text in the original file."""
    fields: dict[str, str | int | float] = {}
    shortened: list[str] = []
    for key in _FIELDS:
        if key in obj:
            value = obj[key]
        else:
            value = obj
            for part in key.split("."):
                value = value.get(part) if isinstance(value, dict) else None
        if isinstance(value, str):
            value.encode("utf-8")  # Reject invalid surrogate escapes.
            if len(value) > _MAX_FIELD:
                shortened.append(key)
            fields[key] = value[:_MAX_FIELD]
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            if isinstance(value, int) and value.bit_length() > 128:
                raise ValueError("Number outside supported range")
            fields[key] = value
    return fields, shortened


@tool(
    name="parse_jsonl_events",
    description=(
        "Preview selected event metadata from a UTF-8 .jsonl or .ndjson export. "
        "Cite the physical line and raw line digest. Check stop_reason and rejected "
        "before interpreting missing events. Exports only, no raw EVTX."
    ),
    schema={
        "type": "object",
        "properties": {
            "log_path": {
                "type": "string",
                "description": "Path under the evidence root",
            },
            "start_line": {
                "type": "integer",
                "default": 1,
                "minimum": 1,
                "maximum": _MAX_LINES,
            },
            "limit": {"type": "integer", "default": 10, "minimum": 1, "maximum": 25},
        },
        "required": ["log_path"],
        "additionalProperties": False,
    },
)
def parse_jsonl_events(log_path: str, start_line: int = 1, limit: int = 10) -> dict:
    path = _safe_resolve(log_path)
    if path.suffix.lower() not in {".jsonl", ".ndjson"}:
        raise ValueError("Expected a .jsonl or .ndjson export")
    if not path.is_file():
        raise ValueError("Expected a regular event file")
    with path.open("rb") as stream:
        data = stream.read(_MAX_BYTES + 1)
    clipped = len(data) > _MAX_BYTES
    data = data[:_MAX_BYTES]
    # Only complete lines can be evidence. A clipped JSON string might still
    # parse as a valid but different object if its suffix were silently lost.
    if clipped:
        data = data[: data.rfind(b"\n") + 1]
    source = {"path": log_path, "bytes_hashed": len(data)}
    source["prefix_sha256" if clipped else "sha256"] = hashlib.sha256(data).hexdigest()
    result: dict = {
        "source": source,
        "start_line": start_line,
        "lines_examined": 0,
        "events": [],
        "rejected": 0,
        "first_rejections": [],
        "stop_reason": "byte_limit" if clipped else "eof",
    }
    for number, raw in enumerate(io.BytesIO(data), 1):
        if number < start_line:
            continue
        if number > _MAX_LINES:
            result["stop_reason"] = "line_limit"
            break
        if len(result["events"]) >= limit:
            result.update(stop_reason="event_limit", next_start_line=number)
            break
        result["lines_examined"] += 1
        reason = "oversized"
        if len(raw) <= _MAX_LINE:
            try:
                obj = json.loads(
                    raw.decode("utf-8"),
                    object_pairs_hook=_unique_object,
                    parse_constant=_reject_nonfinite,
                    parse_float=_finite_number,
                    parse_int=_bounded_integer,
                )
                if isinstance(obj, dict):
                    fields, shortened = _project(obj)
                    event = {
                        "line": number,
                        "line_sha256": hashlib.sha256(raw).hexdigest(),
                        "fields": fields,
                    }
                    if shortened:
                        event["shortened"] = shortened
                    result["events"].append(event)
                    if len(json.dumps(result, indent=2)) > _MAX_PREVIEW:
                        if len(result["events"]) == 1:
                            # Retain a verifiable reference even when one row
                            # exceeds the output budget after JSON escaping.
                            event["fields"] = {}
                            event.pop("shortened", None)
                            event["metadata_omitted"] = True
                        else:
                            result["events"].pop()
                            result["lines_examined"] -= 1
                            result.update(
                                stop_reason="output_limit", next_start_line=number
                            )
                            break
                    continue
                reason = "non_object"
            except (ValueError, RecursionError):
                reason = "invalid_record"
        result["rejected"] += 1
        if len(result["first_rejections"]) < 5:
            result["first_rejections"].append({"line": number, "reason": reason})
    return result
