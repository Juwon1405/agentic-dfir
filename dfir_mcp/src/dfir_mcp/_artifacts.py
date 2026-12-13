from __future__ import annotations

import csv
import inspect
import io
import json
from collections.abc import Iterable
from pathlib import Path
from typing import get_type_hints

from . import _safe_resolve, _sha256, tool

MAX_BYTES = 16 * 1024 * 1024
MAX_ROWS = 100_000


def artifact(description: str):
    def register(fn):
        hints = get_type_hints(fn)
        properties = {}
        required = []
        for key, param in inspect.signature(fn).parameters.items():
            kind = {int: "integer", bool: "boolean", str: "string"}[hints[key]]
            field: dict = {"type": kind}
            if param.default is inspect.Parameter.empty:
                required.append(key)
            else:
                field["default"] = param.default
            if kind == "integer":
                field["minimum"] = 0
                field["maximum"] = (1 << 53) - 1
            if key == "limit":
                field.update(minimum=1, maximum=500)
            if key == "path" or key.endswith("_path"):
                field["description"] = "Path under the evidence root."
            properties[key] = field
        schema = {"type": "object", "properties": properties, "required": required}
        return tool(fn.__name__, description, schema)(fn)

    return register


def checked(path: str) -> Path:
    p = _safe_resolve(path)
    if not p.is_file():
        raise FileNotFoundError("Expected a regular evidence file")
    return p


def read_bytes(path: str, cap: int = MAX_BYTES) -> bytes:
    p = checked(path)
    if p.stat().st_size > cap:
        raise ValueError("Evidence file exceeds the input limit")
    with p.open("rb") as stream:
        data = stream.read(cap + 1)
    if len(data) > cap:
        raise ValueError("Evidence file exceeds the input limit")
    return data


def _unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("Duplicate JSON field")
    return obj


def _reject(value):
    raise ValueError("Non-finite JSON number")


def _load(text):
    return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject)


def records(path: str) -> list[dict]:
    raw = read_bytes(path)
    text = raw.decode(
        "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    ).strip()
    if not text:
        return []
    if "\x00" in text:
        raise ValueError("Expected a text export")
    rows: Iterable[dict]
    if text.startswith(("{", "[")):
        try:
            parsed = _load(text)
        except json.JSONDecodeError:
            rows = (_load(line) for line in io.StringIO(text) if line.strip())
        else:
            rows = [parsed] if isinstance(parsed, dict) else parsed
    else:
        header = text.partition("\n")[0]
        delim = "\t" if "\t" in header else ","
        reader = csv.DictReader(
            io.StringIO(text, newline=""), delimiter=delim, strict=True
        )
        keys = reader.fieldnames or []
        if not all(keys) or not keys or len(set(keys)) != len(keys) or len(keys) > 2048:
            raise ValueError("Invalid column names")
        rows = reader
    output: list[dict] = []
    for row in rows:
        if len(output) == MAX_ROWS:
            raise ValueError("Too many records in export")
        if not isinstance(row, dict) or None in row:
            raise ValueError("Expected a record with named fields")
        output.append(row)
    return output


def result(path: str, rows: list[dict], limit: int, **meta) -> dict:
    p = checked(path)
    selected = []
    budget = 524288
    for row in rows[:limit]:
        budget -= len(json.dumps(row, default=str, allow_nan=False).encode())
        if budget < 0:
            break
        selected.append(row)
    return {
        "source": {
            "path": str(p.relative_to(_safe_resolve("."))),
            "sha256": _sha256(p),
        },
        "records": selected,
        "total": len(rows),
        "truncated": len(rows) > len(selected),
        **meta,
    }
