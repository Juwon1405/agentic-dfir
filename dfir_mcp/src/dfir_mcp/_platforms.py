from __future__ import annotations

import hashlib
import re
from collections import Counter
from datetime import datetime, timezone
from itertools import islice

from . import _safe_resolve
from ._artifacts import MAX_BYTES, MAX_ROWS, artifact, read_bytes, records, result


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _field(row, *keys, required=False, cap=256):
    for key in keys:
        value = row.get(key)
        if value is None or value == "":
            continue
        if type(value) not in (int, str):
            raise ValueError("Expected a scalar field")
        text = str(value)
        if len(text) > cap or not text.isprintable() or not text.strip():
            raise ValueError("Invalid text field")
        return text
    if required:
        raise ValueError("Missing required field")
    return ""


def _export(path, container=None):
    items = records(path)
    if container and len(items) == 1 and container in items[0]:
        items = items[0][container]
        if (
            not isinstance(items, list)
            or len(items) > MAX_ROWS
            or not all(isinstance(r, dict) for r in items)
        ):
            raise ValueError("Expected an array of records")
    elif not items:
        raw = read_bytes(path)
        encoding = (
            "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        )
        if not re.fullmatch(r"\s*\[\s*\]\s*", raw.decode(encoding)):
            raise ValueError("Expected exported records")
    return items


def _utc(value):
    match = re.fullmatch(
        r"(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d)(?:\.(\d{1,6}))?(Z|[+-](?:[01]\d|2[0-3]):?[0-5]\d)?",
        value,
    )
    if not match:
        raise ValueError("Invalid timestamp")
    date, fraction, zone = match.groups(default="")
    if zone == "Z":
        zone = "+00:00"
    elif len(zone) == 5:
        zone = zone[:3] + ":" + zone[3:]
    formatted = date + "." + fraction.ljust(6, "0") + zone
    stamp = datetime.fromisoformat(formatted)
    if stamp.tzinfo is None:
        return None
    return (
        stamp.astimezone(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _pid(row):
    value = _field(row, "processID", "pid", "PID")
    if not value:
        return None
    if not re.fullmatch(r"[0-9]{1,10}", value):
        raise ValueError("Invalid process identifier")
    return int(value)


def _unified(path):
    for number, row in enumerate(_export(path), 1):
        stamp = _field(row, "timestamp", required=True)
        process = _field(row, "processImagePath", "process", cap=4096).rsplit("/", 1)[
            -1
        ]
        subsystem = _field(row, "subsystem")
        event = _field(row, "eventType")
        if not (process or subsystem or event):
            raise ValueError("Missing Unified Log context")
        message = row.get("eventMessage")
        if message is not None and not isinstance(message, str):
            raise ValueError("Invalid event message")
        yield (
            {
                "record": number,
                "timestamp": stamp,
                "utc": _utc(stamp),
                "process": process,
                "pid": _pid(row),
                "subsystem": subsystem,
                "category": _field(row, "category"),
                "event_type": event,
                "message_type": _field(row, "messageType"),
                "message_sha256": None
                if message is None
                else _digest(message.encode()),
            },
            message or "",
        )


@artifact(
    "Summarize exported macOS Unified Log events by process, with UTC coverage and counts."
)
def inspect_macos_unified_log(path: str, limit: int = 100) -> dict:
    counts: Counter[str] = Counter()
    first = last = None
    unknown = 0
    for event, _ in _unified(path):
        counts[event["process"]] += 1
        stamp = event["utc"]
        if stamp is None:
            unknown += 1
        else:
            first, last = min(first or stamp, stamp), max(last or stamp, stamp)
    groups = [{"process": p or None, "events": n} for p, n in counts.most_common()]
    return result(
        path,
        groups,
        limit,
        event_count=sum(counts.values()),
        first_utc=first,
        last_utc=last,
        timestamps_without_offset=unknown,
    )


@artifact(
    "Filter exported macOS Unified Log events by process, subsystem and literal message substring. Messages are hashed."
)
def query_macos_unified_log(
    path: str,
    process: str = "",
    subsystem: str = "",
    contains: str = "",
    limit: int = 100,
) -> dict:
    matches = [
        row
        for row, message in _unified(path)
        if (not process or process == row["process"])
        and (not subsystem or subsystem == row["subsystem"])
        and contains in message
    ]
    return result(path, matches, limit)


@artifact(
    "Decode structured macOS log show exports into normalized timestamps, process metadata and message hashes."
)
def decode_macos_unified_log(path: str, limit: int = 100) -> dict:
    return result(path, [row for row, _ in _unified(path)], limit)


@artifact(
    "Identify screen sharing process or subsystem events in a structured macOS log export and label message clues."
)
def analyze_macos_screen_sharing(path: str, limit: int = 100) -> dict:
    matches = []
    markers = {
        "authentication_failed": ("authentication failed", "authentication: failed"),
        "authentication_succeeded": (
            "authentication succeeded",
            "authentication: succeeded",
        ),
        "disconnect": ("disconnected", "connection closed"),
        "connection": ("connection accepted", "client connected"),
    }
    for row, message in _unified(path):
        process = row["process"].casefold()
        subsystem = row["subsystem"].casefold()
        if process not in {
            "screensharingd",
            "screen sharing",
            "screensharingagent",
        } and not (
            subsystem == "com.apple.screensharing"
            or subsystem.startswith("com.apple.screensharing.")
        ):
            continue
        folded = message.casefold()
        row["message_clues"] = [
            label
            for label, phrases in markers.items()
            if any(phrase in folded for phrase in phrases)
        ]
        matches.append(row)
    return result(path, matches, limit)


@artifact(
    "Locate a known non-sensitive UTF-8 marker in a prepared macOS process memory slice. Return offsets and digests only."
)
def search_macos_process_memory(path: str, marker: str, limit: int = 100) -> dict:
    data = read_bytes(path)
    pattern = marker.encode()
    if not 4 <= len(pattern) <= 512:
        raise ValueError("Expected a marker of 4 to 512 bytes")
    count = data.count(pattern)
    matches = []
    start = 0
    for _ in range(min(limit, count)):
        offset = data.index(pattern, start)
        matches.append({"offset": offset, "length": len(pattern)})
        start = offset + len(pattern)
    return result(
        path,
        matches,
        limit,
        total=count,
        truncated=count > len(matches),
        marker_sha256=_digest(pattern),
    )


@artifact(
    "Verify a prepared macOS process memory slice or byte range against an expected SHA-256. Length zero selects the remainder."
)
def verify_macos_process_memory(
    path: str, expected_sha256: str, cursor: int = 0, length: int = 0
) -> dict:
    data = read_bytes(path)
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256):
        raise ValueError("Expected a SHA-256 digest")
    end = cursor + length if length else len(data)
    if not 0 <= cursor < end <= len(data):
        raise ValueError("Invalid memory range")
    actual = _digest(data[cursor:end])
    return result(
        path,
        [
            {
                "offset": cursor,
                "length": end - cursor,
                "sha256": actual,
                "matches": actual == expected_sha256.lower(),
            }
        ],
        1,
    )


@artifact(
    "Summarize AWS CloudTrail API events and explicit error codes from an uncompressed Records export."
)
def analyze_aws_cloudtrail(
    path: str, errors_only: bool = False, limit: int = 100
) -> dict:
    events = _export(path, "Records")
    rows: list[dict] = []
    errors = 0
    for index, event in enumerate(events, 1):
        identity = event.get("userIdentity", {})
        if not isinstance(identity, dict):
            raise TypeError("Invalid user identity")
        error = _field(event, "errorCode")
        errors += bool(error)
        row = {
            "record": index,
            "utc": _utc(_field(event, "eventTime", required=True)),
            "service": _field(event, "eventSource", required=True),
            "action": _field(event, "eventName", required=True),
            "region": _field(event, "awsRegion"),
            "source_ip": _field(event, "sourceIPAddress"),
            "identity_type": _field(identity, "type"),
            "error_code": error or None,
        }
        if row["utc"] is None:
            raise ValueError("CloudTrail timestamps require an offset")
        if error or not errors_only:
            rows.append(row)
    return result(
        path, rows, limit, event_count=len(events), events_with_error_code=errors
    )


@artifact(
    "Query a normalized, offline Tanium Recorder export by event type, host or process basename. Omit arguments and payloads."
)
def query_tanium_recorder(
    path: str, event_type: str = "", host: str = "", process: str = "", limit: int = 100
) -> dict:
    rows: list[dict] = []
    for index, item in enumerate(_export(path), 1):
        kind = _field(item, "event_type", "Event Type", required=True)
        endpoint = _field(item, "host", "Computer Name")
        name = _field(item, "process_name", "Process Name")
        if name and not re.fullmatch(r"[\w.()+ -]{1,128}", name):
            raise ValueError("Expected a process basename")
        stamp = _field(item, "timestamp", "Timestamp", required=True)
        utc = _utc(stamp)
        pid = _pid(item)
        if (
            (event_type and kind != event_type)
            or (host and host != endpoint)
            or (process and process != name)
        ):
            continue
        rows.append(
            {
                "record": index,
                "timestamp": stamp,
                "utc": utc,
                "event_type": kind,
                "host": endpoint,
                "process_name": name,
                "pid": pid,
            }
        )
    return result(path, rows, limit)


@artifact(
    "Read process environment variable names from an offline NUL-delimited or line-based KEY=value export. Values are omitted."
)
def list_process_environment(path: str, limit: int = 100) -> dict:
    data = read_bytes(path)
    delimiter = b"\0" if b"\0" in data else b"\n"
    if data.count(delimiter) > MAX_ROWS:
        raise ValueError("Too many environment entries")
    keys: Counter[str] = Counter()
    for item in data.split(delimiter):
        if not item:
            continue
        key, separator, _ = item.partition(b"=")
        if not separator or not re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]{0,254}", key):
            raise ValueError("Invalid environment entry")
        keys[key.decode("ascii")] += 1
    if not keys or sum(keys.values()) > MAX_ROWS:
        raise ValueError("Expected a bounded environment export")
    return result(
        path, [{"name": name, "occurrences": n} for name, n in keys.items()], limit
    )


@artifact(
    "List names, versions and publishers from offline package, Windows software or macOS SPApplicationsDataType exports."
)
def list_installed_software(path: str, limit: int = 100) -> dict:
    rows: list[dict] = []
    for index, item in enumerate(_export(path, "SPApplicationsDataType"), 1):
        rows.append(
            {
                "record": index,
                "name": _field(
                    item, "name", "Name", "DisplayName", "_name", required=True
                ),
                "version": _field(item, "version", "Version", "DisplayVersion"),
                "publisher": _field(item, "publisher", "Publisher"),
            }
        )
    return result(path, rows, limit)


def _lines(data):
    if b"\x00" in data or data.count(b"\n") + int(not data.endswith(b"\n")) > MAX_ROWS:
        raise ValueError("Invalid or oversized line export")
    return data.decode("utf-8-sig").split("\n")


def _directives(data):
    parts: list[str] = []
    for number, line in enumerate(_lines(data), 1):
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if not parts:
            start = number
        if line.endswith("\\"):
            parts.append(line[:-1])
            continue
        yield start, " ".join([*parts, line])
        parts.clear()
    if parts:
        raise ValueError("Incomplete unit line continuation")


@artifact(
    "Parse one offline systemd unit or drop-in. Preserve repeated directives and empty assignments, with value hashes and simple executable paths."
)
def parse_systemd_units(path: str, limit: int = 100) -> dict:
    section = None
    rows: list[dict] = []
    for number, line in _directives(read_bytes(path)):
        if re.fullmatch(r"\[[A-Za-z][\w.-]{0,127}\]", line):
            section = line[1:-1]
            continue
        key, separator, value = line.partition("=")
        key = key.strip()
        if (
            not section
            or not separator
            or not re.fullmatch(r"[A-Za-z][\w.-]{0,127}", key)
        ):
            raise ValueError("Invalid unit directive")
        value = value.strip()
        row = {
            "section": section,
            "directive": key,
            "line": number,
            "empty": not value,
            "value_sha256": _digest(value.encode()),
        }
        if key.startswith("Exec"):
            match = re.match(r"[-@:+!]*(/[\w./+-]{1,255})(?:\s|$)", value)
            if match:
                row["executable"] = match.group(1)
        rows.append(row)
    if not rows or len(rows) > MAX_ROWS:
        raise ValueError("Expected a bounded list of unit directives")
    return result(path, rows, limit)


def _startup_candidate(name):
    return name in ("sitecustomize.py", "usercustomize.py") or (
        not name.startswith(".") and name.endswith((".pth", ".start"))
    )


def _startup_entries(name, data):
    if name.endswith(".py"):
        yield {"kind": "customization_module"}
        return
    for number, raw in enumerate(_lines(data), 1):
        line = raw.rstrip("\r")
        if not line.strip() or line.startswith("#"):
            continue
        if name.endswith(".start"):
            if not re.fullmatch(
                r"[^\W\d]\w*(?:\.[^\W\d]\w*)*:[^\W\d]\w*(?:\.[^\W\d]\w*)*", line
            ):
                raise ValueError("Invalid startup entry point")
            kind = "entry_point"
        elif line.startswith(("import ", "import\t")):
            kind = "pth_import"
        else:
            continue
        yield {"kind": kind, "line": number, "line_sha256": _digest(line.encode())}


@artifact(
    "Scan a captured site-packages directory or one .pth, .start, sitecustomize.py or usercustomize.py file without importing code."
)
def scan_site_packages_autorun_modules(path: str, limit: int = 100) -> dict:
    root = _safe_resolve(path)
    if not root.is_dir():
        data = read_bytes(path)
        if not _startup_candidate(root.name):
            raise ValueError("Unsupported startup filename")
        return result(path, list(_startup_entries(root.name, data)), limit)
    entries = list(islice(root.iterdir(), 4097))
    if len(entries) > 4096:
        raise ValueError("Too many directory entries")
    remaining = MAX_BYTES
    scanned = skipped = total = 0
    rows: list[dict] = []
    for entry in sorted(entries):
        if not _startup_candidate(entry.name):
            continue
        if entry.is_symlink() or not entry.is_file():
            skipped += 1
            continue
        if scanned == 256:
            raise ValueError("Too many startup files")
        data = read_bytes(str(entry), remaining)
        remaining -= len(data)
        scanned += 1
        digest = _digest(data)
        for item in _startup_entries(entry.name, data):
            total += 1
            if total > MAX_ROWS:
                raise ValueError("Too many startup entries")
            if len(rows) < limit:
                rows.append({"file": entry.name, "file_sha256": digest, **item})
    return {
        "source": {"directory": str(root.relative_to(_safe_resolve(".")))},
        "scanned_files": scanned,
        "skipped_links_or_nonfiles": skipped,
        "total": total,
        "records": rows,
        "truncated": total > len(rows),
    }
