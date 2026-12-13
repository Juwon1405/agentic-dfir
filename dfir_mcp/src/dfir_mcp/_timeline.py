from __future__ import annotations

import bisect
import itertools
import re
import struct
from datetime import datetime, timedelta, timezone

from . import _safe_resolve, _sha256
from ._artifacts import artifact, checked, read_bytes, records, result

UTC = timezone.utc


def _stamp(value):
    try:
        text = str(value).strip()
        text = re.sub(
            r"(\.\d{1,6})\d*(?=Z$|[+-]\d{2}:\d{2}$|$)",
            lambda m: m[1].ljust(7, "0"),
            text,
        )
        dt = datetime.fromisoformat(
            text[:-1] + "+00:00" if text.endswith("Z") else text
        )
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def _event_time(row):
    for field in (
        "timestamp",
        "time",
        "TimeCreated",
        "UtcTime",
        "eventTime",
        "@timestamp",
        "DateTime",
    ):
        if row.get(field):
            return _stamp(row[field])
    return None


def _inputs(path):
    if path.lower().endswith((".csv", ".tsv", ".json", ".jsonl", ".ndjson")):
        return [(_event_time(row), n) for n, row in enumerate(records(path), 1)]
    pairs = []
    fields = []
    for n, line in enumerate(read_bytes(path).decode("utf-8-sig").splitlines(), 1):
        if line.lower().startswith("#fields:"):
            fields = line.lower().split()[1:]
        elif line.strip() and not line.startswith("#"):
            row = w3c(line, fields)
            pairs.append((_stamp(row.get("date", "") + " " + row.get("time", "")), n))
    return pairs


def w3c(line, fields):
    parts = line.split()
    if not fields or len(set(fields)) != len(fields) or len(parts) != len(fields):
        return {}
    return dict(zip(fields, parts))


@artifact(
    "Measure timestamp coverage and gaps in a structured event export or W3C log with a fields header."
)
def report_log_coverage(path: str, gap_seconds: int = 3600, limit: int = 100) -> dict:
    entries = _inputs(path)
    times = sorted(dt for dt, _ in entries if dt is not None)
    gaps = [
        {
            "after": a.isoformat(),
            "before": b.isoformat(),
            "seconds": (b - a).total_seconds(),
        }
        for a, b in itertools.pairwise(times)
        if (b - a).total_seconds() > gap_seconds
    ]
    return result(
        path,
        gaps,
        limit,
        first=times[0].isoformat() if times else None,
        last=times[-1].isoformat() if times else None,
        dated=len(times),
        undated=len(entries) - len(times),
        complete=bool(times) and len(entries) == len(times),
    )


@artifact(
    "Find process starts close to web requests by timestamp. Proximity alone does not establish causation."
)
def correlate_web_requests_to_processes(
    request_path: str, process_path: str, window_seconds: int = 5, limit: int = 100
) -> dict:
    requests = _inputs(request_path)
    processes = records(process_path)
    if window_seconds > 86400:
        raise ValueError("Use a window of at most one day")
    times = sorted(
        (dt, i)
        for i, row in enumerate(processes)
        if (dt := _event_time(row)) is not None
    )
    starts = [t.timestamp() for t, _ in times]
    matches: list[dict] = []
    total = 0
    skipped = sum(dt is None for dt, _ in requests)
    for dt, n in requests:
        if dt is None:
            continue
        left = bisect.bisect_left(starts, dt.timestamp() - window_seconds)
        right = bisect.bisect_right(starts, dt.timestamp() + window_seconds)
        total += right - left
        for t, i in times[left : min(right, left + limit - len(matches))]:
            proc = processes[i]
            matches.append(
                {
                    "request": n,
                    "process_record": i + 1,
                    "request_time": dt.isoformat(),
                    "process_time": t.isoformat(),
                    "delta_seconds": (t - dt).total_seconds(),
                    "image": str(
                        proc.get("Image") or proc.get("image") or proc.get("name") or ""
                    )[:256],
                }
            )
    output = result(
        request_path,
        matches,
        limit,
        process_sha256=_sha256(checked(process_path)),
        undated_requests=skipped,
        undated_processes=len(processes) - len(times),
        complete=not skipped and len(times) == len(processes),
    )
    output.update(total=total, truncated=total > len(output["records"]))
    return output


def _filetime(value):
    if not value:
        return None
    try:
        return (
            datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=value // 10)
        ).isoformat()
    except OverflowError:
        return None


def _entry(data):
    raw = bytearray(data)
    offset, count = struct.unpack_from("<HH", raw, 4)
    first, flags, used, allocated = struct.unpack_from("<HHII", raw, 20)
    if (
        raw[:4] != b"FILE"
        or allocated != len(raw)
        or not (42 <= offset < first < used <= allocated)
    ):
        raise ValueError("Bad file record")
    if count < 2 or offset + count * 2 > first or (count - 1) * 512 != allocated:
        raise ValueError("Unsupported fixup array")
    for i in range(1, count):
        end = 512 * i
        if raw[end - 2 : end] != raw[offset : offset + 2]:
            raise ValueError("Incomplete record")
        raw[end - 2 : end] = raw[offset + i * 2 : offset + i * 2 + 2]
    fields = {}
    names = []
    pos = first
    while pos + 4 <= used:
        kind = struct.unpack_from("<I", raw, pos)[0]
        if kind == 0xFFFFFFFF:
            break
        if pos + 24 > used:
            raise ValueError("Short attribute")
        size = struct.unpack_from("<I", raw, pos + 4)[0]
        if size < 24 or size % 8 or pos + size > used:
            raise ValueError("Bad attribute length")
        if raw[pos + 8] == 0 and kind in {0x10, 0x30}:
            length, rel = struct.unpack_from("<IH", raw, pos + 16)
            if rel < 24 or rel + length > size:
                raise ValueError("Bad attribute bounds")
            buf = raw[pos + rel : pos + rel + length]
            if kind == 0x10 and len(buf) >= 32:
                created, modified, changed, accessed = struct.unpack_from("<QQQQ", buf)
                fields = {
                    "created": _filetime(created),
                    "modified": _filetime(modified),
                    "changed": _filetime(changed),
                    "accessed": _filetime(accessed),
                }
            if kind == 0x30 and len(buf) >= 66:
                end = 66 + buf[64] * 2
                if end > len(buf) or end == 66:
                    raise ValueError("Bad name length")
                ref = struct.unpack_from("<Q", buf)[0]
                names.append(
                    (
                        buf[65] == 2,
                        ref & ((1 << 48) - 1),
                        ref >> 48,
                        buf[66:end].decode("utf-16-le"),
                    )
                )
        pos += size
    else:
        raise ValueError("Missing end marker")
    if not names:
        return None
    _, parent, seq, name = min(names)
    return {
        **fields,
        "name": name,
        "parent": parent,
        "parent_sequence": seq,
        "sequence": struct.unpack_from("<H", raw, 16)[0],
        "in_use": bool(flags & 1),
    }


def _ntfs(p):
    rows = {}
    rejected = 0
    with p.open("rb") as stream:
        header = stream.read(32)
        if len(header) != 32 or header[:4] != b"FILE":
            raise ValueError("Expected raw NTFS file records or a CSV export")
        size = struct.unpack_from("<I", header, 28)[0]
        if size not in (1024, 2048, 4096):
            raise ValueError("Unsupported NTFS record size")
        stream.seek(0)
        length = p.stat().st_size
        if length > size * 300000:
            raise ValueError("Use a filtered CSV for larger tables")
        for index in range((length + size - 1) // size):
            block = stream.read(size)
            try:
                record = _entry(block)
            except (ValueError, struct.error, IndexError):
                rejected += 1
                continue
            if record:
                rows[index] = record
    if not rows and rejected:
        raise ValueError("No readable named records")
    for index, record in rows.items():
        segments = [record["name"]]
        seen = {index}
        node = record
        while node["parent"] not in seen and len(seen) < 128:
            parent = rows.get(node["parent"])
            if (
                not parent
                or node["parent_sequence"] != parent["sequence"]
                or node["parent"] == 5
            ):
                break
            seen.add(node["parent"])
            segments.append(parent["name"])
            node = parent
        record.update(
            path="\\".join(reversed(segments)),
            entry=index,
            path_complete=node["parent"] == 5,
        )
    return list(rows.values()), rejected


def _table(path):
    p = checked(path)
    with p.open("rb") as stream:
        raw = stream.read(4) == b"FILE"
    if raw:
        rows, skipped = _ntfs(p)
        return rows, skipped, "ntfs"
    csv_path = p if p.suffix.lower() in {".csv", ".tsv"} else p.with_suffix(".csv")
    csv_path = _safe_resolve(str(csv_path))
    if not csv_path.is_file():
        raise FileNotFoundError("Missing MFT export")
    rows = []
    for row in records(str(csv_path)):
        rows.append(
            {
                "entry": row.get("Entry") or row.get("EntryNumber"),
                "path": (
                    str(row.get("ParentPath") or "")
                    + "\\"
                    + str(row.get("FileName") or "")
                ).strip("\\"),
                "created": row.get("Created0x10") or row.get("Created"),
                "modified": row.get("LastModified0x10"),
                "accessed": row.get("LastAccess0x10"),
            }
        )
    return rows, 0, "csv"


def _normalize(name):
    return re.sub(r"[/\\]+", "/", name).strip("/").casefold()


def mft(path, start, end, cursor, limit, path_contains="", webroot=""):
    p = checked(path)
    start_dt, end_dt = _stamp(start), _stamp(end)
    if not start_dt or not end_dt or start_dt > end_dt:
        return {"error": "bad_time_format"}
    try:
        rows, skipped, kind = _table(path)
    except FileNotFoundError:
        return {"error": "mft_csv_missing"}
    root = _normalize(webroot)
    wanted = _normalize(path_contains)
    matched = []
    for rec in rows:
        name = _normalize(rec["path"])
        if root and not (
            "/" + root + "/" in "/" + name + "/" and ".." not in name.split("/")
        ):
            continue
        if wanted and wanted not in name:
            continue
        created = _stamp(rec.get("created"))
        if created and start_dt <= created <= end_dt:
            matched.append(rec)
    n = cursor + limit
    source = (
        p
        if kind == "ntfs" or p.suffix.lower() in {".csv", ".tsv"}
        else checked(str(p.with_suffix(".csv")))
    )
    return {
        "source": {
            "path": str(source.relative_to(_safe_resolve("."))),
            "sha256": _sha256(source),
        },
        "format": kind,
        "skipped_records": skipped,
        "complete": skipped == 0,
        "window": {"start": start, "end": end},
        "total": len(matched),
        "cursor_next": n if n < len(matched) else None,
        "items": matched[cursor:n],
    }


@artifact(
    "List NTFS creation events under a specified web root during an inclusive ISO 8601 time window."
)
def extract_webroot_mft_timeline(
    path: str, webroot: str, start: str, end: str, cursor: int = 0, limit: int = 100
) -> dict:
    checked(path)
    if not _normalize(webroot) or ".." in _normalize(webroot).split("/"):
        raise ValueError("Specify a web root")
    return mft(path, start, end, cursor, limit, webroot=webroot)
