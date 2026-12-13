from __future__ import annotations

import hashlib
import io
import os
import stat
from email import policy
from email.parser import BytesHeaderParser
from pathlib import Path, PurePosixPath

from . import _safe_resolve
from ._artifacts import artifact, checked, read_bytes, result
from ._v07_sigma import _compile

MAX_ENTRIES = 20000
MAX_SCAN = 32 * 1024 * 1024
MAX_FILE = 2 * 1024 * 1024


def _walk(path):
    folder = _safe_resolve(path)
    if not folder.is_dir():
        raise NotADirectoryError("Expected an evidence directory")
    root = _safe_resolve(".")
    pending = [folder]
    count = 0
    while pending:
        current = pending.pop()
        with os.scandir(current) as stream:
            entries = []
            for item in stream:
                count += 1
                if count > MAX_ENTRIES:
                    raise ValueError(
                        "Directory entry limit reached. Select a smaller subtree"
                    )
                entries.append(item)
        for item in sorted(entries, key=lambda e: e.name):
            if item.is_symlink():
                continue
            info = item.stat(follow_symlinks=False)
            p = _safe_resolve(str(Path(item.path).relative_to(root)))
            is_dir = stat.S_ISDIR(info.st_mode)
            if is_dir:
                pending.append(p)
            elif not stat.S_ISREG(info.st_mode):
                continue
            yield (
                p,
                {
                    "path": p.relative_to(root).as_posix(),
                    "type": "directory" if is_dir else "file",
                    "size": None if is_dir else info.st_size,
                },
            )


def _page(rows, limit, **meta):
    return {
        "records": rows[:limit],
        "total": len(rows),
        "truncated": len(rows) > limit,
        **meta,
    }


@artifact(
    "List regular files and directories below a collection path, skipping symbolic links."
)
def list_evidence_tree(path: str, limit: int = 100) -> dict:
    return _page([row for _, row in _walk(path)], limit)


@artifact("Find files by a literal case-insensitive substring in their relative paths.")
def find_evidence_files(path: str, contains: str, limit: int = 100) -> dict:
    if not contains.strip():
        raise ValueError("Provide a path fragment")
    return _page(
        [
            row
            for _, row in _walk(path)
            if row["type"] == "file" and contains.casefold() in row["path"].casefold()
        ],
        limit,
    )


@artifact(
    "Preview numbered UTF-8 text lines from a single file, starting at the one-based line number."
)
def read_evidence_text(path: str, start_line: int = 1, limit: int = 100) -> dict:
    if start_line < 1:
        raise ValueError("Start at line 1 or later")
    raw = read_bytes(path)
    if b"\0" in raw:
        raise ValueError("Expected UTF-8 text")
    lines = raw.decode("utf-8-sig").splitlines()
    subset = lines[start_line - 1 : start_line - 1 + limit]
    rows = [
        {"line": n, "text": s[:512], "clipped": len(s) > 512}
        for n, s in enumerate(subset, start_line)
    ]
    return result(
        path,
        rows,
        limit,
        lines=len(lines),
        more_lines=start_line - 1 + len(subset) < len(lines),
    )


@artifact(
    "Locate literal text in small UTF-8 files. Return line numbers and line digests without message bodies."
)
def search_evidence_content(path: str, contains: str, limit: int = 100) -> dict:
    if not contains.strip() or len(contains) > 256:
        raise ValueError("Provide a literal of 1 to 256 characters")
    hits: list[dict] = []
    skipped = scanned = used = 0
    for _, row in _walk(path):
        if row["type"] != "file":
            continue
        if row["size"] > MAX_FILE or used + row["size"] > MAX_SCAN:
            skipped += 1
            continue
        data = read_bytes(row["path"], MAX_FILE)
        used += len(data)
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            skipped += 1
            continue
        if b"\0" in data:
            skipped += 1
            continue
        scanned += 1
        for i, line in enumerate(io.BytesIO(data), 1):
            if contains.casefold() in line.decode().casefold():
                if len(hits) == limit:
                    return {
                        "records": hits,
                        "truncated": True,
                        "scanned_files": scanned,
                        "skipped_files": skipped,
                        "complete": False,
                    }
                hits.append(
                    {
                        "path": row["path"],
                        "line": i,
                        "line_sha256": hashlib.sha256(line).hexdigest(),
                    }
                )
    return {
        "records": hits,
        "truncated": False,
        "scanned_files": scanned,
        "skipped_files": skipped,
        "complete": skipped == 0,
    }


_SIGNATURES = {
    b"MZ": {".exe", ".dll", ".sys", ".scr", ".com", ".efi", ".ocx"},
    b"\x7fELF": {"", ".so", ".elf", ".bin"},
    b"%PDF-": {".pdf"},
    b"\x89PNG\r\n\x1a\n": {".png"},
    b"\xff\xd8\xff": {".jpg", ".jpeg", ".jfif"},
    b"SQLite format 3\x00": {".db", ".db3", ".sqlite", ".sqlite3", ""},
    b"PK\x03\x04": {
        ".zip",
        ".docx",
        ".pptx",
        ".xlsx",
        ".jar",
        ".apk",
        ".odt",
        ".epub",
        ".whl",
    },
    b"ElfFile\x00": {".evtx"},
}


@artifact(
    "Compare one file signature with common filename extensions and report a heuristic mismatch."
)
def detect_extension_mismatch(path: str) -> dict:
    p = checked(path)
    with p.open("rb") as stream:
        head = stream.read(16)
    known = next(
        (exts for prefix, exts in _SIGNATURES.items() if head.startswith(prefix)), None
    )
    suffix = PurePosixPath(p.name).suffix.casefold()
    return result(
        path,
        [
            {
                "extension": suffix,
                "expected": sorted(known or []),
                "mismatch": suffix not in known if known else None,
            }
        ],
        1,
    )


@artifact("Read message headers from EML or mbox. Exclude bodies and attachments.")
def parse_email_archive(path: str, limit: int = 100) -> dict:
    raw = read_bytes(path)
    rows = []
    start = 0
    is_box = raw.startswith(b"From ")
    while start < len(raw):
        end = raw.find(b"\nFrom ", start) + 1 if is_box else len(raw)
        end = end or len(raw)
        chunk = raw[start : min(end, start + 65536)]
        headers = BytesHeaderParser(policy=policy.default).parsebytes(chunk)
        item = {
            key: str(headers[key])[:400]
            for key in ("Date", "Message-ID", "Subject", "From", "To")
            if key in headers
        }
        if not item:
            raise ValueError("Missing message headers")
        rows.append({"offset": start, **item})
        if len(rows) > 10000:
            raise ValueError("Split the mailbox into smaller files")
        start = end
    if not rows:
        raise ValueError("Empty archive")
    return result(path, rows, limit, format="mbox" if is_box else "eml")


@artifact(
    "Check a local Sigma YAML rule against the detection subset supported by match_sigma_rules without executing it."
)
def validate_sigma_rule(path: str) -> dict:
    import yaml

    class Loader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            obj = super().construct_mapping(node, deep)
            if len(node.value) != len(obj):
                raise ValueError("Duplicate entry")
            return obj

    data = read_bytes(path, 262144)
    try:
        if any(
            isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken))
            for token in yaml.scan(data)
        ):
            raise ValueError("Aliases are unsupported")
        rule = yaml.load(data, Loader=Loader)
        if (
            not isinstance(rule, dict)
            or not isinstance(rule.get("title"), str)
            or not rule["title"].strip()
        ):
            raise ValueError("Missing title")
        if not isinstance(rule.get("logsource"), dict) or not rule["logsource"]:
            raise ValueError("Missing logsource")
        _, fields = _compile(rule.get("detection"))
    except (TypeError, ValueError, RecursionError, yaml.YAMLError):
        return result(
            path,
            [],
            1,
            valid=False,
            reason="Invalid YAML, duplicate key, missing metadata or unsupported detection expression",
        )
    return result(path, [{"fields": sorted(fields)}], 1, valid=True)
