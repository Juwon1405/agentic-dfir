import hashlib
import json
import struct
from datetime import datetime, timezone

import pytest

import dfir_mcp


@pytest.fixture
def evidence(tmp_path, monkeypatch):
    home = tmp_path / "tree"
    home.mkdir()
    monkeypatch.setattr(dfir_mcp, "EVIDENCE_ROOT", home)
    return home


def call(name, **values):
    return dfir_mcp.call_tool(name, values)


def test_tree_search_and_content(evidence):
    nested = evidence / "nested"
    nested.mkdir()
    raw = b"first\nSecond\nthird"
    (nested / "note.txt").write_bytes(raw)
    (nested / "icon.pdf").write_bytes(b"\x89PNG\r\n\x1a\n\0")
    (evidence / "link").symlink_to(nested)
    (evidence / "secret").symlink_to(evidence.parent)
    tree = call("list_evidence_tree", path=".")
    assert [r["path"] for r in tree["records"]] == [
        "nested",
        "nested/icon.pdf",
        "nested/note.txt",
    ]
    assert call("find_evidence_files", path=".", contains="NOTE")["total"] == 1
    data = call("search_evidence_content", path=".", contains="second")
    assert data["skipped_files"] == 1 and not data["complete"]
    assert data["records"] == [
        {
            "path": "nested/note.txt",
            "line": 2,
            "line_sha256": hashlib.sha256(b"Second\n").hexdigest(),
        }
    ]
    page = call("read_evidence_text", path="nested/note.txt", start_line=2, limit=1)
    assert page["records"][0]["text"] == "Second" and page["more_lines"]
    assert page["source"]["sha256"] == hashlib.sha256(raw).hexdigest()
    assert (
        call("detect_extension_mismatch", path="nested/icon.pdf")["records"][0][
            "mismatch"
        ]
        is True
    )
    assert (
        call("detect_extension_mismatch", path="nested/note.txt")["records"][0][
            "mismatch"
        ]
        is None
    )


@pytest.mark.parametrize(
    "name",
    [
        "find_evidence_files",
        "read_evidence_text",
        "list_evidence_tree",
        "search_evidence_content",
        "parse_email_archive",
        "detect_extension_mismatch",
        "validate_sigma_rule",
        "extract_webroot_mft_timeline",
        "report_log_coverage",
        "correlate_web_requests_to_processes",
    ],
)
def test_escape(name, evidence):
    args = {k: "../untrusted" for k in dfir_mcp._REGISTRY[name].schema["required"]}
    with pytest.raises(dfir_mcp.PathTraversalAttempt):
        call(name, **args)


def test_email_bodies_excluded(evidence):
    msg = b"Subject: Newsletter\nTo: reader@example.test\n\nPrivate message.\n"
    (evidence / "inbox").write_bytes(
        (b"From sender@example.test Fri Jul  3 00:00:00 2026\n" + msg) * 2
    )
    (evidence / "mail").write_bytes(msg)
    for path, count in [("inbox", 2), ("mail", 1)]:
        data = call("parse_email_archive", path=path)
        assert data["total"] == count and "Private" not in json.dumps(data)


def test_rule_subset(evidence):
    rule = evidence / "rule.yml"
    rule.write_text(
        "title: Example\nlogsource: {product: windows}\ndetection: {selection: {EventID: 99}, condition: selection}\n"
    )
    assert call("validate_sigma_rule", path="rule.yml")["valid"]
    for suffix in [
        "title: Duplicate",
        "detection: &ref [*ref]",
        "detection: {condition: missing}",
    ]:
        rule.write_text(
            rule.read_text().splitlines()[0]
            + "\nlogsource: {product: windows}\n"
            + suffix
        )
        assert not call("validate_sigma_rule", path="rule.yml")["valid"]


def test_coverage_and_correlation(evidence):
    data = "#Fields: date time cs-method c-ip cs-uri-stem sc-status\n2026-04-01 00:00:01 GET 192.0.2.1 /a 200\n#Fields: sc-status c-ip cs-uri-stem cs-method date time\n303 192.0.2.1 /b GET 2026-04-01 02:00:01\nshort\n"
    (evidence / "web.log").write_text(data)
    (evidence / "process.csv").write_text(
        "time,Image\n2026-04-01T02:00:00+02:00,example\n2026-04-01T03:00:01Z,other\n"
    )
    result = call("report_log_coverage", path="web.log")
    assert (
        result["dated"] == 2
        and result["undated"] == 1
        and result["records"][0]["seconds"] == 7200
    )
    report = call("analyze_web_access_log", access_log="web.log", log_format="iis_w3c")
    assert report["malformed_lines"] == 1 and not report["complete"]
    result = call(
        "correlate_web_requests_to_processes",
        request_path="web.log",
        process_path="process.csv",
        window_seconds=1,
    )
    assert result["total"] == 1 and result["records"][0]["delta_seconds"] == -1
    assert result["records"][0]["request"] == 2 and result["undated_requests"] == 1


def _segment(name, parent):
    record = bytearray(1024)
    struct.pack_into("<4sHH", record, 0, b"FILE", 48, 3)
    struct.pack_into("<HHHHII", record, 16, 1, 1, 56, 1, 384, 1024)
    record[48:54] = b"AA\x00\x00\x00\x00"
    record[510:512] = record[1022:1024] = b"AA"
    struct.pack_into("<II8xIH", record, 56, 0x10, 96, 72, 24)
    dt = datetime(2026, 4, 1, tzinfo=timezone.utc)
    stamp = (
        int((dt - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10000000
    )
    struct.pack_into("<QQQQ", record, 80, stamp, stamp, stamp, stamp)
    b = name.encode("utf-16-le")
    struct.pack_into("<II8xIH", record, 152, 0x30, 160, 66 + len(b), 24)
    struct.pack_into("<Q", record, 176, parent + (1 << 48))
    record[240:242] = bytes([len(name), 1])
    record[242 : 242 + len(b)] = b
    struct.pack_into("<I", record, 312, 0xFFFFFFFF)
    return record


def test_ntfs_time_filter_and_fixups(evidence):
    broken = _segment("broken", 0)
    broken[510] = 0
    (evidence / "table").write_bytes(
        _segment("www", 5) + _segment("guide.txt", 0) + broken
    )
    window = {"start": "2026-03-31T23:00:00Z", "end": "2026-04-01T00:00:00Z"}
    items = call(
        "extract_mft_timeline", mft_path="table", path_contains="GUIDE", **window
    )
    assert items["items"][0]["path"] == "www\\guide.txt"
    assert items["skipped_records"] == 1 and not items["complete"]
    assert (
        call("extract_webroot_mft_timeline", path="table", webroot="www", **window)[
            "total"
        ]
        == 2
    )
    (evidence / "table.csv").write_text(
        "EntryNumber,ParentPath,FileName,Created0x10\n3,www,data,2026-04-01T00:00:00Z\n4,www2,data,2026-04-01T00:00:00Z\n"
    )
    data = call(
        "extract_webroot_mft_timeline", path="table.csv", webroot="www", **window
    )
    assert data["total"] == 1 and data["items"][0]["entry"] == "3"
    assert (
        call("extract_mft_timeline", mft_path="table", cursor=0, limit=1, **window)[
            "cursor_next"
        ]
        == 1
    )
    assert (
        call("extract_mft_timeline", mft_path="table", start="?", end="?")["error"]
        == "bad_time_format"
    )


def test_malformed_structured_inputs(evidence):
    for data in ['{"time":"x","time":"y"}', '["invalid"]', "Time,Time\n1,2"]:
        (evidence / "events.jsonl").write_text(data)
        with pytest.raises(ValueError):
            call("report_log_coverage", path="events.jsonl")
