import hashlib
import json

import pytest

TOOLS = (
    "inspect_macos_unified_log",
    "query_macos_unified_log",
    "decode_macos_unified_log",
    "analyze_macos_screen_sharing",
    "search_macos_process_memory",
    "verify_macos_process_memory",
    "analyze_aws_cloudtrail",
    "parse_systemd_units",
    "query_tanium_recorder",
    "list_process_environment",
    "list_installed_software",
    "scan_site_packages_autorun_modules",
)


@pytest.fixture
def evidence(tmp_path, monkeypatch):
    import dfir_mcp

    root = tmp_path / "artifacts"
    root.mkdir()
    monkeypatch.setattr(dfir_mcp, "EVIDENCE_ROOT", root)
    return root


def call(name, path, **args):
    import dfir_mcp

    return dfir_mcp.call_tool(name, {"path": path, **args})


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize("name", TOOLS)
def test_platform_paths_and_input_bounds(name, evidence):
    import dfir_mcp

    args = {
        "search_macos_process_memory": {"marker": "demo"},
        "verify_macos_process_memory": {"expected_sha256": "0" * 64},
    }.get(name, {})
    outside = evidence.parent / "other.pth"
    outside.write_bytes(b"demo")
    (evidence / "link.pth").symlink_to(outside)
    for path in ["../other.pth", str(outside), "link.pth"]:
        with pytest.raises(dfir_mcp.PathTraversalAttempt):
            call(name, path, **args)
    with (evidence / "large.pth").open("wb") as stream:
        stream.truncate(16 * 1024 * 1024 + 1)
    with pytest.raises(ValueError, match="limit"):
        call(name, "large.pth", **args)


def test_unified_log_filters_clues_time_and_digest(evidence):
    rows = [
        {
            "timestamp": "2026-09-10 00:12:01.123456+0900",
            "processImagePath": "/example/screensharingd",
            "processID": 101,
            "eventMessage": "Authentication failed [demo] omit-me",
            "subsystem": "example",
        },
        {
            "timestamp": "2026-09-09T16:00:00Z",
            "process": "other",
            "eventMessage": "Authentication failed",
        },
        {
            "timestamp": "2026-09-10 00:00:00",
            "process": "other",
            "subsystem": "com.apple.screensharing.session",
        },
    ]
    path = "log.ndjson"
    source = evidence / path
    source.write_text("\n".join(json.dumps(row) for row in rows))
    inspection = call("inspect_macos_unified_log", path, limit=1)
    assert inspection["records"] == [{"process": "other", "events": 2}]
    assert inspection["total"] == 2 and inspection["truncated"]
    assert inspection["event_count"] == 3
    assert inspection["timestamps_without_offset"] == 1
    assert inspection["first_utc"] == "2026-09-09T15:12:01.123456Z"
    assert inspection["last_utc"] == "2026-09-09T16:00:00.000000Z"
    decoded = call("decode_macos_unified_log", path)
    assert decoded["source"]["sha256"] == digest(source.read_bytes())
    assert decoded["records"][0]["message_sha256"] == digest(
        rows[0]["eventMessage"].encode()
    )
    assert decoded["records"][0]["pid"] == 101
    assert decoded["records"][2]["utc"] is None
    assert "omit-me" not in json.dumps(decoded)
    matches = call(
        "query_macos_unified_log",
        path,
        process="screensharingd",
        subsystem="example",
        contains="[demo]",
    )
    assert matches["records"] == decoded["records"][:1]
    assert call("query_macos_unified_log", path, contains=".*")["total"] == 0
    source.write_text(json.dumps(rows))
    screen = call("analyze_macos_screen_sharing", path)
    assert [row["record"] for row in screen["records"]] == [1, 3]
    assert [row["message_clues"] for row in screen["records"]] == [
        ["authentication_failed"],
        [],
    ]
    assert "omit-me" not in json.dumps(screen)


def test_prepared_memory_offsets_and_range_verification(evidence):
    path = "image.bin"
    marker = "demo✓"
    pattern = marker.encode()
    raw = b"\x01\x00" + pattern + b"omit-me" + pattern
    (evidence / path).write_bytes(raw)
    found = call("search_macos_process_memory", path, marker=marker, limit=1)
    assert found["records"] == [{"offset": 2, "length": len(pattern)}]
    assert found["total"] == 2 and found["truncated"]
    assert found["marker_sha256"] == digest(pattern)
    assert "demo" not in json.dumps(found) and "omit-me" not in json.dumps(found)
    assert call("search_macos_process_memory", path, marker="absent")["total"] == 0
    verify = "verify_macos_process_memory"
    verified = call(
        verify, path, cursor=2, length=len(pattern), expected_sha256=digest(pattern)
    )
    assert verified["records"][0]["matches"]
    assert call(verify, path, expected_sha256=digest(raw).upper())["records"][0][
        "matches"
    ]
    assert not call(verify, path, expected_sha256="0" * 64)["records"][0]["matches"]
    with pytest.raises(ValueError):
        call(verify, path, cursor=len(raw), expected_sha256="0" * 64)
    with pytest.raises(ValueError):
        call(verify, path, expected_sha256="short")
    with pytest.raises(ValueError):
        call("search_macos_process_memory", path, marker="")


def test_cloudtrail_error_codes_only(evidence):
    event = {
        "eventTime": "2026-09-09T00:00:00Z",
        "eventName": "ListBuckets",
        "eventSource": "s3.amazonaws.com",
        "userIdentity": {"type": "IAMUser", "accessKeyId": "omit-me"},
        "requestParameters": {"item": "omit-me"},
    }
    (evidence / "events.json").write_text(
        json.dumps({"Records": [event, dict(event, errorCode="AccessDenied")]})
    )
    response = call("analyze_aws_cloudtrail", "events.json", errors_only=True)
    assert response["total"] == response["events_with_error_code"] == 1
    assert response["event_count"] == 2
    assert response["records"][0]["record"] == 2
    assert response["records"][0]["identity_type"] == "IAMUser"
    assert "omit-me" not in json.dumps(response)


def test_recorder_allowlist_and_exact_filter(evidence):
    source = evidence / "recorder.csv"
    source.write_text(
        "Timestamp,Event Type,Computer Name,Process Name,PID,Command Line\n"
        "2026-09-09T00:00:00Z,Process,host-1,editor.exe,41,omit-me\n"
        "2026-09-09T00:00:00Z,File,host-1,editor.exe,41,omit-me\n"
    )
    response = call(
        "query_tanium_recorder",
        source.name,
        event_type="File",
        host="host-1",
        process="editor.exe",
    )
    assert response["total"] == 1
    assert response["records"][0]["record"] == 2
    assert response["records"][0]["pid"] == 41
    assert "omit-me" not in json.dumps(response)
    assert call("query_tanium_recorder", source.name, process="editor")["total"] == 0


def test_process_environment_only_returns_names(evidence):
    source = evidence / "environ"
    source.write_bytes(b"DEMO=omit-me\nVALUE=omit-me\0DEMO=omit-me\0NEXT=\xff\0")
    response = call("list_process_environment", source.name)
    assert response["records"] == [
        {"name": "DEMO", "occurrences": 2},
        {"name": "NEXT", "occurrences": 1},
    ]
    assert "omit-me" not in json.dumps(response)
    source.write_text("DEMO=omit-me\nNEXT=omit-me\n")
    assert call("list_process_environment", source.name)["total"] == 2


@pytest.mark.parametrize(
    "data",
    [
        '[{"name":"demo","version":"1"}]',
        '{"SPApplicationsDataType":[{"_name":"demo","version":"1"}]}',
        "DisplayName\tDisplayVersion\tDetails\ndemo\t1\tomit-me",
    ],
)
def test_software_formats(evidence, data):
    (evidence / "software").write_text(data)
    response = call("list_installed_software", "software")
    assert response["records"] == [
        {"name": "demo", "version": "1", "publisher": "", "record": 1}
    ]


def test_unit_continuation_and_empty_assignment(evidence):
    data = "[Service]\nExecStart=\nExecStart=-/demo/task \\\n# ignored\n  omit-me\nEnvironment=EXAMPLE=omit-me\n"
    (evidence / "demo.service").write_text(data)
    rows = call("parse_systemd_units", "demo.service")["records"]
    assert [r["line"] for r in rows] == [2, 3, 6]
    assert rows[0]["empty"]
    assert rows[1]["executable"] == "/demo/task"
    assert rows[1]["value_sha256"] == digest(b"-/demo/task  omit-me")
    assert rows[2]["directive"] == "Environment"
    assert "omit-me" not in json.dumps(rows)


def test_site_static_scan(evidence):
    folder = evidence / "site-packages"
    folder.mkdir()
    (folder / "entry.start").write_text("example.boot:setup\n")
    text = b"# ignore\nfolder\n import ignored\nimport\texample\n"
    (folder / "example.pth").write_bytes(text)
    (folder / "sitecustomize.py").write_text("raise RuntimeError('omit-me')\n")
    (folder / "outside.pth").symlink_to(evidence.parent / "other")
    tool = "scan_site_packages_autorun_modules"
    response = call(tool, folder.name)
    assert response["scanned_files"] == 3
    assert response["skipped_links_or_nonfiles"] == 1
    assert [r["kind"] for r in response["records"]] == [
        "entry_point",
        "pth_import",
        "customization_module",
    ]
    assert response["records"][1]["file_sha256"] == digest(text)
    assert "omit-me" not in json.dumps(response)
    assert call(tool, folder.name, limit=2)["truncated"]
    assert call(tool, "site-packages/example.pth")["records"][0]["line"] == 4
    assert (folder / "example.pth").read_bytes() == text


@pytest.mark.parametrize(
    ("name", "data"),
    [
        *((name, '{"timestamp":"invalid","process":"example"}') for name in TOOLS[:4]),
        ("analyze_aws_cloudtrail", '{"Records":[42]}'),
        ("list_installed_software", '[{"version":"1"}]'),
        ("query_tanium_recorder", '{"timestamp":"2026-01-01T12:00:00Z"}'),
        ("parse_systemd_units", "[Service]\nExecStart=\\"),
        ("list_process_environment", "no-assignments"),
        ("scan_site_packages_autorun_modules", "invalid entry"),
    ],
)
def test_bad_exports_raise(name, data, evidence):
    (evidence / "bad.start").write_text(data)
    with pytest.raises(ValueError):
        call(name, "bad.start")


def test_timestamp_validation_and_fractional_seconds(evidence):
    path = evidence / "events.json"
    path.write_text('{"timestamp":"2026-11-01T00:00:00.1-0700","eventType":"logEvent"}')
    response = call("decode_macos_unified_log", path.name)
    assert response["records"][0]["utc"] == "2026-11-01T07:00:00.100000Z"
    path.write_text('{"timestamp":"2026-11-01T00:00:00-07:60","eventType":"logEvent"}')
    with pytest.raises(ValueError):
        call("decode_macos_unified_log", path.name)


def test_site_aggregate_reader_limit(evidence):
    folder = evidence / "site-packages"
    folder.mkdir()
    for name in ("sitecustomize.py", "usercustomize.py"):
        with (folder / name).open("wb") as stream:
            stream.truncate(9 * 1024 * 1024)
    with pytest.raises(ValueError, match="limit"):
        call("scan_site_packages_autorun_modules", folder.name)
