import hashlib
import json
import struct

import pytest

import dfir_mcp
from dfir_mcp import _windows

EPOCH = 116444736000000000
TOOLS = [
    "parse_evtx",
    "parse_jumplists",
    "parse_lnk_files",
    "parse_powershell_history",
    "parse_recycle_bin",
    "parse_sam_accounts",
    "parse_srum",
    "parse_userassist",
    "parse_usn_journal",
    "parse_vss",
    "detect_timestomp_usn_crosscheck",
    "detect_wmi_persistence",
    "get_windows_system_info",
    "list_windows_services",
]


@pytest.fixture
def evidence(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    monkeypatch.setattr(dfir_mcp, "EVIDENCE_ROOT", root)

    def invoke(tool, data, name="input.csv", **args):
        file = root / name
        raw = data.encode() if isinstance(data, str) else bytes(data)
        file.write_bytes(raw)
        output = dfir_mcp.call_tool(tool, {"path": name, **args})
        assert output["source"]["sha256"] == hashlib.sha256(raw).hexdigest()
        assert file.read_bytes() == raw
        return output

    return invoke


@pytest.mark.parametrize("tool", TOOLS)
def test_guarded_paths_and_limits(evidence, tool):
    root = dfir_mcp.EVIDENCE_ROOT
    (root / "local").write_bytes(b"")
    (root / "link").symlink_to(root.parent / "outside")
    names = ["mft_path", "usn_path"] if tool.startswith("detect_time") else ["path"]
    args = dict.fromkeys(names, "local")
    for name in names:
        for bad in ("../outside", "link", "a\x00b"):
            with pytest.raises(dfir_mcp.PathTraversalAttempt):
                dfir_mcp.call_tool(tool, {**args, name: bad})
    for limit in (0, True, 501):
        with pytest.raises((TypeError, ValueError)):
            dfir_mcp.call_tool(tool, {**args, "limit": limit})


@pytest.mark.parametrize(
    ("tool", "row", "expected"),
    [
        (
            "parse_evtx",
            {"EventId": "8", "RecordNumber": "91", "Payload": "unused"},
            {"event_id": 8, "record_id": "91"},
        ),
        (
            "parse_jumplists",
            {"AppId": "app", "LocalPath": "demo.txt"},
            {"app_id": "app", "target": "demo.txt"},
        ),
        (
            "parse_lnk_files",
            {"TargetIDAbsolutePath": "work.txt"},
            {"target": "work.txt"},
        ),
        (
            "parse_sam_accounts",
            {"Name": "sample", "SID": "S-1-5-21-1-2-3-5100", "Other": "unused"},
            {"name": "sample", "rid": 5100},
        ),
        (
            "parse_vss",
            {"ID": "a", "VolumeName": "demo", "InstallDate": "2020-01-01"},
            {"id": "a", "volume": "demo"},
        ),
        (
            "detect_wmi_persistence",
            {
                "Filter": '__EventFilter.Name="example"',
                "Consumer": 'ActiveScriptEventConsumer.Name="test"',
            },
            {"consumer_class": "ActiveScriptEventConsumer", "review_execution": True},
        ),
        (
            "get_windows_system_info",
            {"Caption": "Example", "BuildNumber": "123"},
            {"product": "Example", "build": "123"},
        ),
        (
            "list_windows_services",
            {"Name": "demo", "StartMode": "Manual", "State": "Stopped"},
            {"name": "demo", "start": "Manual", "state": "Stopped"},
        ),
    ],
)
def test_flat_exports(evidence, tool, row, expected):
    result = evidence(tool, json.dumps([row, row]), "sample.json", limit=1)
    assert result["truncated"] and result["total"] == 2
    assert result["records"][0].items() >= expected.items()
    assert "unused" not in json.dumps(result)
    with pytest.raises(ValueError):
        evidence(tool, '[{"Unknown":1}]')


def test_evtx_chunk_record_bounds(evidence):
    data = bytearray(4096 + 65536)
    data[:8] = b"ElfFile\x00"
    struct.pack_into("<HH", data, 40, 4096, 1)
    data[4096:4104] = b"ElfChnk\x00"
    struct.pack_into("<III", data, 4096 + 40, 128, 512, 544)
    struct.pack_into("<4sIQQII", data, 4608, b"**\x00\x00", 32, 17, EPOCH, 0, 32)
    result = evidence("parse_evtx", data, "events.evtx")
    assert result["records"] == [
        {
            "offset": 4608,
            "size": 32,
            "record_id": 17,
            "written_utc": "1970-01-01T00:00:00.000000Z",
        }
    ]
    assert not result["binxml_decoded"]
    data[4636] = 1
    with pytest.raises(ValueError, match="mismatch"):
        evidence("parse_evtx", data)


def test_lnk_string_data(evidence):
    data = bytearray(76)
    data[:20] = bytes.fromhex("4c0000000114020000000000c000000000000046")
    struct.pack_into("<IIQQQI", data, 20, 0xAA, 32, EPOCH, 0, 0, 265)
    data.extend(struct.pack("<7I", 42, 28, 1, 0, 28, 0, 41) + b"C:\\books.txt\x00\x00")
    for value in ("books.txt", "unused"):
        data.extend(struct.pack("<H", len(value)) + value.encode("utf-16-le"))
    result = evidence("parse_lnk_files", data, "item.lnk")["records"][0]
    assert result["relative_path"] == "books.txt"
    assert result["local_base_path"] == r"C:\books.txt"
    assert result["target_size_low32"] == 265
    assert "arguments_sha256" in result and "unused" not in str(result)
    with pytest.raises(ValueError):
        evidence("parse_lnk_files", data[:-1], "item.lnk")


def test_multiline_history(evidence):
    text = "Get-Date\r\nGet-Item " + chr(96) + "\r\n  sample.txt\r\n"
    rows = evidence("parse_powershell_history", text.encode("utf-16"))["records"]
    assert [r["cmdlet"] for r in rows] == ["Get-Date", "Get-Item"]
    assert (rows[1]["first_line"], rows[1]["last_line"]) == (2, 3)
    assert (
        rows[1]["command_sha256"]
        == hashlib.sha256(b"Get-Item \n  sample.txt").hexdigest()
    )
    assert "sample.txt" not in str(rows)
    with pytest.raises(ValueError):
        evidence("parse_powershell_history", "Get-Item " + chr(96))


@pytest.mark.parametrize("version", (1, 2))
def test_recycle(evidence, version):
    path = "C:\\demo.txt\x00".encode("utf-16-le")
    data = struct.pack("<QQQ", version, 234, EPOCH)
    data += (
        path.ljust(520, b"\x00")
        if version == 1
        else struct.pack("<I", len(path) // 2) + path
    )
    row = evidence("parse_recycle_bin", data)["records"][0]
    assert row["original_size"] == 234 and row["original_path"] == r"C:\demo.txt"
    with pytest.raises(ValueError):
        evidence("parse_recycle_bin", data[:-2])


def test_srum_counts_all_rows(evidence):
    text = "TimeStamp,ExeInfo,BytesSent,BytesRecvd\n2022-01-01,one,100,250\n2022-01-02,two,25,20\n"
    result = evidence("parse_srum", text, limit=1)
    assert (result["bytes_sent"], result["bytes_received"]) == (125, 270)
    assert result["truncated"]
    with pytest.raises(ValueError):
        evidence("parse_srum", text.replace(",100,", ",-2,"))


@pytest.mark.parametrize("size", (16, 72))
def test_userassist(evidence, size):
    raw = bytearray(size)
    struct.pack_into("<I", raw, 4, 12)
    struct.pack_into("<Q", raw, 60 if size == 72 else 8, EPOCH)
    row = evidence("parse_userassist", "ValueName,DataHex\ngbby.rkr," + raw.hex())[
        "records"
    ][0]
    assert row["name"] == "tool.exe" and row["raw_count"] == 12
    assert row["last_run_utc"].startswith("1970-01-01")
    with pytest.raises(ValueError):
        evidence("parse_userassist", "ValueName,DataHex\ngbby.rkr,aa")


def _journal_record(major):
    width = 8 if major == 2 else 16
    name = "test".encode("utf-16-le")
    offset = 44 + 2 * width
    record = struct.pack("<IHH", offset + 12, major, 0)
    record += ((12 << 48) + 45).to_bytes(width, "little") + (5).to_bytes(
        width, "little"
    )
    return (
        record
        + struct.pack(
            "<qQIIIIHH", 9, EPOCH + 100000000, 0x80000100, 0, 0, 0, len(name), offset
        )
        + name
        + bytes(4)
    )


def test_usn_alignment(evidence):
    data = bytes(8) + _journal_record(2) + _journal_record(3)
    first, last = evidence("parse_usn_journal", data, "$J")["records"]
    assert (first["entry"], first["sequence"]) == (45, 12)
    assert first["reasons"] == ["FILE_CREATE", "CLOSE"]
    assert last["version"] == "3.0" and len(last["file_id_hex"]) == 32
    with pytest.raises(ValueError):
        evidence("parse_usn_journal", data[:-3], "$J")


@pytest.mark.parametrize("binary", [False, True])
def test_same_generation_required(evidence, binary):
    root = dfir_mcp.EVIDENCE_ROOT
    (root / "mft.csv").write_text(
        "EntryNumber,SequenceNumber,Created0x10\n45,12,1970-01-01T00:00:00Z\n45,13,1970-01-01T00:00:00Z"
    )
    journal = root / ("$J" if binary else "usn.csv")
    if binary:
        journal.write_bytes(_journal_record(2))
    else:
        journal.write_text(
            "EntryNumber,SequenceNumber,UpdateTimestamp,UpdateReasons\n45,12,1970-01-01 00:00:10.0000000,FileCreate|Close\n45,13,1970-01-01 00:00:20,CLOSE"
        )
    args = {"mft_path": "mft.csv", "usn_path": journal.name}
    result = dfir_mcp.call_tool("detect_timestomp_usn_crosscheck", args)
    assert result["matched_rows"] == result["total"] == 1
    assert result["records"][0]["delta_seconds"] == 10
    assert (
        result["usn_source"]["sha256"]
        == hashlib.sha256(journal.read_bytes()).hexdigest()
    )
    assert (
        dfir_mcp.call_tool(
            "detect_timestomp_usn_crosscheck", {**args, "tolerance_seconds": 10}
        )["total"]
        == 0
    )


@pytest.mark.parametrize(
    "name",
    [
        "parse_sam_accounts",
        "get_windows_system_info",
        "list_windows_services",
        "parse_userassist",
    ],
)
def test_truncated_hive(evidence, name):
    with pytest.raises(ValueError, match="hive"):
        evidence(name, b"regf")


def test_hive_size_limit(evidence):
    root = dfir_mcp.EVIDENCE_ROOT
    path = root / "sample"
    with path.open("wb") as stream:
        stream.write(b"regf")
        stream.truncate((64 << 20) + 1)
    with pytest.raises(ValueError):
        _windows.get_windows_system_info(path.name)


def _synthetic_hive(tree):
    data = bytearray(4128)
    struct.pack_into("<4s", data, 0, b"regf")
    struct.pack_into("<I", data, 40, 4096)
    struct.pack_into("<4sII", data, 4096, b"hbin", 0, 4096)

    def cell(contents):
        start = len(data) - 4096
        length = (len(contents) + 11) & ~7
        data.extend(struct.pack("<i", -length) + contents.ljust(length - 4, b"\x00"))
        return start

    def key(name, values):
        node = bytearray(76)
        node[:2] = b"nk"
        encoded = name.encode("utf-16-le")
        struct.pack_into("<H", node, 72, len(encoded))
        children = []
        fields = []
        for item, value in values.items():
            if isinstance(value, dict):
                children.append(key(item, value))
            else:
                kind, raw = value
                name_bytes = item.encode("utf-16-le")
                size = len(raw)
                if size == 4:
                    index = int.from_bytes(raw, "little")
                    size |= 0x80000000
                else:
                    index = cell(raw) if raw else 0
                fields.append(
                    cell(
                        struct.pack(
                            "<2sHIIII", b"vk", len(name_bytes), size, index, kind, 0
                        )
                        + name_bytes
                    )
                )
        if children:
            struct.pack_into("<I", node, 20, len(children))
            index = cell(
                struct.pack(f"<2sH{len(children)}I", b"li", len(children), *children)
            )
            struct.pack_into("<I", node, 28, index)
        if fields:
            index = cell(struct.pack(f"<{len(fields)}I", *fields))
            struct.pack_into("<II", node, 36, len(fields), index)
        return cell(node + encoded)

    root_offset = key("ROOT", tree)
    struct.pack_into("<I", data, 36, root_offset)
    assert len(data) < 8192
    return data.ljust(8192, b"\x00")


def _branch(path, values):
    for part in reversed(path.split("\\")):
        values = {part: values}
    return values


def test_sam_full_rid_field(evidence):
    tree = _branch(r"SAM\Domains\Account\Users\Names\demo", {"": (5100, b"")})
    assert evidence("parse_sam_accounts", _synthetic_hive(tree))["records"] == [
        {"name": "demo", "rid": 5100}
    ]


def test_version_from_software(evidence):
    tree = _branch(
        r"Microsoft\Windows NT\CurrentVersion",
        {"ProductName": (1, "Example OS\x00".encode("utf-16-le"))},
    )
    assert evidence("get_windows_system_info", _synthetic_hive(tree))["records"] == [
        {"product": "Example OS"}
    ]


def test_active_service_set(evidence):
    tree = _branch(
        r"ControlSet002\Services\Example",
        {"Type": (4, struct.pack("<I", 16)), "Start": (4, struct.pack("<I", 3))},
    )
    tree["Select"] = {"Current": (4, struct.pack("<I", 2))}
    row = evidence("list_windows_services", _synthetic_hive(tree))["records"][0]
    assert row == {
        "control_set": "ControlSet002",
        "service_type": 16,
        "name": "Example",
        "start": 3,
    }


def test_userassist_hive(evidence):
    tree = _branch(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\Group\Count",
        {"gbby.rkr": (3, struct.pack("<IIQ", 0, 11, EPOCH))},
    )
    row = evidence("parse_userassist", _synthetic_hive(tree))["records"][0]
    assert row["name"] == "tool.exe" and row["raw_count"] == 11


@pytest.mark.parametrize(
    "reason", ["FileCreate", "USN_REASON_FILE_CREATE", "0x100", "256"]
)
def test_journal_export(evidence, reason):
    row = evidence(
        "parse_usn_journal",
        "Name,EntryNumber,SequenceNumber,UpdateTimestamp,UpdateReasons\ndemo,1,2,2001-01-01 00:00:10,"
        + reason,
    )["records"][0]
    assert row["file_name"] == "demo" and row["reasons"] == ["FILE_CREATE"]


def test_bad_event_file(evidence):
    with pytest.raises(ValueError):
        evidence("parse_evtx", b"invalid", "events.evtx")
