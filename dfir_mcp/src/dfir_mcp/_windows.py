import codecs
import hashlib
import io
import re
import struct
from datetime import datetime, timedelta, timezone

from ._artifacts import MAX_ROWS, artifact, checked, read_bytes, records, result


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _filetime(ticks):
    if ticks == 0:
        return None
    try:
        stamp = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(
            microseconds=ticks // 10
        )
    except OverflowError as exc:
        raise ValueError("Invalid FILETIME") from exc
    return stamp.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _uint(value, bits=64):
    text = str(value).strip()
    _require(
        re.fullmatch(r"(?:[0-9]{1,39}|0[xX][0-9a-fA-F]{1,32})", text),
        "Expected unsigned integer",
    )
    number = int(text, 16 if text.lower().startswith("0x") else 10)
    _require(number < (1 << bits), "Integer outside supported range")
    return number


def _fields(row, **columns):
    lookup = {key.casefold(): value for key, value in row.items()}
    _require(len(lookup) == len(row), "Ambiguous column names")
    output = {}
    for field, aliases in columns.items():
        for key in aliases.casefold().split("|"):
            data = lookup.get(key)
            if data is not None and data != "":
                _require(isinstance(data, (str, int, bool)), "Expected a scalar field")
                output[field] = data
                break
    return output


def _table(path, required, **columns):
    output = []
    for index, raw in enumerate(records(path), 1):
        row = _fields(raw, **columns)
        for group in required.split():
            _require(
                any(key in row for key in group.split("|")),
                f"Missing {group} in row {index}",
            )
        output.append({"row": index, **row})
    return output


def _prefix(path, size=8):
    with checked(path).open("rb") as source:
        return source.read(size)


def _append(rows, item):
    _require(len(rows) < MAX_ROWS, "Too many artifact records")
    rows.append(item)


def _event_headers(data):
    _require(
        len(data) >= 4096 and (len(data) - 4096) % 65536 == 0, "Incomplete EVTX file"
    )
    _require(
        struct.unpack_from("<H", data, 40)[0] == 4096, "Invalid EVTX header block size"
    )
    rows: list[dict] = []
    for base in range(4096, len(data), 65536):
        chunk = data[base : base + 65536]
        if not chunk.strip(b"\x00"):
            continue
        _require(chunk.startswith(b"ElfChnk\x00"), "Invalid EVTX chunk signature")
        end = struct.unpack_from("<I", chunk, 48)[0]
        _require(512 <= end <= len(chunk), "Invalid EVTX free space offset")
        offset = 512
        while offset < end:
            if chunk[offset : offset + 4] == bytes(4) and not chunk[offset:end].strip(
                b"\x00"
            ):
                break
            _require(
                offset + 28 <= end and chunk[offset : offset + 4] == b"**\x00\x00",
                "Invalid EVTX record",
            )
            size, identifier, timestamp = struct.unpack_from("<IQQ", chunk, offset + 4)
            _require(
                28 <= size <= end - offset and size % 8 == 0,
                "Invalid EVTX record length",
            )
            _require(
                struct.unpack_from("<I", chunk, offset + size - 4)[0] == size,
                "EVTX length mismatch",
            )
            _append(
                rows,
                {
                    "offset": base + offset,
                    "size": size,
                    "record_id": identifier,
                    "written_utc": _filetime(timestamp),
                },
            )
            offset += size
    return rows


@artifact(
    "Read EVTX binary record headers without BinXML or event metadata from a flat EvtxECmd export."
)
def parse_evtx(path: str, limit: int = 100) -> dict:
    if _prefix(path) == b"ElfFile\x00":
        rows = _event_headers(read_bytes(path, 64 << 20))
        return result(path, rows, limit, format="evtx_headers", binxml_decoded=False)
    _require(checked(path).suffix.lower() != ".evtx", "Expected an EVTX file signature")
    rows = _table(
        path,
        "event_id",
        event_id="EventId|Id",
        record_id="EventRecordId|RecordId|RecordNumber",
        channel="Channel|LogName",
        computer="Computer|MachineName",
        provider="Provider|ProviderName",
        time_created="TimeCreated|Timestamp",
        level="Level|LevelDisplayName",
    )
    for row in rows:
        row["event_id"] = _uint(row["event_id"], 32)
    return result(path, rows, limit, format="event_export")


@artifact(
    "Extract Jump List destinations, application IDs and entry metadata from a JLECmd table."
)
def parse_jumplists(path: str, limit: int = 100) -> dict:
    rows = _table(
        path,
        "app_id|source_file target|entry_number",
        app_id="AppId",
        description="AppIdDescription",
        entry_number="EntryNumber",
        target="Path|TargetIDAbsolutePath|LocalPath|RelativePath|TargetPath",
        source_file="SourceFile",
        created="CreatedOn|Created",
        modified="LastModified|Modified",
        pin_status="PinStatus",
        access_count="AccessCount",
    )
    return result(path, rows, limit)


def _terminated(block, offset, start, wide):
    _require(start <= offset < len(block), "Invalid LinkInfo string offset")
    if wide:
        end = next(
            (
                pos
                for pos in range(offset, len(block) - 1, 2)
                if block[pos : pos + 2] == b"\x00\x00"
            ),
            -1,
        )
    else:
        end = block.find(b"\x00", offset)
    _require(end != -1, "Unterminated LinkInfo string")
    return block[offset:end].decode("utf-16-le" if wide else "cp1252", errors="replace")


def _shell_link(data):
    _require(
        len(data) >= 76
        and data.startswith(bytes.fromhex("4c0000000114020000000000c000000000000046")),
        "Invalid Shell Link header",
    )
    flags, attrs, created, accessed, modified, size = struct.unpack_from(
        "<IIQQQI", data, 20
    )
    row = {
        "link_flags": flags,
        "file_attributes": attrs,
        "target_created_utc": _filetime(created),
        "target_accessed_utc": _filetime(accessed),
        "target_modified_utc": _filetime(modified),
        "target_size_low32": size,
    }
    offset = 76
    if flags & 1:
        _require(offset + 2 <= len(data), "Missing ID list length")
        offset += 2 + struct.unpack_from("<H", data, offset)[0]
        _require(offset <= len(data), "Truncated ID list")
    if flags & 2:
        _require(offset + 28 <= len(data), "Missing LinkInfo")
        length, header, kind, _, local, _, suffix = struct.unpack_from(
            "<7I", data, offset
        )
        _require(
            (header == 28 or header >= 36) and header <= length <= len(data) - offset,
            "Invalid LinkInfo bounds",
        )
        block = data[offset : offset + length]
        local_w, suffix_w = (
            struct.unpack_from("<II", block, 28) if header >= 36 else (0, 0)
        )
        if kind & 1:
            row["local_base_path"] = _terminated(
                block, local_w or local, header, bool(local_w)
            )
        if suffix_w or suffix:
            row["common_path_suffix"] = _terminated(
                block, suffix_w or suffix, header, bool(suffix_w)
            )
        offset += length
    wide = bool(flags & 0x80)
    for flag, field in (
        (4, "description"),
        (8, "relative_path"),
        (16, "working_directory"),
        (32, "arguments"),
        (64, "icon_location"),
    ):
        if not flags & flag:
            continue
        _require(offset + 2 <= len(data), "Missing StringData length")
        length = struct.unpack_from("<H", data, offset)[0] * (2 if wide else 1)
        offset += 2
        _require(offset + length <= len(data), "Truncated StringData")
        raw = data[offset : offset + length]
        if field == "arguments":
            row["arguments_sha256"] = hashlib.sha256(raw).hexdigest()
        else:
            row[field] = raw.decode("utf-16-le" if wide else "cp1252", errors="replace")
        offset += length
    return row


@artifact(
    "Read a binary Shell Link or LECmd table. Report paths and target timestamps without resolving links."
)
def parse_lnk_files(path: str, limit: int = 100) -> dict:
    if _prefix(path, 4) == b"L\x00\x00\x00" or checked(path).suffix.lower() == ".lnk":
        return result(path, [_shell_link(read_bytes(path))], limit, format="shell_link")
    rows = _table(
        path,
        "target|relative_path",
        target="TargetIDAbsolutePath|LocalPath|TargetPath",
        relative_path="RelativePath",
        working_directory="WorkingDirectory",
        source_file="SourceFile",
        target_created="TargetCreated",
        target_modified="TargetModified",
        target_accessed="TargetAccessed",
    )
    return result(path, rows, limit, format="link_export")


@artifact(
    "Index PSReadLine history by line span, cmdlet and normalized SHA-256. Omit raw arguments."
)
def parse_powershell_history(path: str, limit: int = 100) -> dict:
    data = read_bytes(path)
    text = data.decode(
        "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    )
    _require("\x00" not in text, "Expected PSReadLine text")
    rows: list[dict] = []
    parts = []
    for number, line in enumerate(io.StringIO(text, newline=None), 1):
        _require(number <= MAX_ROWS, "Too many physical history lines")
        line = line.rstrip("\n")
        if line.endswith(chr(96)):
            parts.append(line[:-1])
            continue
        parts.append(line)
        command = "\n".join(parts)
        if command.strip():
            match = re.match(
                r"\s*([A-Za-z][A-Za-z0-9]*-[A-Za-z][A-Za-z0-9]*)(?=\s|$)", command
            )
            rows.append(
                {
                    "first_line": number - len(parts) + 1,
                    "last_line": number,
                    "cmdlet": match[1] if match else None,
                    "command_sha256": hashlib.sha256(command.encode()).hexdigest(),
                }
            )
        parts.clear()
    _require(not parts, "Unfinished history continuation")
    return result(path, rows, limit)


@artifact(
    "Parse a Windows Recycle Bin $I v1 or v2 file for the original path, size and deletion time."
)
def parse_recycle_bin(path: str, limit: int = 100) -> dict:
    data = read_bytes(path, 1 << 20)
    _require(len(data) >= 28, "Truncated recycle index")
    version, size, timestamp = struct.unpack_from("<QQQ", data)
    if version == 1:
        _require(len(data) == 544, "Expected a fixed-size v1 index")
        raw = data[24:]
    elif version == 2:
        count = struct.unpack_from("<I", data, 24)[0]
        _require(
            0 < count <= 32768 and len(data) == 28 + count * 2, "Invalid v2 path length"
        )
        raw = data[28:]
    else:
        raise ValueError("Unsupported recycle index version")
    original = raw.decode("utf-16-le").partition("\x00")[0]
    _require(original, "Missing original path")
    return result(
        path,
        [
            {
                "version": version,
                "original_path": original,
                "original_size": size,
                "deleted_utc": _filetime(timestamp),
            }
        ],
        limit,
    )


def _hive_rows(path, extract):
    from Registry import Registry

    data = read_bytes(path, 64 << 20)
    try:
        hive = Registry.Registry(io.BytesIO(data))
        rows: list[dict] = []
        for row in extract(hive, Registry):
            _append(rows, row)
        return rows
    except Exception as exc:
        raise ValueError("Invalid hive or required registry key missing") from exc


def _names(hive, registry):
    names = hive.open(r"SAM\Domains\Account\Users\Names")
    for key in names.subkeys():
        yield {
            "name": key.name(),
            "rid": key.value("(default)")._vkrecord.unpack_dword(0x0C),
        }


@artifact(
    "Read local account names and RIDs from SAM Names keys or a local-account metadata export."
)
def parse_sam_accounts(path: str, limit: int = 100) -> dict:
    if _prefix(path, 4) == b"regf":
        return result(path, _hive_rows(path, _names), limit, format="sam_names")
    rows = _table(
        path,
        "name sid|rid",
        name="Name|UserName",
        sid="SID",
        rid="RID",
        enabled="Enabled",
        last_logon="LastLogon",
    )
    for row in rows:
        if "sid" in row:
            sid = str(row["sid"])
            _require(
                re.fullmatch(r"S-1-(?:[0-9]+-)+[0-9]+", sid), "Invalid account SID"
            )
            rid = _uint(sid.rsplit("-", 1)[1], 32)
            _require(_uint(row.get("rid", rid), 32) == rid, "Conflicting RID and SID")
            row["rid"] = rid
        else:
            row["rid"] = _uint(row["rid"], 32)
    return result(path, rows, limit, format="account_export")


@artifact(
    "Read network usage counters by application and time from a SrumECmd network usage export."
)
def parse_srum(path: str, limit: int = 100) -> dict:
    rows = _table(
        path,
        "timestamp application|app_id sent received",
        timestamp="TimeStamp|TimeStampUTC",
        application="ExeInfo|Application|AppName",
        app_id="AppId",
        user_id="UserId|UserSid|Sid",
        sent="BytesSent",
        received="BytesRecvd|BytesReceived",
        interface_luid="InterfaceLuid",
    )
    for row in rows:
        row["sent"] = _uint(row["sent"])
        row["received"] = _uint(row["received"])
    return result(
        path,
        rows,
        limit,
        bytes_sent=sum(r["sent"] for r in rows),
        bytes_received=sum(r["received"] for r in rows),
    )


def _userassist(name, raw, group):
    _require(
        isinstance(name, str) and len(raw) in (16, 72), "Unsupported UserAssist record"
    )
    row = {
        "name": codecs.decode(name, "rot_13"),
        "group": group,
        "raw_count": struct.unpack_from("<I", raw, 4)[0],
    }
    if len(raw) == 72:
        row["focus_count"], row["focus_ms"] = struct.unpack_from("<II", raw, 8)
    row["last_run_utc"] = _filetime(
        struct.unpack_from("<Q", raw, 60 if len(raw) == 72 else 8)[0]
    )
    return row


def _userassist_keys(hive, registry):
    root = hive.open(r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist")
    for group in root.subkeys():
        for value in group.subkey("Count").values():
            if (
                value.value_type() == registry.RegBin
                and codecs.decode(value.name(), "rot_13").lower() != "ueme_ctlsession"
            ):
                yield _userassist(value.name(), value.raw_data(), group.name())


@artifact(
    "Decode UserAssist ROT13 names and 16- or 72-byte counters in NTUSER.DAT or Name/DataHex exports."
)
def parse_userassist(path: str, limit: int = 100) -> dict:
    if _prefix(path, 4) == b"regf":
        rows = _hive_rows(path, _userassist_keys)
    else:
        table = _table(
            path, "name data", name="Name|ValueName", data="DataHex", group="Group|Guid"
        )
        rows = []
        for row in table:
            _require(
                isinstance(row["data"], str), "Expected hexadecimal UserAssist bytes"
            )
            rows.append(
                {
                    "row": row["row"],
                    **_userassist(
                        row["name"], bytes.fromhex(row["data"]), row.get("group")
                    ),
                }
            )
    return result(path, rows, limit)


_REASONS = {
    1: "DATA_OVERWRITE",
    2: "DATA_EXTEND",
    4: "DATA_TRUNCATION",
    0x10: "NAMED_DATA_OVERWRITE",
    0x20: "NAMED_DATA_EXTEND",
    0x40: "NAMED_DATA_TRUNCATION",
    0x100: "FILE_CREATE",
    0x200: "FILE_DELETE",
    0x400: "EA_CHANGE",
    0x800: "SECURITY_CHANGE",
    0x1000: "RENAME_OLD_NAME",
    0x2000: "RENAME_NEW_NAME",
    0x4000: "INDEXABLE_CHANGE",
    0x8000: "BASIC_INFO_CHANGE",
    0x10000: "HARD_LINK_CHANGE",
    0x20000: "COMPRESSION_CHANGE",
    0x40000: "ENCRYPTION_CHANGE",
    0x80000: "OBJECT_ID_CHANGE",
    0x100000: "REPARSE_POINT_CHANGE",
    0x200000: "STREAM_CHANGE",
    0x400000: "TRANSACTED_CHANGE",
    0x800000: "INTEGRITY_CHANGE",
    0x80000000: "CLOSE",
}


def _journal_binary(data):
    rows: list[dict] = []
    offset = 0
    while offset < len(data):
        _require(offset + 8 <= len(data), "Truncated USN header")
        if data[offset : offset + 8] == bytes(8):
            offset += 8
            continue
        size, major, minor = struct.unpack_from("<IHH", data, offset)
        _require(major in (2, 3), "Expected USN V2 or V3")
        width = 8 if major == 2 else 16
        minimum = 44 + width * 2
        _require(
            minimum <= size <= len(data) - offset and size % 8 == 0,
            "Invalid USN record size",
        )
        usn, ticks, reason, _, _, attrs, length, position = struct.unpack_from(
            "<qQIIIIHH", data, offset + 8 + width * 2
        )
        _require(
            position >= minimum
            and position % 2 == length % 2 == 0
            and position + length <= size,
            "Invalid USN name bounds",
        )
        start = offset + position
        identifier = data[offset + 8 : offset + 8 + width]
        parent = data[offset + 8 + width : offset + 8 + width * 2]
        row = {
            "offset": offset,
            "version": f"{major}.{minor}",
            "usn": usn,
            "timestamp": _filetime(ticks),
            "reason_mask": reason,
            "reasons": [name for bit, name in _REASONS.items() if reason & bit],
            "file_attributes": attrs,
            "file_name": data[start : start + length].decode("utf-16-le"),
        }
        if major == 2:
            row["entry"] = int.from_bytes(identifier[:6], "little")
            row["sequence"] = int.from_bytes(identifier[6:], "little")
            row["parent_entry"] = int.from_bytes(parent[:6], "little")
            row["parent_sequence"] = int.from_bytes(parent[6:], "little")
        else:
            row["file_id_hex"] = identifier.hex()
            row["parent_id_hex"] = parent.hex()
        _append(rows, row)
        offset += size
    return rows


_REASON_NAMES = {name.replace("_", ""): name for name in _REASONS.values()}


def _reason_name(text):
    name = text.upper().removeprefix("USN_REASON_")
    return _REASON_NAMES.get(name.replace("_", ""), name)


def _journal(path):
    if checked(path).suffix.lower() not in (
        ".csv",
        ".tsv",
        ".json",
        ".jsonl",
        ".ndjson",
    ):
        return _journal_binary(read_bytes(path))
    rows = _table(
        path,
        "entry sequence timestamp reason",
        entry="EntryNumber|Entry",
        sequence="SequenceNumber|Sequence",
        file_name="FileName|Name",
        timestamp="UpdateTimestamp|Timestamp",
        reason="UpdateReasons|Reason|Reasons",
        usn="UpdateSequenceNumber|USN",
    )
    for row in rows:
        row["entry"] = _uint(row["entry"], 48)
        row["sequence"] = _uint(row["sequence"], 16)
        raw = str(row.pop("reason")).strip()
        if raw.lower().startswith("0x") or raw.isdecimal():
            mask = row["reason_mask"] = _uint(raw, 32)
            row["reasons"] = [name for bit, name in _REASONS.items() if mask & bit]
        else:
            row["reasons"] = [
                _reason_name(name) for name in re.split(r"[,\s|;]+", raw) if name
            ]
    return rows


@artifact("Parse aligned USN V2/V3 journal records or a flat MFTECmd journal export.")
def parse_usn_journal(path: str, limit: int = 100) -> dict:
    return result(path, _journal(path), limit)


def _utc(value):
    text = str(value).strip()
    text = re.sub(
        r"(?<=:\d{2})\.(\d{1,9})(?=Z?$|[+-])",
        lambda match: "." + match[1][:6].ljust(6, "0"),
        text,
    )
    stamp = datetime.fromisoformat(text.removesuffix("Z"))
    return (
        stamp.replace(tzinfo=timezone.utc)
        if stamp.tzinfo is None
        else stamp.astimezone(timezone.utc)
    )


@artifact(
    "Flag MFT creation times earlier than the first USN FILE_CREATE for the same NTFS entry and sequence on one volume."
)
def detect_timestomp_usn_crosscheck(
    mft_path: str, usn_path: str, tolerance_seconds: int = 5, limit: int = 100
) -> dict:
    checked(mft_path)
    checked(usn_path)
    creates: dict[tuple[int, int], tuple[datetime, dict]] = {}
    for event in _journal(usn_path):
        if (
            "entry" not in event
            or "FILE_CREATE" not in event["reasons"]
            or not event["timestamp"]
        ):
            continue
        key = event["entry"], event["sequence"]
        when = _utc(event["timestamp"])
        if key not in creates or when < creates[key][0]:
            creates[key] = when, event
    table = _table(
        mft_path,
        "entry sequence created",
        entry="EntryNumber|Entry",
        sequence="SequenceNumber|Sequence",
        created="Created0x10|SI_Created",
        file_name="FileName",
        parent="ParentPath",
    )
    flags = []
    matched = 0
    for row in table:
        key = _uint(row["entry"], 48), _uint(row["sequence"], 16)
        if key not in creates:
            continue
        matched += 1
        when, event = creates[key]
        delta = (when - _utc(row["created"])).total_seconds()
        if delta > tolerance_seconds:
            flags.append(
                {
                    **row,
                    "usn_created": event["timestamp"],
                    "usn_row": event.get("row"),
                    "usn_offset": event.get("offset"),
                    "delta_seconds": delta,
                }
            )
    return result(
        mft_path,
        flags,
        limit,
        usn_source=result(usn_path, [], 1)["source"],
        mft_rows=len(table),
        matched_rows=matched,
        tolerance_seconds=tolerance_seconds,
        interpretation="Review candidate only. Copies, restores and clock differences can also explain the gap.",
    )


@artifact(
    "Extract shadow copy identifiers, source volumes and timestamps from a Win32_ShadowCopy export."
)
def parse_vss(path: str, limit: int = 100) -> dict:
    rows = _table(
        path,
        "id volume|device",
        id="ID|ShadowCopyID",
        volume="VolumeName",
        device="DeviceObject",
        created="InstallDate|CreationTime",
        set_id="SetID",
        provider="ProviderID",
        state="State",
        persistent="Persistent",
    )
    return result(path, rows, limit)


@artifact(
    "Identify permanent subscription bindings in a WMI __FilterToConsumerBinding export. Bindings alone do not prove abuse."
)
def detect_wmi_persistence(path: str, limit: int = 100) -> dict:
    rows = _table(
        path,
        "filter consumer",
        filter="Filter",
        consumer="Consumer",
        namespace="Namespace|__Namespace",
    )
    for row in rows:
        _require(
            all(
                isinstance(row[k], str) and row[k].strip()
                for k in ("filter", "consumer")
            ),
            "Expected WMI references",
        )
        consumer = re.search(r"(?:^|:)([A-Za-z_][A-Za-z0-9_]*)\.", row["consumer"])
        row["consumer_class"] = consumer[1] if consumer else None
        row["review_execution"] = (row["consumer_class"] or "").casefold() in (
            "commandlineeventconsumer",
            "activescripteventconsumer",
        )
    return result(
        path, rows, limit, execution_consumers=sum(r["review_execution"] for r in rows)
    )


def _values(key, registry, **columns):
    row = {}
    for field, value_name in columns.items():
        try:
            value = key.value(value_name)
        except registry.RegistryValueNotFoundException:
            continue
        if value.value_type() in (
            registry.RegSZ,
            registry.RegExpandSZ,
            registry.RegDWord,
            registry.RegQWord,
        ):
            row[field] = value.value()
    return row


def _system_info(hive, registry):
    key = hive.open(r"Microsoft\Windows NT\CurrentVersion")
    row = _values(
        key,
        registry,
        product="ProductName",
        build="CurrentBuildNumber",
        revision="UBR",
        display_version="DisplayVersion",
        edition="EditionID",
        installation_type="InstallationType",
        install_date_unix="InstallDate",
        system_root="SystemRoot",
    )
    _require(row, "No Windows version fields")
    yield row


@artifact(
    "Read Windows version metadata from a SOFTWARE hive or a Win32_OperatingSystem or Get-ComputerInfo export."
)
def get_windows_system_info(path: str, limit: int = 100) -> dict:
    if _prefix(path, 4) == b"regf":
        rows = _hive_rows(path, _system_info)
    else:
        rows = _table(
            path,
            "product|build",
            product="Caption|WindowsProductName|ProductName|OsName",
            build="BuildNumber|OsBuildNumber|CurrentBuildNumber",
            version="Version|OsVersion",
            architecture="OSArchitecture",
            host="CSName|CsDNSHostName",
            install_date="InstallDate|OsInstallDate",
            last_boot="LastBootUpTime|OsLastBootUpTime",
            system_root="WindowsDirectory|SystemRoot",
        )
    return result(path, rows, limit)


def _services(hive, registry):
    current = hive.open("Select").value("Current").value()
    _require(type(current) is int and 0 < current < 1000, "Invalid current control set")
    control = f"ControlSet{current:03d}"
    for key in hive.open(control + r"\Services").subkeys():
        row = _values(
            key,
            registry,
            display_name="DisplayName",
            image_path="ImagePath",
            start="Start",
            account="ObjectName",
            service_type="Type",
        )
        if "service_type" in row or "image_path" in row:
            yield dict(name=key.name(), control_set=control, **row)


@artifact(
    "List services and drivers from the active SYSTEM control set or rows in a Win32_Service export."
)
def list_windows_services(path: str, limit: int = 100) -> dict:
    if _prefix(path, 4) == b"regf":
        rows = _hive_rows(path, _services)
    else:
        rows = _table(
            path,
            "name start|image_path|state",
            name="Name|ServiceName",
            display_name="DisplayName",
            image_path="PathName|ImagePath",
            start="StartMode|StartType|Start",
            account="StartName|ObjectName",
            service_type="ServiceType|Type",
            state="State|Status",
        )
    return result(path, rows, limit)
