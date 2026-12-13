# Windows artifact inputs

Each call reads existing files under the evidence root. Pass one relative `path`, except for the cross-check, which takes `mft_path` and `usn_path`. The tools do not launch collectors, mount volumes, follow shortcut targets or execute history entries.

Use UTF-8 or BOM-marked UTF-16 for text. Tables accept CSV or TSV with a header, a JSON object, an array of objects or one JSON object per line. Field names are case-insensitive. Use flat scalar fields. The table below gives one supported column set for each export. Choose the named export when the source is a container that the tool does not decode.

## Supported inputs

| Tool | Input | Scope |
| --- | --- | --- |
| `parse_evtx` | Binary [EVTX](https://github.com/libyal/libevtx/blob/main/documentation/Windows%20XML%20Event%20Log%20%28EVTX%29.asciidoc) or EvtxECmd fields `EventId,RecordNumber,TimeCreated,Provider,Computer,Channel` | Binary records include physical offset, byte count, record ID and UTC write time. Event IDs and provider names require the export. No BinXML decoding, CRC verification or deleted-record recovery. |
| `parse_jumplists` | JLECmd fields `AppId,EntryNumber,Path,CreatedOn,LastModified,PinStatus` | Accepts a source file in place of an app ID and an entry number when the destination is unresolved. Requires an export for both automatic and custom destinations. |
| `parse_lnk_files` | One binary [Shell Link](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15) or LECmd fields `SourceFile,LocalPath,RelativePath,TargetCreated` | Reads the header, local LinkInfo strings and StringData. ANSI text assumes Windows-1252. Arguments are represented by the SHA-256 of the encoded bytes. ID lists and ExtraData are not interpreted. |
| `parse_powershell_history` | PSReadLine history text | Joins lines ending in a backtick. Reports line range, leading verb-noun cmdlet when recognized and SHA-256 of the UTF-8 command with LF separators. Omits command text and does not infer execution times. |
| `parse_recycle_bin` | One [Recycle Bin index](https://leahycenterblog.champlain.edu/2015/03/28/windows-10-recycle-bin-activity-introduction/) named `$I…` | Reads the fixed 544-byte v1 structure or the counted UTF-16LE v2 path, original size and deletion time. Does not read the paired file. |
| `parse_sam_accounts` | SAM hive or local account fields `Name,SID,Enabled,LastLogon` | In a hive, reads only account names and the full RID stored in the default value's type field under `SAM\Domains\Account\Users\Names`. The export can use an explicit RID instead of a SID. |
| `parse_srum` | SrumECmd network usage fields `TimeStamp,ExeInfo,UserId,BytesSent,BytesRecvd` | An app ID can replace the executable name. Totals cover every row before the output limit. A usage interval cannot establish a remote destination. Raw ESE databases require an export. |
| `parse_userassist` | NTUSER.DAT or `ValueName,DataHex,Guid` with the stored ROT13 name and hexadecimal bytes | Reads [16- and 72-byte counters](https://www.scitepress.org/papers/2017/64167/pdf/index.html) and the last run time. Preserves raw counts without an assumed adjustment. |
| `parse_usn_journal` | Aligned journal bytes or MFTECmd fields `EntryNumber,SequenceNumber,UpdateTimestamp,UpdateReasons,FileName` | Supports [V2](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2) and [V3](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v3) records with eight-byte zero padding. V3 IDs retain their on-disk byte order in hex. Text input requires a .csv, .tsv, .json, .jsonl or .ndjson suffix. |
| `parse_vss` | [Win32_ShadowCopy](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/vsswmi/win32-shadowcopy) fields `ID,VolumeName,DeviceObject,InstallDate,SetID` | Provides a snapshot inventory. The original volume or device name must be present. |
| `detect_wmi_persistence` | [__FilterToConsumerBinding](https://learn.microsoft.com/en-us/windows/win32/wmisdk/--filtertoconsumerbinding) fields `Filter,Consumer` as reference strings | Lists permanent subscription bindings. Marks command-line and active-script consumer classes for review. A binding alone cannot establish malicious behavior or execution. |
| `get_windows_system_info` | SOFTWARE hive or Win32_OperatingSystem fields `Caption,BuildNumber,Version,OSArchitecture,CSName` | Reads Windows version fields under CurrentVersion. Boot time and host information are available only in exports that include them. |
| `list_windows_services` | SYSTEM hive or [Win32_Service](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-service) fields `Name,PathName,StartMode,StartName,State` | Uses Select's current control set. Hive rows include drivers and preserve numeric start and type values. Only exports can supply runtime state. Service paths may include sensitive arguments. |

## Comparing MFT creation times with the journal

`detect_timestomp_usn_crosscheck` needs an MFTECmd table with `EntryNumber,SequenceNumber,Created0x10` and a journal from **the same volume**. The tool cannot establish volume identity. Use ISO 8601 times. Times without an offset are read as UTC.

```json
{
  "mft_path": "sample/mft.csv",
  "usn_path": "sample/$J",
  "tolerance_seconds": 5,
  "limit": 100
}
```

The comparison joins the NTFS entry and sequence to the earliest observed FILE_CREATE. It skips V3 opaque identifiers. In an export, use numeric reason masks or names such as `FileCreate|Close` or `FILE_CREATE|CLOSE`. A row is flagged when the MFT creation time precedes the observed creation by more than the tolerance. A copy, restore or clock difference may also explain the gap. Check `matched_rows` against `mft_rows` before interpreting an empty result. Both input hashes are returned.

## Limits and provenance

The default input ceiling is 16 MiB per file. EVTX binary files and registry hives allow 64 MiB, and Recycle Bin indexes allow 1 MiB. The scan ceiling is 100,000 records or physical history lines. Inputs with unsupported structures or invalid lengths can fail the entire call. No hive transaction logs are replayed.

Results include the evidence-relative source path, SHA-256, total row count and truncation flag. The default output limit is 100 records and the maximum is 500, subject to a 512 KiB record budget. Export row numbers start at one after the header. Binary offsets start at zero. Binary FILETIME values are rendered in UTC at microsecond precision, with zero reported as null. Export timestamps remain in their supplied form.
