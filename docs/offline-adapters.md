# Offline packet and disk analysis

Supply a saved capture or one raw disk image under `DFIR_EVIDENCE_ROOT`. The server needs a POSIX host with `/dev/fd` and the corresponding executable on its trusted, absolute search path. Run it without elevated privileges against a read-only evidence mount. The adapters do not start a capture, mount a volume or write an extracted file.

| Tool | Executable | Returned records |
| --- | --- | --- |
| `pcap_capture_info` | [capinfos](https://www.wireshark.org/docs/man-pages/capinfos.html) | One row of capture metadata with packet count, size and time range |
| `pcap_conversations` | [TShark](https://www.wireshark.org/docs/man-pages/tshark.html) | TCP and UDP conversation report lines |
| `pcap_dns_queries` | TShark | Request frames with the first query name and type |
| `pcap_http_requests` | TShark | Decoded HTTP request frames with method, host and URI |
| `pcap_protocol_hierarchy` | TShark | Protocol hierarchy report lines with indentation |
| `pcap_tls_handshakes` | TShark | Decoded handshake frames with type, legacy version and server name when available |
| `sift_tsk_partition_table` | [mmls](https://github.com/sleuthkit/sleuthkit/blob/develop/tools/vstools/mmls.cpp) | Partition table report lines |
| `sift_tsk_fs_stat` | [fsstat](https://github.com/sleuthkit/sleuthkit/blob/develop/tools/fstools/fsstat.cpp) | Filesystem report lines |
| `sift_tsk_fls_list` | [fls](https://github.com/sleuthkit/sleuthkit/blob/develop/tools/fstools/fls.cpp) | Root directory entries with metadata addresses |
| `sift_tsk_icat_extract` | [icat](https://github.com/sleuthkit/sleuthkit/blob/develop/tools/fstools/icat.cpp) | Byte count, SHA-256 and a base64 preview for one integer inode |

## Reading the results

For example, call `pcap_dns_queries` with `{"path":"captures/demo.pcap","limit":25}`. TShark reads the file with name resolution disabled. Packet rows contain the frame number, Unix timestamp and IPv4 or IPv6 addresses. Each selected field uses its first occurrence in the frame. A missing value is an empty string. The TLS legacy version field alone cannot establish the negotiated version. Interpret captures, URLs, filenames and report text as untrusted data.

For a partitioned disk, start with `sift_tsk_partition_table`. Pass the chosen partition's start sector as `offset` to the filesystem tools. The default is sector zero. Each sector is 512 bytes. Use one raw image with this sector size. The tools do not assemble split images or open companion files. For example, if the partition starts at sector 2048 and the desired root entry has inode 42, call `sift_tsk_icat_extract` with `{"path":"images/demo.raw","offset":2048,"inode":42}`. This selects the default data stream. Alternate stream selectors are unsupported.

Text results contain `records`, `total` and `truncated`. For statistical reports, `total` counts nonblank lines including headings. For frame queries it counts matching frames. The default `limit` is 100, with a valid range of 1–500. Capture metadata and inode previews use fixed limits. The server retains up to 512 KiB of serialized row content. The row limit controls the returned preview. It does not stop the underlying scan.

## Limits and failures

- The child process receives a read-only file descriptor, a fixed command line and a minimal environment. The executable must resolve outside the evidence root. Run the parser in an isolated environment for untrusted inputs. The process controls do not provide an operating system sandbox.
- Each child has 30 seconds and a 1 MiB stdout limit for text or 16 MiB for `icat`. If either limit is exceeded, the result is `tool_timeout` or `output_limit_exceeded`. No partial digest is returned. A successful inode result includes the SHA-256 of the complete stream. Its preview contains the first 4,096 bytes, and `truncated` describes that preview.
- The `source` object identifies the evidence file by its relative path and byte count. It includes a separate SHA-256 for inputs up to 128 MiB. For larger inputs, `source.sha256` is null and `source.sha256_status` is `input_exceeds_hash_limit`. Preserve the acquisition digest separately.
- Missing programs return `tool_not_found`. A nonzero exit returns `tool_failed` and an exit code. The server discards stderr. A successful empty query has no `error` and returns zero records.

Run `python -m pytest -q tests/test_offline_adapters.py -rs` from the repository with the packages installed. The tests use generated packets and a small FAT12 image. Each optional executable is tested when available.
