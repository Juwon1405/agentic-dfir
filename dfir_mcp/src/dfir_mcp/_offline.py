import base64
import csv
import hashlib
import io
import json
import os
import selectors
import shutil
import signal
import stat
import subprocess
import time
from collections.abc import Iterable
from pathlib import Path

from . import _safe_resolve
from ._artifacts import artifact, checked

_TIMEOUT = 30
_TEXT_MAX = 1024 * 1024
_ICAT_MAX = 16 * 1024 * 1024
_HASH_MAX = 128 * 1024 * 1024
_PREVIEW = 4096
_ENDPOINTS = (
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
)
_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/dev/null",
    "XDG_CONFIG_HOME": "/dev/null",
    "XDG_DATA_HOME": "/dev/null",
    "LC_ALL": "C",
    "TZ": "UTC",
}


def _executable(binary):
    root = _safe_resolve(".")
    for directory in os.get_exec_path():
        if not os.path.isabs(directory):
            continue
        try:
            if Path(directory).resolve().is_relative_to(root):
                continue
            found = shutil.which(binary, path=directory)
            if not found:
                continue
            program = Path(found).resolve()
        except (RuntimeError, OSError):
            continue
        if program.is_file() and not program.is_relative_to(root):
            return str(program)
    return None


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def _run(command, fd, cap):
    deadline = time.monotonic() + _TIMEOUT
    with subprocess.Popen(
        command,
        env=_ENV,
        cwd="/",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        pass_fds=(fd,),
        start_new_session=True,
        shell=False,
    ) as proc:
        try:
            data = bytearray()
            if proc.stdout is None:
                raise OSError
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    if not selector.select(_remaining(deadline)):
                        raise TimeoutError
                    chunk = os.read(
                        proc.stdout.fileno(), min(65536, cap + 1 - len(data))
                    )
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > cap:
                        raise OverflowError
            if proc.wait(timeout=_remaining(deadline)):
                raise subprocess.CalledProcessError(proc.returncode, command)
            return data
        finally:
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def _open_input(path):
    root = _safe_resolve(".")
    parts = path.relative_to(root).parts
    flags = os.O_RDONLY | os.O_NOFOLLOW
    directory = os.open(root, flags | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
        return os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)


def _source(stream, path, size):
    info = {"path": str(path.relative_to(_safe_resolve("."))), "size_bytes": size}
    if size > _HASH_MAX:
        return {**info, "sha256": None, "sha256_status": "input_exceeds_hash_limit"}
    stream.seek(0)
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        block = stream.read(min(remaining, 1024 * 1024))
        if not block:
            raise OSError
        digest.update(block)
        remaining -= len(block)
    return {**info, "sha256": digest.hexdigest()}


def _records(data, limit, fields):
    text = data.decode("utf-8", "replace")
    rows: Iterable[dict]
    if not fields:
        rows = ({"line": line} for line in text.split("\n") if line.strip())
    else:
        table = csv.reader(io.StringIO(text, newline=""), delimiter="\t", strict=True)
        if fields == "capinfos":
            header = next(table, [])
            values = next(table, [])
            if (
                len(header) < 2
                or len(values) != len(header)
                or next(table, None) is not None
            ):
                raise ValueError
            rows = [dict(zip(header[1:], values[1:], strict=True))]
        else:
            rows = (dict(zip(fields, row, strict=True)) for row in table)
    records: list[dict] = []
    budget = 512 * 1024
    total = 0
    for row in rows:
        total += 1
        if len(records) < limit and budget > 0:
            budget -= len(json.dumps(row))
            if budget >= 0:
                records.append(row)
    return {"records": records, "total": total, "truncated": total > len(records)}


def _inspect(path, binary, options, *, limit=100, fields=None, inode=None):
    try:
        target = checked(path)
    except FileNotFoundError:
        return {"error": "file_not_found"}
    if os.name != "posix" or not os.path.isdir("/dev/fd"):
        return {"error": "unsupported_platform"}
    executable = _executable(binary)
    if not executable:
        return {"error": "tool_not_found", "binary": binary}
    try:
        fd = _open_input(target)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                return {"error": "file_not_found"}
            command = [executable, *options, f"/dev/fd/{fd}"]
            if inode is not None:
                command.append(str(inode))
            data = _run(command, fd, _ICAT_MAX if binary == "icat" else _TEXT_MAX)
            source = _source(stream, target, before.st_size)
            after = os.fstat(fd)
            if any(
                getattr(before, key) != getattr(after, key)
                for key in ("st_size", "st_mtime_ns", "st_ctime_ns")
            ):
                return {"error": "source_changed"}
    except (TimeoutError, subprocess.TimeoutExpired):
        return {"error": "tool_timeout", "binary": binary}
    except OverflowError:
        return {"error": "output_limit_exceeded", "binary": binary}
    except subprocess.CalledProcessError as exc:
        return {"error": "tool_failed", "binary": binary, "exit_code": exc.returncode}
    except OSError:
        return {"error": "io_error", "binary": binary}
    result = {"source": source, "binary": binary}
    if binary == "icat":
        return {
            **result,
            "inode": inode,
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "preview_base64": base64.b64encode(data[:_PREVIEW]).decode("ascii"),
            "truncated": len(data) > _PREVIEW,
        }
    try:
        return {**result, **_records(data, limit, fields)}
    except (csv.Error, ValueError):
        return {"error": "invalid_output", "binary": binary}


def _packets(path, limit, display_filter, additional):
    fields = _ENDPOINTS + additional
    options = [
        "-n",
        "-Y",
        display_filter,
        "-T",
        "fields",
        "-E",
        "occurrence=f",
        "-E",
        "quote=d",
    ]
    for field in fields:
        options.extend(["-e", field])
    return _inspect(path, "tshark", [*options, "-r"], limit=limit, fields=fields)


@artifact(
    "Read capture type, encapsulation, size, packet count and time range with capinfos."
)
def pcap_capture_info(path: str) -> dict:
    return _inspect(
        path,
        "capinfos",
        ["-T", "-t", "-E", "-s", "-c", "-a", "-e", "-u", "-S"],
        fields="capinfos",
    )


@artifact(
    "Show TCP and UDP conversation statistics as TShark report lines from a saved capture."
)
def pcap_conversations(path: str, limit: int = 100) -> dict:
    return _inspect(
        path,
        "tshark",
        ["-n", "-q", "-z", "conv,tcp", "-z", "conv,udp", "-r"],
        limit=limit,
    )


@artifact(
    "Read DNS request frames with the first query name and type from a saved capture."
)
def pcap_dns_queries(path: str, limit: int = 100) -> dict:
    return _packets(
        path,
        limit,
        "dns.flags.response == 0 && dns.qry.name",
        ("dns.qry.name", "dns.qry.type"),
    )


@artifact(
    "Read the first HTTP method, host and URI per decoded request frame from a saved capture."
)
def pcap_http_requests(path: str, limit: int = 100) -> dict:
    return _packets(
        path,
        limit,
        "http.request",
        ("http.request.method", "http.host", "http.request.uri"),
    )


@artifact(
    "Show protocol hierarchy statistics as TShark report lines from a saved capture."
)
def pcap_protocol_hierarchy(path: str, limit: int = 100) -> dict:
    return _inspect(path, "tshark", ["-n", "-q", "-z", "io,phs", "-r"], limit=limit)


@artifact(
    "Read the first TLS handshake type, legacy version and server name per decoded frame."
)
def pcap_tls_handshakes(path: str, limit: int = 100) -> dict:
    return _packets(
        path,
        limit,
        "tls.handshake.type",
        (
            "tls.handshake.type",
            "tls.handshake.version",
            "tls.handshake.extensions_server_name",
        ),
    )


def _raw(offset):
    if type(offset) is not int or not 0 <= offset < 2**53:
        raise ValueError("Invalid sector offset")
    return ["-i", "raw", "-b", "512", "-o", str(offset)]


@artifact(
    "List root directory entries in a raw image at an offset in 512-byte sectors with fls."
)
def sift_tsk_fls_list(path: str, offset: int = 0, limit: int = 100) -> dict:
    return _inspect(path, "fls", _raw(offset), limit=limit)


@artifact(
    "Read filesystem statistics in a raw image at an offset in 512-byte sectors with fsstat."
)
def sift_tsk_fs_stat(path: str, offset: int = 0, limit: int = 100) -> dict:
    return _inspect(path, "fsstat", _raw(offset), limit=limit)


@artifact(
    "Hash a raw image inode with icat and preview up to 4096 bytes in base64. Offset is in 512-byte sectors."
)
def sift_tsk_icat_extract(path: str, inode: int, offset: int = 0) -> dict:
    if type(inode) is not int or not 0 <= inode < 2**53:
        raise ValueError("Invalid inode")
    return _inspect(path, "icat", _raw(offset), inode=inode)


@artifact(
    "Read the partition table of a single raw image with mmls using 512-byte sectors."
)
def sift_tsk_partition_table(path: str, limit: int = 100) -> dict:
    return _inspect(path, "mmls", ["-i", "raw", "-b", "512"], limit=limit)
