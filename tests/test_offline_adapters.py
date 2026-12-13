import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

import dfir_mcp
from dfir_mcp import _offline

pytestmark = pytest.mark.skipif(
    os.name != "posix" or not Path("/dev/fd").is_dir(),
    reason="Requires POSIX descriptor paths",
)

CASES = {
    "pcap_capture_info": ("capinfos", "-T"),
    "pcap_conversations": ("tshark", "conv,tcp"),
    "pcap_dns_queries": ("tshark", "dns.qry.name"),
    "pcap_http_requests": ("tshark", "http.request.method"),
    "pcap_protocol_hierarchy": ("tshark", "io,phs"),
    "pcap_tls_handshakes": ("tshark", "tls.handshake.extensions_server_name"),
    "sift_tsk_fls_list": ("fls", "-o"),
    "sift_tsk_fs_stat": ("fsstat", "-o"),
    "sift_tsk_icat_extract": ("icat", "-o"),
    "sift_tsk_partition_table": ("mmls", "raw"),
}
SAMPLE = b"synthetic sample"
EXTRACT = bytes(range(256)) * 17
NAME = "-odd file.001"
COMMON = b'"1"\t"100.0"\t"192.0.2.1"\t\t"192.0.2.2"\t\t'
PACKETS = {
    "pcap_dns_queries": (b'"demo.test"\t"1"', "dns.qry.name", "demo.test"),
    "pcap_http_requests": (b'"GET"\t"demo.test"\t"/a"', "http.request.uri", "/a"),
    "pcap_tls_handshakes": (b'"1"\t"0x0303"\t"demo.test"', "tls.handshake.type", "1"),
}


@pytest.fixture
def evidence(tmp_path, monkeypatch):
    root = tmp_path / "case"
    root.mkdir()
    monkeypatch.setattr(dfir_mcp, "EVIDENCE_ROOT", root)
    (root / NAME).write_bytes(SAMPLE)
    return root


def _args(name, path=NAME):
    args = {"path": path}
    if CASES[name][0] in {"fls", "fsstat", "icat"}:
        args["offset"] = 1
    if name == "sift_tsk_icat_extract":
        args["inode"] = 3
    elif name != "pcap_capture_info":
        args["limit"] = 1
    return args


def test_offline_inventory():
    assert {
        name for name in dfir_mcp._REGISTRY if name.startswith(("pcap_", "sift_tsk_"))
    } == CASES.keys()


@pytest.mark.parametrize("name", CASES)
def test_dispatch(name, evidence, monkeypatch):
    binary, marker = CASES[name]
    calls = []
    monkeypatch.setattr(_offline, "_executable", lambda key: "/bin/" + key)

    def simulate(command, fd, cap):
        calls.append(command)
        assert command[0] == "/bin/" + binary
        assert marker in command
        assert str(evidence) not in " ".join(command)
        descriptor = f"/dev/fd/{fd}"
        assert Path(descriptor).read_bytes() == SAMPLE
        assert cap == (_offline._ICAT_MAX if binary == "icat" else _offline._TEXT_MAX)
        if binary == "tshark":
            assert command[-2:] == ["-r", descriptor]
            assert "-n" in command
            assert not {"-w", "-i", "-X", "-N"}.intersection(command)
            if name in PACKETS:
                return (COMMON + PACKETS[name][0] + b"\n") * 2
            if name == "pcap_conversations":
                assert "conv,udp" in command
        elif binary == "capinfos":
            assert command[-1] == descriptor
            return b"File name\tNumber of packets\n/dev/fd/5\t2\n"
        else:
            expected = ["-i", "raw", "-b", "512"]
            if binary != "mmls":
                expected += ["-o", "1"]
            expected += [descriptor]
            if binary == "icat":
                expected.append("3")
            assert command[1:] == expected
            if binary == "icat":
                return EXTRACT
        return b"first\n  second\n"

    monkeypatch.setattr(_offline, "_run", simulate)
    result = dfir_mcp.call_tool(name, _args(name))
    assert len(calls) == 1
    assert result["source"] == {
        "path": NAME,
        "size_bytes": len(SAMPLE),
        "sha256": hashlib.sha256(SAMPLE).hexdigest(),
    }
    assert result["binary"] == binary
    if binary == "icat":
        assert result["size_bytes"] == len(EXTRACT)
        assert result["sha256"] == hashlib.sha256(EXTRACT).hexdigest()
        assert base64.b64decode(result["preview_base64"]) == EXTRACT[:4096]
        assert result["truncated"]
    elif binary == "capinfos":
        assert result["records"] == [{"Number of packets": "2"}]
        assert result["total"] == 1 and not result["truncated"]
    else:
        assert result["total"] == 2 and result["truncated"]
        assert len(result["records"]) == 1
        if name in PACKETS:
            _, key, value = PACKETS[name]
            assert result["records"][0][key] == value
            assert result["records"][0]["ip.src"] == "192.0.2.1"
        else:
            assert result["records"] == [{"line": "first"}]
    assert {p.name: p.read_bytes() for p in evidence.iterdir()} == {NAME: SAMPLE}


@pytest.mark.parametrize("name", CASES)
def test_forbidden_arguments_and_paths(name, evidence, monkeypatch):
    monkeypatch.setattr(
        _offline, "_executable", lambda key: pytest.fail("binary lookup")
    )
    outside = evidence.parent / "outside"
    outside.write_bytes(SAMPLE)
    (evidence / "escape").symlink_to(outside)
    os.mkfifo(evidence / "pipe")
    for path in ("../outside", str(outside), "escape", "bad\x00path"):
        with pytest.raises(dfir_mcp.PathTraversalAttempt):
            dfir_mcp.call_tool(name, _args(name, path))
    for path in (".", "missing", "pipe"):
        assert dfir_mcp.call_tool(name, _args(name, path)) == {
            "error": "file_not_found"
        }
    args = _args(name)
    with pytest.raises(TypeError):
        dfir_mcp.call_tool(name, {**args, "args": ["-w", "output"]})
    for key in args.keys() - {"path"}:
        for value in (-1, False, "-o", 2**53):
            with pytest.raises((ValueError, TypeError)):
                dfir_mcp.call_tool(name, {**args, key: value})


@pytest.mark.parametrize("name", CASES)
def test_missing_binary_and_sanitized_failure(name, evidence, monkeypatch):
    monkeypatch.setattr(_offline, "_executable", lambda key: None)
    assert dfir_mcp.call_tool(name, _args(name)) == {
        "error": "tool_not_found",
        "binary": CASES[name][0],
    }
    monkeypatch.setattr(_offline, "_executable", lambda key: "/bin/" + key)

    def fail(command, fd, cap):
        raise subprocess.CalledProcessError(2, command, b"partial", b"private")

    monkeypatch.setattr(_offline, "_run", fail)
    assert dfir_mcp.call_tool(name, _args(name)) == {
        "error": "tool_failed",
        "binary": CASES[name][0],
        "exit_code": 2,
    }


def test_executable_cannot_come_from_case_or_relative_path(evidence, monkeypatch):
    executable = evidence / "fls"
    executable.write_bytes(b"test")
    executable.chmod(0o700)
    alternate = evidence.parent / "bin"
    alternate.mkdir()
    (alternate / "fls").symlink_to(executable)
    monkeypatch.chdir(evidence)
    monkeypatch.setenv(
        "PATH", os.pathsep.join((".", "", str(evidence), str(alternate)))
    )
    assert _offline._executable("fls") is None
    (evidence / "icat").symlink_to(sys.executable)
    assert _offline._executable("icat") is None


def test_subprocess_isolation_and_limits(evidence, monkeypatch):
    monkeypatch.setenv("SYNTHETIC_SECRET", "should not pass")
    with (evidence / NAME).open("rb") as stream:
        fd = stream.fileno()
        command = [sys.executable, "-I", "-B", "-S", "-c"]
        code = (
            "import os, sys, json\n"
            "print(json.dumps([os.getcwd(), os.getenv('SYNTHETIC_SECRET'), os.getenv('HOME'), "
            "sys.stdin.read(), open(sys.argv[1], 'rb').read().decode()]))\n"
        )
        output = _offline._run([*command, code, f"/dev/fd/{fd}"], fd, 1024)
        assert json.loads(output) == ["/", None, "/dev/null", "", SAMPLE.decode()]
        assert _offline._run([*command, "print('A')"], fd, 2) == b"A\n"
        with pytest.raises(OverflowError):
            _offline._run([*command, "print('A' * 2000000)"], fd, 2)
        with pytest.raises(subprocess.CalledProcessError):
            _offline._run([*command, "raise SystemExit(3)"], fd, 10)
        monkeypatch.setattr(_offline, "_TIMEOUT", 0.1)
        with pytest.raises(TimeoutError):
            _offline._run([*command, "import time\ntime.sleep(60)"], fd, 10)


@pytest.mark.parametrize(
    ("failure", "error"),
    [
        (TimeoutError, "tool_timeout"),
        (OverflowError, "output_limit_exceeded"),
        (OSError, "io_error"),
    ],
)
def test_no_partial_hash_on_error(failure, error, evidence, monkeypatch):
    def fail(*args):
        raise failure

    monkeypatch.setattr(_offline, "_executable", lambda key: "/bin/icat")
    monkeypatch.setattr(_offline, "_run", fail)
    assert _offline.sift_tsk_icat_extract(NAME, 3) == {"error": error, "binary": "icat"}


def test_malformed_table_and_hash_limit(evidence, monkeypatch):
    monkeypatch.setattr(_offline, "_executable", lambda key: "/bin/" + key)
    monkeypatch.setattr(_offline, "_run", lambda *args: b"bad output\n")
    assert _offline.pcap_dns_queries(NAME)["error"] == "invalid_output"
    assert _offline.pcap_capture_info(NAME)["error"] == "invalid_output"
    monkeypatch.setattr(_offline, "_HASH_MAX", 1)
    result = _offline.sift_tsk_fs_stat(NAME)
    assert result["source"]["sha256"] is None
    assert result["source"]["sha256_status"] == "input_exceeds_hash_limit"
    monkeypatch.setattr(_offline, "_run", lambda *args: b"x" * 600000)
    result = _offline.sift_tsk_fs_stat(NAME)
    assert result["truncated"] and result["total"] == 1 and result["records"] == []


def _pcap():
    capture = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    dns = bytes.fromhex("000101000001000000000000") + b"\x04demo\x04test\0\0\1\0\1"
    http = b"GET /a HTTP/1.1\r\nHost: demo.test\r\n\r\n"
    sni = b"\x00\x0c\x00\x00\x09demo.test"
    extension = struct.pack("!HH", 0, len(sni)) + sni
    hello = b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x00\x2f\x01\x00"
    hello += struct.pack("!H", len(extension)) + extension
    handshake = b"\x01" + len(hello).to_bytes(3, "big") + hello
    tls = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    for port, payload in ((53, dns), (80, http), (443, tls)):
        if port == 53:
            transport = struct.pack("!HHHH", 52000, port, 8 + len(payload), 0)
            protocol = 17
        else:
            transport = struct.pack("!HHIIHHHH", 52000, port, 1, 1, 0x5018, 1024, 0, 0)
            protocol = 6
        ip = struct.pack(
            "!BBHHHBBHII",
            0x45,
            0,
            20 + len(transport) + len(payload),
            1,
            0,
            64,
            protocol,
            0,
            0xC0000201,
            0xC0000202,
        )
        frame = bytes(12) + b"\x08\x00" + ip + transport + payload
        capture.extend(struct.pack("<IIII", 100, port, len(frame), len(frame)) + frame)
    return bytes(capture)


def _disk():
    image = bytearray(2881 * 512)
    image[446:462] = bytes.fromhex("0000020001feffff") + struct.pack("<II", 1, 2880)
    image[510:512] = b"\x55\xaa"
    volume = memoryview(image)[512:]
    volume[:11] = b"\xeb\x3c\x90MSDOS5.0"
    struct.pack_into(
        "<HBHBHHBHHHII", volume, 11, 512, 1, 1, 2, 224, 2880, 240, 9, 18, 2, 1, 0
    )
    volume[38] = 0x29
    volume[43:62] = b"NO NAME    FAT12   "
    volume[510:512] = b"\x55\xaa"
    for sector in (1, 10):
        volume[sector * 512 : sector * 512 + 6] = b"\xf0\xff\xff\xff\x0f\x00"
    entry = volume[19 * 512 : 19 * 512 + 32]
    entry[:12] = b"HELLO   TXT\x20"
    struct.pack_into("<HI", entry, 26, 2, len(SAMPLE))
    volume[33 * 512 : 33 * 512 + len(SAMPLE)] = SAMPLE
    return bytes(image)


@pytest.mark.parametrize("name", CASES)
def test_installed_binary(name, evidence):
    binary = CASES[name][0]
    data = _pcap() if name.startswith("pcap_") else _disk()
    if not _offline._executable(binary):
        pytest.skip(f"Optional executable {binary} is unavailable")
    (evidence / NAME).write_bytes(data)
    args = _args(name)
    args.pop("limit", None)
    result = dfir_mcp.call_tool(name, args)
    assert "error" not in result, result
    assert result["source"]["sha256"] == hashlib.sha256(data).hexdigest()
    if binary == "icat":
        assert base64.b64decode(result["preview_base64"]) == SAMPLE
        assert result["sha256"] == hashlib.sha256(SAMPLE).hexdigest()
        assert not result["truncated"]
    elif name in PACKETS:
        _, key, value = PACKETS[name]
        assert result["records"][0][key] == value
    elif binary == "capinfos":
        assert result["records"][0]["Number of packets"] == "3"
    else:
        report = "\n".join(row["line"] for row in result["records"])
        expected = {
            "pcap_conversations": "192.0.2.1",
            "pcap_protocol_hierarchy": "dns",
            "sift_tsk_fls_list": "HELLO.TXT",
            "sift_tsk_fs_stat": "FAT12",
            "sift_tsk_partition_table": "DOS Partition Table",
        }
        assert expected[name] in report
    assert {p.name: p.read_bytes() for p in evidence.iterdir()} == {NAME: data}


def test_no_directory_swap_escape(evidence, monkeypatch):
    folder = evidence / "folder"
    folder.mkdir()
    (folder / NAME).write_bytes(SAMPLE)
    outside = evidence.parent / "outside"
    outside.mkdir()
    (outside / NAME).write_bytes(b"outside")

    def swap(binary):
        folder.rename(evidence / "previous")
        folder.symlink_to(outside, target_is_directory=True)
        return "/bin/" + binary

    monkeypatch.setattr(_offline, "_executable", swap)
    monkeypatch.setattr(_offline, "_run", lambda *args: pytest.fail("process started"))
    assert _offline.pcap_capture_info(f"folder/{NAME}")["error"] == "io_error"


def test_seekable_descriptor_and_source_hash(evidence, monkeypatch):
    folder = evidence / "folder"
    folder.mkdir()
    (folder / NAME).write_bytes(SAMPLE)
    monkeypatch.setattr(_offline, "_executable", lambda key: sys.executable)
    runner = _offline._run

    def inspect(command, fd, cap):
        code = (
            "import sys\n"
            "with open(sys.argv[1], 'rb') as source:\n"
            "    source.seek(2)\n"
            "    sys.stdout.buffer.write(source.read())\n"
        )
        return runner(
            [sys.executable, "-I", "-B", "-S", "-c", code, command[-2]], fd, cap
        )

    monkeypatch.setattr(_offline, "_run", inspect)
    result = _offline.sift_tsk_icat_extract(f"folder/{NAME}", 3)
    assert base64.b64decode(result["preview_base64"]) == SAMPLE[2:]
    assert result["sha256"] == hashlib.sha256(SAMPLE[2:]).hexdigest()
    assert result["source"]["sha256"] == hashlib.sha256(SAMPLE).hexdigest()


def test_reject_changed_source(evidence, monkeypatch):
    monkeypatch.setattr(_offline, "_executable", lambda key: "/bin/" + key)

    def simulate_external_change(command, fd, cap):
        (evidence / NAME).write_bytes(SAMPLE + b" changed")
        return b"discard this result"

    monkeypatch.setattr(_offline, "_run", simulate_external_change)
    assert _offline.sift_tsk_icat_extract(NAME, 3) == {"error": "source_changed"}
