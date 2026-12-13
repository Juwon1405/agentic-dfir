"""
dfir-audit — Append-only JSONL logger with SHA-256 hash chain.

Every MCP call is recorded as one line. Each line contains the SHA-256
of the previous line, forming a tamper-evident chain. The writer appends entries and the verifier checks their chain.
Preserve an independent digest to detect replacement of the whole log.

This is the audit layer that makes every finding traceable.

Thread safety: AuditLogger.log() is protected by a per-instance lock
so concurrent calls from multiple threads cannot interleave the
prev_hash read / entry_hash compute / file append / prev_hash update
critical section. Verified by tests/test_audit_chain.py.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any


__version__ = "3.0.0"

GENESIS_PREV_HASH = "0" * 64  # SHA-256 of "nothing"


@dataclass
class AuditEntry:
    ts: str
    iteration: int
    tool_name: str
    inputs: dict
    output_digest: str              # SHA-256 of full tool output (not the output itself)
    token_count_in: int
    token_count_out: int
    finding_ids: list = field(default_factory=list)
    audit_id: str = ""              # 8-char random hex; filled in by logger
    prev_hash: str = GENESIS_PREV_HASH
    entry_hash: str = ""            # SHA-256 of (prev_hash + canonical body); filled in by logger

    def canonical_body(self) -> str:
        """Everything except entry_hash, in canonical JSON form.

        `default=str` MUST match what AuditLogger.verify() uses below,
        otherwise hash recomputation drifts when inputs contain a
        non-JSON-native type (Path, datetime, etc.). Also matches the
        log-time output_digest serialization for consistency.
        """
        body = {k: v for k, v in asdict(self).items() if k != "entry_hash"}
        return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)


class AuditLogger:
    """Append-only writer. One instance per run."""

    def __init__(self, path: str | Path, run_id: str | None = None) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id or secrets.token_hex(8)
        self._prev_hash = self._load_tail_hash()
        self._lock = threading.Lock()  # Critical section: prev_hash R / hash compute / file append / prev_hash W

    def _load_tail_hash(self) -> str:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return GENESIS_PREV_HASH
        # Read backward in growing chunks until we've captured at least
        # one complete newline-terminated line. The old fixed-4KB seek
        # would truncate the last entry whenever a single entry exceeded
        # 4 KB (very common when `inputs` carries a large dict), causing
        # json.loads on a partial line and breaking resume.
        with self.path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            chunk = 4096
            tail = b""
            while True:
                start = max(0, size - chunk)
                f.seek(start)
                tail = f.read(size - start)
                # We have a complete final line if either we've read from
                # the beginning of the file, or the chunk we read includes
                # an embedded newline (so the *last* line is complete
                # because it ends at file EOF, and is preceded by \n).
                if start == 0 or b"\n" in tail[:-1]:
                    break
                if chunk >= size:
                    break
                chunk *= 2
            lines = tail.splitlines()
        if not lines:
            return GENESIS_PREV_HASH
        # Skip a trailing empty line if the file ends with \n
        last = lines[-1] if lines[-1] else (lines[-2] if len(lines) > 1 else b"")
        if not last:
            return GENESIS_PREV_HASH
        return json.loads(last)["entry_hash"]

    def log(
        self,
        tool_name: str,
        inputs: dict,
        output: Any,
        iteration: int,
        token_count_in: int,
        token_count_out: int,
        finding_ids: list | None = None,
    ) -> str:
        """Record one MCP call. Returns audit_id.

        Thread-safe: the lock serializes the prev_hash read → entry_hash
        compute → file append → prev_hash update sequence so concurrent
        callers cannot produce two entries with the same prev_hash.
        """
        # Hash the output (not the output itself — audit log must stay small)
        output_bytes = json.dumps(output, sort_keys=True, default=str).encode()
        output_digest = "sha256:" + hashlib.sha256(output_bytes).hexdigest()

        with self._lock:
            entry = AuditEntry(
                ts=time.strftime("%Y-%m-%dT%H:%M:%S.", time.gmtime()) + f"{int(time.time()*1000)%1000:03d}Z",
                iteration=iteration,
                tool_name=tool_name,
                inputs=inputs,
                output_digest=output_digest,
                token_count_in=token_count_in,
                token_count_out=token_count_out,
                finding_ids=finding_ids or [],
                audit_id=secrets.token_hex(4),
                prev_hash=self._prev_hash,
            )
            # Chain: hash(prev_hash || canonical_body)
            entry.entry_hash = hashlib.sha256(entry.canonical_body().encode()).hexdigest()

            # Append atomically with O_APPEND semantics.
            # `default=str` MUST match canonical_body() and verify()
            # so a non-JSON-native value in inputs/finding_ids does
            # not crash log() and does not desync the chain hash.
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(asdict(entry), sort_keys=True, default=str) + "\n")
                f.flush()
                os.fsync(f.fileno())

            self._prev_hash = entry.entry_hash
        return entry.audit_id

    @staticmethod
    def verify(path: str | Path) -> tuple[bool, str]:
        """Walk the chain end-to-end. Returns (ok, message)."""
        p = Path(path)
        if not p.exists():
            return False, f"audit log not found: {p}"

        prev = GENESIS_PREV_HASH
        n = 0
        with p.open("r", encoding="utf-8") as f:
            for lineno, raw in enumerate(f, 1):
                raw = raw.strip()
                if not raw:
                    continue
                obj = json.loads(raw)
                if obj["prev_hash"] != prev:
                    return False, f"line {lineno}: prev_hash mismatch (expected {prev[:10]}..., got {obj['prev_hash'][:10]}...)"
                body = {k: v for k, v in obj.items() if k != "entry_hash"}
                # `default=str` MUST match canonical_body() / log()
                # so verify reproduces the same canonical bytes when
                # inputs originally contained Path/datetime/etc.
                canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
                recomputed = hashlib.sha256(canonical.encode()).hexdigest()
                if recomputed != obj["entry_hash"]:
                    return False, f"line {lineno}: entry_hash mismatch (audit_id={obj['audit_id']})"
                prev = obj["entry_hash"]
                n += 1
        return True, f"chain verified: {n} entries, tail={prev[:16]}..."


__all__ = ["AuditLogger", "AuditEntry", "GENESIS_PREV_HASH"]
