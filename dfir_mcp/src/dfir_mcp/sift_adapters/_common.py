"""
sift_adapters._common — Shared helpers for external forensic tools.

Resolve executable paths, check evidence inputs and run subprocesses
with a timeout. Callers can request SHA-256 digests for output files.
Use separate locations for temporary files and retained derived data.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Sequence

# Re-use the parent package's evidence root so external adapters share the same
# sandbox boundary as native dfir-mcp tools.
from dfir_mcp import EVIDENCE_ROOT, PathTraversalAttempt, _safe_resolve, _sha256

# Default subprocess timeout (seconds). Individual adapters may override.
DEFAULT_TIMEOUT_SECONDS = 600  # 10 minutes — generous for a single Volatility plugin


class SiftToolNotFoundError(RuntimeError):
    """Raised when the configured executable cannot be found."""


class SiftToolFailedError(RuntimeError):
    """Raised when an external tool returned a non-zero exit code or hit a timeout."""


@dataclass
class SubprocessResult:
    """Structured result of a subprocess invocation."""
    stdout: str
    stderr: str
    returncode: int
    duration_ms: int
    output_files: dict[str, str]  # name -> sha256 hash


def _repo_bin_dirs() -> list[Path]:
    """Directories the installer stages tool binaries into, searched after
    PATH so an explicit system install or env override always wins. Covers
    both the EZ Tools staging dir (bin/zimmerman/<Tool>/) and the adapter's
    own bin/ (Velociraptor). Resolved relative to this file so it works from
    any CWD and from a fresh clone without environment setup."""
    # _common.py lives at .../dfir_mcp/src/dfir_mcp/sift_adapters/_common.py
    # repo root is five parents up.
    here = Path(__file__).resolve()
    repo = here.parents[4]
    dirs = [
        repo / "bin",
        repo / "bin" / "zimmerman",
        # adapter checkout sits beside the main repo
        repo.parent / "agentic-dfir-collector-adapter" / "bin",
    ]
    return [d for d in dirs if d.is_dir()]


def _search_repo_bins(binary: str) -> str | None:
    """Look for `binary` (or binary.dll / a single-file build) under the
    installer-staged bin dirs. EZ Tools land at bin/zimmerman/<Tool>/<Tool>
    (net9 self-contained single file) so we glob a couple levels deep."""
    names = [binary, f"{binary}.exe", f"{binary}.dll"]
    for d in _repo_bin_dirs():
        # direct child
        for n in names:
            cand = d / n
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
        # one/two levels deep (bin/zimmerman/MFTECmd/MFTECmd)
        for n in names:
            for cand in d.glob(f"*/{n}"):
                if cand.is_file() and os.access(cand, os.X_OK):
                    return str(cand)
            for cand in d.glob(f"*/*/{n}"):
                if cand.is_file() and os.access(cand, os.X_OK):
                    return str(cand)
    return None


def _which(binary: str, env_var: str | None = None) -> str:
    """
    Resolve an external program.

    Prefer a valid executable override (e.g. DFIR_VOLATILITY3_BIN=/opt/vol).
    If the override is unusable, warn and continue with PATH followed by
    installer directories (bin/, bin/zimmerman/ and the adapter bin/).
    Raise SiftToolNotFoundError when no executable can be resolved.
    """
    if env_var:
        override = os.environ.get(env_var)
        if override:
            override_path = Path(override)
            if override_path.is_file() and os.access(override_path, os.X_OK):
                return str(override_path)
            # The override is set but doesn't point at a runnable file. Don't
            # fail here — a leftover/incorrect DFIR_*_BIN (e.g. pointing at
            # /usr/local/bin/yara when yara is actually at /usr/bin/yara) would
            # otherwise mask a binary that's right there on PATH. Warn once and
            # fall through to the PATH / repo-bin lookups below.
            import sys as _sys
            print(
                f"[dfir] warning: {env_var}={override!r} is set but not an "
                f"executable file — ignoring it and looking on PATH instead. "
                f"Unset {env_var} (or point it at the real binary) to silence "
                f"this.",
                file=_sys.stderr,
            )
    found = shutil.which(binary)
    if found:
        return found
    staged = _search_repo_bins(binary)
    if staged:
        return staged
    raise SiftToolNotFoundError(
        f"External tool {binary!r} not found on PATH or in the installer-staged "
        f"bin/ dirs. Set {env_var or 'a tool-specific env var'} to its "
        f"absolute path, or run scripts/install.sh to stage it."
    )


@contextmanager
def _tempdir(prefix: str = "dfir-sift-") -> Iterator[Path]:
    """Create + clean up a per-call temporary working directory."""
    d = tempfile.mkdtemp(prefix=prefix)
    try:
        yield Path(d)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def run_tool(
    cmd: Sequence[str],
    *,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    cwd: str | Path | None = None,
    capture_files: Sequence[str | Path] | None = None,
) -> SubprocessResult:
    """
    Run an external program with a timeout and optional output hashing.

    Args:
        cmd: Command list (NOT a string — no shell interpolation).
        timeout: Hard kill after this many seconds.
        cwd: Working directory. Defaults to None (process cwd).
        capture_files: Output files to SHA-256 after the command runs.

    Returns:
        SubprocessResult with stdout/stderr/returncode/duration + output hashes.

    Raises:
        SiftToolFailedError: non-zero exit or timeout.
    """
    import time
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        raise SiftToolFailedError(
            f"External tool timed out after {timeout}s: {cmd[0]}"
        ) from e
    except FileNotFoundError as e:
        raise SiftToolNotFoundError(f"binary not found: {cmd[0]}") from e

    duration_ms = int((time.monotonic() - start) * 1000)

    output_files: dict[str, str] = {}
    if capture_files:
        for f in capture_files:
            p = Path(f)
            if p.is_file():
                output_files[str(p)] = _sha256(p)

    if proc.returncode != 0:
        raise SiftToolFailedError(
            f"{cmd[0]} exited with code {proc.returncode}: "
            f"{proc.stderr[:200] if proc.stderr else '(no stderr)'}"
        )

    return SubprocessResult(
        stdout=proc.stdout,
        stderr=proc.stderr,
        returncode=proc.returncode,
        duration_ms=duration_ms,
        output_files=output_files,
    )


def safe_evidence_input(path_str: str) -> Path:
    """
    Check that an input path resolves inside EVIDENCE_ROOT and exists.
    Call this helper before passing an evidence path to an external tool.
    """
    p = _safe_resolve(path_str)
    if not p.exists():
        raise PathTraversalAttempt(f"evidence path does not exist: {path_str!r}")
    return p


def jsonify(obj) -> str:
    """Serialize for stdout / audit log. Handles bytes + datetime gracefully."""
    return json.dumps(obj, default=str, separators=(",", ":"), ensure_ascii=False)


__all__ = [
    "DEFAULT_TIMEOUT_SECONDS",
    "EVIDENCE_ROOT",
    "PathTraversalAttempt",
    "SiftToolFailedError",
    "SiftToolNotFoundError",
    "SubprocessResult",
    "_sha256",
    "_tempdir",
    "_which",
    "jsonify",
    "run_tool",
    "safe_evidence_input",
]
