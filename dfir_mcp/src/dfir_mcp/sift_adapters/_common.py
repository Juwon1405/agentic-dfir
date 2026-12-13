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

from dfir_mcp import EVIDENCE_ROOT, PathTraversalAttempt, _safe_resolve, _sha256

DEFAULT_TIMEOUT_SECONDS = 600


class SiftToolNotFoundError(RuntimeError):
    pass


class SiftToolFailedError(RuntimeError):
    pass


@dataclass
class SubprocessResult:
    stdout: str
    stderr: str
    returncode: int
    duration_ms: int
    output_files: dict[str, str]


def _repo_bin_dirs() -> list[Path]:
    here = Path(__file__).resolve()
    repo = here.parents[4]
    dirs = [
        repo / "bin",
        repo / "bin" / "zimmerman",
        repo.parent / "agentic-dfir-collector-adapter" / "bin",
    ]
    return [d for d in dirs if d.is_dir()]


def _search_repo_bins(binary: str) -> str | None:
    names = [binary, f"{binary}.exe", f"{binary}.dll"]
    for d in _repo_bin_dirs():
        for n in names:
            cand = d / n
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
        for n in names:
            for cand in d.glob(f"*/{n}"):
                if cand.is_file() and os.access(cand, os.X_OK):
                    return str(cand)
            for cand in d.glob(f"*/*/{n}"):
                if cand.is_file() and os.access(cand, os.X_OK):
                    return str(cand)
    return None


def _which(binary: str, env_var: str | None = None) -> str:
    if env_var:
        override = os.environ.get(env_var)
        if override:
            override_path = Path(override)
            if override_path.is_file() and os.access(override_path, os.X_OK):
                return str(override_path)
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
    p = _safe_resolve(path_str)
    if not p.exists():
        raise PathTraversalAttempt(f"evidence path does not exist: {path_str!r}")
    return p


def jsonify(obj) -> str:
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
