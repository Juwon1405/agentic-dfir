from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]


def invoke(root: Path, *args: str | Path) -> subprocess.CompletedProcess[str]:
    env = {
        name: os.environ[name] for name in ("PATH", "SYSTEMROOT") if name in os.environ
    }
    env.update(HOME=str(root), PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run(
        [sys.executable, str(REPO / "analyze.py"), *map(str, args)],
        cwd=root,
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )


@pytest.fixture
def evidence(tmp_path: Path) -> Path:
    tree = tmp_path / "evidence copy"
    tree.mkdir()
    (tree / "events.jsonl").write_text('{"event":"synthetic"}\n')
    return tree


def test_no_input_displays_help_without_running_samples(tmp_path):
    result = invoke(tmp_path)
    assert result.returncode == 0, result.stderr
    assert "--evidence" in result.stdout and "--all-samples" in result.stdout
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("flags", [(), ("--preflight",)])
def test_keyless_preflight_leaves_evidence_and_output_untouched(
    tmp_path, evidence, flags
):
    event = evidence / "events.jsonl"
    before = (event.read_bytes(), event.stat().st_mtime_ns)
    out = tmp_path / "new results"
    result = invoke(
        tmp_path, "--evidence", evidence, "--case-id", "CASE-001", "--out", out, *flags
    )
    assert result.returncode == 0, result.stderr
    assert not out.exists()
    assert list(evidence.iterdir()) == [event]
    assert (event.read_bytes(), event.stat().st_mtime_ns) == before


@pytest.mark.parametrize("case", ["empty", "symlink", "inside", "traversal", "mixed"])
def test_preflight_rejects_invalid_inputs(tmp_path, evidence, case):
    out = tmp_path / "results"
    extra: list[str] = []
    if case == "empty":
        (evidence / "events.jsonl").unlink()
    elif case == "symlink":
        outside = tmp_path / "outside"
        outside.write_text("synthetic")
        (evidence / "alias").symlink_to(outside)
    elif case == "inside":
        out = evidence / "results"
    elif case == "traversal":
        extra = ["--case-id", "../escape"]
    elif case == "mixed":
        extra = ["--case", "self-evaluation/case-01"]
    result = invoke(tmp_path, "--evidence", evidence, "--out", out, *extra)
    assert result.returncode != 0
    assert "Traceback" not in result.stderr
    assert not out.exists()


def test_live_requires_an_explicit_review_choice(tmp_path, evidence):
    out = tmp_path / "results"
    args = ("--evidence", evidence, "--out", out, "--live", "--model", "example-model")
    for extra in ((), ("--review-model", "example-model")):
        result = invoke(tmp_path, *args, *extra)
        assert result.returncode != 0
        assert "Traceback" not in result.stderr
        assert "ANTHROPIC_API_KEY" not in result.stderr
        assert not out.exists()


def test_live_without_credentials_stops_before_writing(tmp_path, evidence):
    out = tmp_path / "results"
    for choice in (("--single-model",), ("--review-model", "review-model")):
        result = invoke(
            tmp_path,
            "--evidence",
            evidence,
            "--out",
            out,
            "--live",
            "--model",
            "primary-model",
            *choice,
        )
        assert result.returncode != 0
        assert "ANTHROPIC_API_KEY" in result.stderr
        assert not out.exists()


def test_auth_status_omits_keys_and_local_paths(monkeypatch, capsys):
    from dfir_agent import auth

    monkeypatch.setenv("ANTHROPIC_API_KEY", "synthetic-prefix" + "x" * 18 + "tail")
    monkeypatch.setattr(
        auth,
        "load_credentials",
        lambda: {
            "_path": "private-location",
            "expires_at": 123,
            "access_token": "private-placeholder",
        },
    )
    auth.print_status()
    output = capsys.readouterr()
    assert "API key configured" in output.out
    for term in ("synthetic", "tail", "private-location", "private-placeholder"):
        assert term not in output.out + output.err
