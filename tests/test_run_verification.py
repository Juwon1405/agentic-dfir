import hashlib
import json
from pathlib import Path

import pytest
import test_investigation_review as scenario

from dfir_agent import verify

case = scenario.case


def _load(path):
    return json.loads(path.read_bytes())


def _write(path, value):
    path.write_text(json.dumps(value) + "\n", encoding="utf-8")


def _run(inputs, findings, dual, self_review=True):
    scenario.execute(
        inputs,
        scenario.response(findings),
        scenario.response([scenario.decision()]) if dual else None,
        self_review=self_review,
    )
    root = inputs[1]
    path = root / "manifest.json"
    return root, hashlib.sha256(path.read_bytes()).hexdigest()


def test_passes_and_external_digest(case, capsys):
    root, anchor = _run(case, [scenario.finding()], True)
    capsys.readouterr()
    assert verify.main([str(root), "--expected-sha256", anchor]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == {
        "verified": True,
        "anchored": True,
        "files": 11,
        "findings": 1,
        "unresolved": 0,
        "unique_cited_sources": {"analyst": 1, "challenge": 1, "reviewer": 1},
        "challenged_claims": 1,
        "claims_with_distinct_challenge_source": 1,
    }
    assert verify.main([str(root), "--expected-sha256", "f" * 64]) == 1
    assert capsys.readouterr().err == "Run verification failed.\n"
    assert not verify.verify_run(root)["anchored"]
    with pytest.raises(FileExistsError):
        verify.seal_run(root)


def test_a_run_without_self_review_verifies(case):
    root, anchor = _run(case, [scenario.finding()], True, self_review=False)
    result = verify.verify_run(root, anchor)
    assert result["findings"] == 1 and result["challenged_claims"] == 0
    assert set(result["unique_cited_sources"]) == {"analyst", "reviewer"}


def test_a_challenge_file_without_self_review_is_refused(case):
    root, _ = _run(case, [scenario.finding()], True, self_review=False)
    summary = _load(root / "summary.json")
    summary["self_review"] = True
    _write(root / "summary.json", summary)
    with pytest.raises(Exception):
        verify.verify_run(root)


@pytest.mark.parametrize(
    "rows, files", [([], 6), ([scenario.finding("A99")], 6), ([scenario.finding()], 9)]
)
def test_no_review_pass(case, rows, files):
    root, anchor = _run(case, rows, False)
    result = verify.verify_run(root, anchor)
    assert result["files"] == files and result["findings"] == 0
    assert "reviewer" not in result["unique_cited_sources"]


def test_detects_changed_or_missing_files(case, capsys):
    root, anchor = _run(case, [scenario.finding()], True)
    manifest = root / "manifest.json"
    capsys.readouterr()
    for name in _load(manifest)["files"]:
        path = root / name
        original = path.read_bytes()
        path.write_bytes(original + b" ")
        assert verify.main([str(root), "--expected-sha256", anchor]) == 1
        path.unlink()
        assert verify.main([str(root)]) == 1
        path.write_bytes(original)
    assert verify.verify_run(root, anchor)["verified"]
    manifest.unlink()
    assert verify.main([str(root)]) == 1
    out, err = capsys.readouterr()
    assert not out and set(err.splitlines()) == {"Run verification failed."}


def test_rewritten_manifest_and_symlinks(case, tmp_path):
    root, anchor = _run(case, [scenario.finding()], True)
    path = root / "manifest.json"
    value = _load(path)
    value["files"]["../outside"] = "0" * 64
    _write(path, value)
    assert verify.main([str(root)]) == 1
    del value["files"]["../outside"]
    _write(path, value)
    assert verify.verify_run(root)["verified"]
    assert verify.main([str(root), "--expected-sha256", anchor]) == 1
    link = tmp_path / "link"
    link.symlink_to(root, target_is_directory=True)
    assert verify.main([str(link)]) == 1
    for name in ("report.json", "challenge/audit.jsonl", "challenge", "manifest.json"):
        src = root / name
        saved = tmp_path / Path(name).name
        src.rename(saved)
        src.symlink_to(saved, target_is_directory=saved.is_dir())
        assert verify.main([str(root)]) == 1
        src.unlink()
        saved.rename(src)


def test_seal_refuses_invalid_records(case):
    root, _ = _run(case, [scenario.finding()], True)
    (root / "manifest.json").unlink()
    for name, field, value in (
        ("summary.json", "stage", "challenge"),
        ("analyst/audit.jsonl", "inputs", {"changed": True}),
        ("reviewer/calls.jsonl", "audit_id", "missing"),
        ("challenge/calls.jsonl", "call", "R1"),
    ):
        path = root / name
        original = path.read_bytes()
        _write(path, {**_load(path), field: value})
        with pytest.raises(ValueError):
            verify.seal_run(root)
        path.write_bytes(original)
    report = _load(root / "report.json")
    report["findings"][0]["review"]["citations"][0]["tool"] = "wrong"
    _write(root / "report.json", report)
    _write(root / "findings.json", report["findings"])
    with pytest.raises(ValueError):
        verify.seal_run(root)
    assert not (root / "manifest.json").exists()
