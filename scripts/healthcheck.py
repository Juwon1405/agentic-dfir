#!/usr/bin/env python3
from __future__ import annotations

import importlib
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

REPO = Path(__file__).resolve().parents[1]
SRC_DIRS = [REPO / pkg / "src" for pkg in ("dfir_audit", "dfir_mcp", "dfir_agent", "dfir_corr")]
for _p in SRC_DIRS:
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
sys.path.insert(0, str(REPO))

_failures: list[str] = []
_ok: list[str] = []


def _check(name: str, fn) -> None:
    try:
        detail = fn()
        _ok.append(f"[ok]   {name}: {detail}")
    except Exception as e:
        _failures.append(f"[FAIL] {name}: {type(e).__name__}: {e}")


def _py_version():
    v = sys.version_info
    assert v >= (3, 10), f"Python 3.10+ required, found {v.major}.{v.minor}"
    return f"{v.major}.{v.minor}.{v.micro}"


def _imports():
    for mod in ("dfir_audit", "dfir_mcp", "dfir_agent", "dfir_corr"):
        importlib.import_module(mod)
    return "dfir_audit, dfir_mcp, dfir_agent, dfir_corr importable"


def _deps():
    from importlib.metadata import version
    seen = []
    for dist in ("anthropic", "mcp", "duckdb", "PyYAML", "python-registry", "requests"):
        try:
            seen.append(f"{dist}=={version(dist)}")
        except Exception:
            seen.append(f"{dist}=<missing>")
    missing = [s for s in seen if s.endswith("<missing>")]
    assert not missing, f"missing dependencies: {missing} (pip install -r requirements.txt)"
    return ", ".join(seen)


def _mcp_surface():
    import dfir_mcp
    reg = dfir_mcp._REGISTRY
    sift = [k for k in reg if k.startswith(("sift_", "pcap_"))]
    total, native = len(reg), len(reg) - len(sift)
    assert total > 0 and native > 0 and len(sift) > 0, \
        f"tool surface looks wrong: total={total} native={native} sift={len(sift)}"
    return f"{total} tools ({native} native + {len(sift)} external adapters)"


def _adapter_cli():
    env = dict(os.environ)
    candidates = []
    if os.environ.get("DFIR_ADAPTER_DIR"):
        candidates.append(Path(os.environ["DFIR_ADAPTER_DIR"]) / "src")
    candidates.append(REPO.parent / "agentic-dfir-collector-adapter" / "src")
    try:
        import dfir_collector_adapter
        py_path = env.get("PYTHONPATH", "")
    except ModuleNotFoundError as exc:
        if exc.name != "dfir_collector_adapter":
            raise
        src = next((c for c in candidates if (c / "dfir_collector_adapter").is_dir()), None)
        if src is None and not env.get("DFIR_ADAPTER_DIR"):
            return "optional adapter absent. Prepared evidence directories work without it."
        assert src is not None, (
            "collector adapter not importable and not found at DFIR_ADAPTER_DIR "
            "or ../agentic-dfir-collector-adapter/src "
            "(install it: pip install -e ../agentic-dfir-collector-adapter)"
        )
        py_path = (str(src) + os.pathsep + env.get("PYTHONPATH", "")).rstrip(os.pathsep)
    env["PYTHONPATH"] = py_path
    r = subprocess.run([sys.executable, "-m", "dfir_collector_adapter", "--help"],
                       check=False, capture_output=True, text=True, env=env)
    assert r.returncode == 0, f"adapter --help exit {r.returncode}: {r.stderr[-200:]}"
    assert "--source" in r.stdout, "adapter CLI missing --source contract"
    return "python3 -m dfir_collector_adapter --help OK (--source zip|image)"


def _layout():
    import analyze
    cases = analyze.discover_cases()
    tiers = {c.tier for c in cases}
    assert tiers == {"self-evaluation", "external-evaluation"}, f"tiers={tiers}"
    for c in cases:
        assert c.truth_path.is_file(), f"{c.ref} missing truth.json"
    c01 = analyze.get_case("self-evaluation/case-01")
    assert c01.has_evidence, "self-evaluation/case-01 evidence_root not bundled"
    return f"{len(cases)} cases across both tiers; case-01 evidence bundled"


def _investigation_cli():
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT") if key in os.environ}

    def run(*args):
        return subprocess.run(
            [sys.executable, "analyze.py", *args],
            cwd=REPO, check=False, capture_output=True, text=True, env=env, timeout=20,
        )

    with TemporaryDirectory() as directory:
        root = Path(directory)
        env.update(HOME=str(root), PYTHONDONTWRITEBYTECODE="1")
        evidence = root / "input"
        evidence.mkdir()
        (evidence / "events.jsonl").write_text('{"event":"synthetic"}\n')
        out = root / "result"
        args = ("--evidence", str(evidence), "--out", str(out))
        check = run(*args, "--preflight")
        if check.returncode != 0 or out.exists():
            raise RuntimeError("Preflight failed or wrote output.")
        live = run(*args, "--live", "--single-model")
        if live.returncode == 0 or "ANTHROPIC_API_KEY" not in live.stderr or out.exists():
            raise RuntimeError("Live analysis must stop before work without a key.")
    return "Offline preflight passed. Live analysis requires credentials."


def _sift_tools():
    from scripts.check_sift_tools import inventory

    results = inventory()
    missing = [row["binary"] for row in results if not row["available"]]
    total = len(results)
    avail = total - len(missing)
    if avail == total:
        return f"{avail}/{total} external tool paths resolved"
    return (f"{avail}/{total} external tool paths resolved. Missing: "
            f"{', '.join(missing)} (see "
            f"scripts/check_sift_tools.py)")


def _disk_image_tools():
    import shutil
    tools = {
        "mmls": "sleuthkit",
        "tsk_recover": "sleuthkit",
        "ewfmount": "ewf-tools / libewf",
    }
    present = [t for t in tools if shutil.which(t)]
    missing = [t for t in tools if not shutil.which(t)]
    if not missing:
        return (f"{len(present)}/{len(tools)} present "
                f"(mmls, tsk_recover, ewfmount)")
    pkgs = sorted({tools[t] for t in missing})
    return (f"⚠ {len(present)}/{len(tools)} present; MISSING {', '.join(missing)} "
            f"for disk-image preparation. Debian/Ubuntu packages: "
            f"sudo apt install {' '.join(pkgs).replace('ewf-tools / libewf','ewf-tools')} "
            f"(check requirements for your image format)")


def main() -> int:
    print("Agentic-DFIR healthcheck (API-free)\n")
    _check("python version", _py_version)
    _check("local imports", _imports)
    _check("dependencies", _deps)
    _check("MCP tool surface", _mcp_surface)
    _check("collector adapter CLI", _adapter_cli)
    _check("case-study layout", _layout)
    _check("investigation CLI", _investigation_cli)
    _check("external tool binaries", _sift_tools)
    _check("disk-image tools (external cases)", _disk_image_tools)

    for line in _ok:
        print(line)
    for line in _failures:
        print(line, file=sys.stderr)

    if _failures:
        print(f"\n[FAIL] Healthcheck failed: {len(_failures)} check(s) did not pass.",
              file=sys.stderr)
        return 1

    print("\n[OK] Core checks passed. Review the optional tools above before analysis.")
    print("Next steps:")
    print("python3 analyze.py --evidence /path/to/evidence --preflight")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
