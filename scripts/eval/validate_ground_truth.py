#!/usr/bin/env python3
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CS = REPO / "examples" / "case-studies"
EXTERNAL_TIER = "external-evaluation"
DERIVED = {"self_correction_event", "audit_chain", "correlation_finding"}


def mcp_tools():
    src = str(REPO / "dfir_mcp" / "src")
    if src not in sys.path:
        sys.path.insert(0, src)
    import dfir_mcp
    return set(dfir_mcp._REGISTRY.keys())


def is_external(tier):
    return tier == EXTERNAL_TIER


def path_exists(rel, root):
    full = root / rel
    return full.exists() or Path(str(full).rstrip("/")).exists()


def check_function(fn, tools):
    if not fn:
        return (False, "expected_function missing")
    fn = fn.strip()
    if fn.startswith("("):
        return (None, "unimplemented description")
    parts = [re.split(r"\s*\(", p)[0].strip() for p in re.split(r"[+,]", fn)]
    parts = [p for p in parts if p]
    missing = [p for p in parts if p not in tools]
    if missing:
        return (False, f"unregistered function: {missing}")
    return (True, "")


def main():
    strict = "--strict" in sys.argv
    tools = mcp_tools()
    print(f"Validating against {len(tools)} registered MCP tools\n")

    total_fail = total_warn = 0
    for gt in sorted(CS.glob("*/case-*/truth.json")):
        tier = gt.parent.parent.name
        case = f"{tier}/{gt.parent.name}"
        case_root = gt.parent / "evidence_root"
        ext = is_external(tier)
        d = json.loads(gt.read_text(encoding="utf-8"))
        findings = d.get("ground_truth_findings", [])

        case_fail, case_warn = [], []
        for f in findings:
            fid = f.get("finding_id", "?")
            at = f.get("artifact_type")
            fn = f.get("expected_dfir_mcp_function") or f.get("expected_function")
            derived = at in DERIVED

            state, reason = check_function(fn, tools)
            if state is False and reason == "expected_function missing" and derived:
                pass
            elif state is False:
                (case_warn if ext else case_fail).append(f"{fid}: {reason}")
            elif state is None and not ext:
                case_fail.append(f"{fid}: unimplemented-description function in internal case ({fn[:40]})")

            if derived or ext:
                continue
            ep = f.get("evidence_path")
            hp = f.get("host_path")
            if not ep:
                case_fail.append(f"{fid}: evidence_path missing")
            elif not path_exists(ep, case_root):
                case_fail.append(f"{fid}: evidence_path does not exist ({ep})")
            if hp and ep and hp != ep:
                if path_exists(hp, case_root) and path_exists(ep, case_root):
                    case_warn.append(f"{fid}: host != evidence (both exist: {hp} vs {ep})")
                else:
                    case_fail.append(f"{fid}: host != evidence mismatch ({hp} vs {ep})")

        tag = " [external]" if ext else ""
        if case_fail:
            print(f"  FAIL {case}{tag} - {len(case_fail)}")
            for x in case_fail[:12]:
                print(f"      {x}")
            total_fail += len(case_fail)
        elif case_warn:
            print(f"  WARN {case}{tag} - {len(case_warn)}")
            for x in case_warn[:12]:
                print(f"      {x}")
            total_warn += len(case_warn)
        else:
            print(f"  OK   {case}{tag}")

    print(f"\nTotal FAIL {total_fail} / WARN {total_warn}")
    if total_fail or (strict and total_warn):
        print(">>> validation failed - blocking commit / CI")
        sys.exit(1)
    print(">>> validation passed")


if __name__ == "__main__":
    main()
