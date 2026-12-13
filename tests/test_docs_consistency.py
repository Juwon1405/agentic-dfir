from __future__ import annotations

import json
import re
import sys
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

import pytest

REPO = Path(__file__).resolve().parents[1]
SRC_DIRS = [
    REPO / "dfir_audit" / "src",
    REPO / "dfir_mcp" / "src",
    REPO / "dfir_agent" / "src",
    REPO / "dfir_corr" / "src",
]
for _d in SRC_DIRS:
    if _d.is_dir() and str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

COMPANION_MODULES = {"dfir_collector_adapter"}



def doc_files() -> list[Path]:
    found: set[Path] = set()
    for pattern in (
        "README.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "docs/**/*.md",
        "dfir_*/README.md",
        "dfir_playbook/README.md",
        "dfir_sigma/README.md",
        "examples/README.md",
        "scripts/README.md",
        "tests/README.md",
        ".github/**/*.md",
    ):
        found.update(p for p in REPO.glob(pattern) if p.is_file())
    return sorted(found)


DOC_FILES = doc_files()
DOC_IDS = [str(p.relative_to(REPO)) for p in DOC_FILES]


def rel(path: Path) -> str:
    return str(path.relative_to(REPO))



_FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
_INLINE_CODE_RE = re.compile(r"`+[^`]*`+")
_HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
_HTML_ANCHOR_RE = re.compile(r"""<a\s+(?:name|id)=["']([^"']+)["']""", re.I)
_MD_LINK_RE = re.compile(r"\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
_HTML_LINK_RE = re.compile(r"""<(?:a|img)\s[^>]*?(?:href|src)=["']([^"']+)["']""", re.I)


@lru_cache(maxsize=None)
def numbered_lines(path: Path) -> tuple[tuple[int, str, bool], ...]:
    out = []
    fence_marker: str | None = None
    for no, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = _FENCE_RE.match(line)
        if m:
            marker = m.group(1)
            if fence_marker is None:
                fence_marker = marker[0]
                out.append((no, line, True))
                continue
            if marker[0] == fence_marker:
                fence_marker = None
                out.append((no, line, True))
                continue
        out.append((no, line, fence_marker is not None))
    return tuple(out)


def prose_lines(path: Path) -> list[tuple[int, str]]:
    return [
        (no, _INLINE_CODE_RE.sub(" ", text))
        for no, text, fenced in numbered_lines(path)
        if not fenced
    ]


def heading_text_to_slug(text: str) -> str:
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = text.replace("`", "").replace("*", "").replace("~", "")
    text = text.strip().lower()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"\s", "-", text)
    return text


@lru_cache(maxsize=None)
def anchors_in(path: Path) -> frozenset[str]:
    seen: dict[str, int] = {}
    anchors: set[str] = set()
    for _no, text, fenced in numbered_lines(path):
        if fenced:
            continue
        m = _HEADING_RE.match(text)
        if m:
            slug = heading_text_to_slug(m.group(2))
            if slug in seen:
                seen[slug] += 1
                slug = f"{slug}-{seen[slug]}"
            else:
                seen[slug] = 0
            anchors.add(slug)
        for a in _HTML_ANCHOR_RE.finditer(text):
            anchors.add(a.group(1))
    return frozenset(anchors)


def links_in(path: Path) -> list[tuple[int, str]]:
    out = []
    for no, text in prose_lines(path):
        for m in _MD_LINK_RE.finditer(text):
            out.append((no, m.group(1)))
        for m in _HTML_LINK_RE.finditer(text):
            out.append((no, m.group(1)))
    return out



@pytest.mark.parametrize("doc", DOC_FILES, ids=DOC_IDS)
def test_relative_links_and_anchors_resolve(doc: Path):
    failures = []
    for no, target in links_in(doc):
        lowered = target.lower()
        if lowered.startswith(("http://", "https://", "mailto:")):
            continue
        path_part, _, fragment = target.partition("#")
        path_part = unquote(path_part)
        if path_part:
            resolved = (doc.parent / path_part).resolve()
            if not resolved.exists():
                failures.append(f"{rel(doc)}:{no} → {target}  (missing file)")
                continue
        else:
            resolved = doc
        if fragment and resolved.is_file() and resolved.suffix.lower() == ".md":
            if fragment not in anchors_in(resolved):
                failures.append(f"{rel(doc)}:{no} → {target}  (no such anchor)")
    assert not failures, "unresolved links:\n  " + "\n  ".join(failures)



_MODULE_RE = re.compile(r"\bpython3?\s+-m\s+((?:dfir_|scripts\.)[\w.]*)")
_PATH_RE = re.compile(
    r"(?<![\w/.-])(?:\./)?("
    r"scripts/eval/[\w-]+\.py"
    r"|scripts/[\w-]+\.py"
    r"|examples/[\w-]+\.sh"
    r"|analyze\.py"
    r")\b"
)


def module_exists(module: str) -> bool:
    parts = module.split(".")
    for base in [REPO, *SRC_DIRS]:
        candidate = base.joinpath(*parts)
        if candidate.with_suffix(".py").is_file():
            return True
        if candidate.is_dir() and (
            (candidate / "__init__.py").is_file() or (candidate / "__main__.py").is_file()
        ):
            return True
    return False


@pytest.mark.parametrize("doc", DOC_FILES, ids=DOC_IDS)
def test_referenced_commands_exist(doc: Path):
    failures = []
    for no, text, _fenced in numbered_lines(doc):
        for m in _MODULE_RE.finditer(text):
            module = m.group(1).rstrip(".")
            if module.split(".")[0] in COMPANION_MODULES:
                continue
            if not module_exists(module):
                failures.append(f"{rel(doc)}:{no} → python3 -m {module}  (module not in tree)")
        for m in _PATH_RE.finditer(text):
            if not (REPO / m.group(1)).is_file():
                failures.append(f"{rel(doc)}:{no} → {m.group(1)}  (file not in tree)")
    assert not failures, "documented commands that do not exist:\n  " + "\n  ".join(failures)



@lru_cache(maxsize=None)
def tool_surface() -> dict[str, int]:
    from dfir_mcp import list_tools

    tools = list_tools()
    sift = [t for t in tools if t["name"].startswith(("sift_", "pcap_"))]
    return {"total": len(tools), "native": len(tools) - len(sift), "sift": len(sift)}


_NUM = r"\b(\d+)[*_]{0,2}\s+"

_COUNT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(_NUM + r"native\b", re.I), "native"),
    (
        re.compile(
            _NUM + r"(?:external|optional|SIFT(?:\s+Workstation)?)"
            r"(?:\s+tool)?\s+adapters?\b(?!\s+layer)",
            re.IGNORECASE,
        ),
        "sift",
    ),
    (re.compile(_NUM + r"SIFT\b(?=\s*(?:[).,;:—–-]|=|$))", re.IGNORECASE), "sift"),
    (re.compile(_NUM + r"(?:typed[,\s]+)?(?:read-only\s+)?(?:MCP\s+)?tools\b", re.I), "total"),
    (
        re.compile(
            _NUM + r"(?:typed[,\s]+)?(?:read-only\s+|registered\s+)"
            r"(?P<native>native\s+)?(?:forensic\s+)?functions\b",
            re.I,
        ),
        "functions",
    ),
    (re.compile(_NUM + r"functions\b(?=,?\s+\d+\s+native\b)", re.I), "total"),
    (re.compile(_NUM + r"total\b(?=\s*[—–-]*\s*\d+\s+native\b)", re.I), "total"),
]

_HISTORY_ROW_RE = re.compile(r"^\s*\|\s*\d{4}-\d{2}-\d{2}\s*\|[^|]*\bv\d+\.\d+")


def _is_history_row(text: str) -> bool:
    return bool(_HISTORY_ROW_RE.match(text))


@pytest.mark.parametrize("doc", DOC_FILES, ids=DOC_IDS)
def test_tool_surface_numbers(doc: Path):
    surface = tool_surface()
    failures = []
    for no, text in prose_lines(doc):
        if _is_history_row(text):
            continue
        for pattern, key in _COUNT_PATTERNS:
            for m in pattern.finditer(text):
                if key == "functions":
                    key_here = "native" if m.group("native") else "total"
                else:
                    key_here = key
                expected = surface[key_here]
                if int(m.group(1)) != expected:
                    failures.append(
                        f"{rel(doc)}:{no} → \"{m.group(0).strip()}\" "
                        f"(computed {key_here} = {expected})"
                    )
    assert not failures, (
        f"tool-surface counts disagree with dfir_mcp.list_tools() {surface}:\n  "
        + "\n  ".join(failures)
    )


def test_tool_surface_is_nonempty():
    surface = tool_surface()
    assert surface["native"] > 0 and surface["sift"] > 0



_CHANGELOG_HEADING_RE = re.compile(r"^## \[([^\]]+)\]")
_PYPROJECT_VERSION_RE = re.compile(r'^version\s*=\s*"([^"]+)"', re.M)


def changelog_released_version() -> str:
    for line in (REPO / "CHANGELOG.md").read_text(encoding="utf-8").splitlines():
        m = _CHANGELOG_HEADING_RE.match(line)
        if m and m.group(1).lower() != "unreleased":
            return m.group(1).strip()
    raise AssertionError("CHANGELOG.md has no released '## [x.y.z]' heading")


def test_changelog_version_matches_every_pyproject():
    released = changelog_released_version()
    pyprojects = sorted(REPO.glob("*/pyproject.toml"))
    assert pyprojects, "no */pyproject.toml found"
    mismatches = []
    for p in pyprojects:
        m = _PYPROJECT_VERSION_RE.search(p.read_text(encoding="utf-8"))
        version = m.group(1) if m else "<missing>"
        if version != released:
            mismatches.append(f"{rel(p)} version = {version}")
    assert not mismatches, (
        f"CHANGELOG.md newest release is [{released}] but:\n  " + "\n  ".join(mismatches)
    )



_GROUND_TRUTH_RE = re.compile(_NUM + r"ground[- ]truth\s+findings\b", re.I)


def bundled_ground_truth_count() -> int:
    truth_files = sorted(REPO.glob("examples/case-studies/*/*/truth.json"))
    assert truth_files, "no examples/case-studies/*/*/truth.json found"
    total = 0
    for tf in truth_files:
        data = json.loads(tf.read_text(encoding="utf-8"))
        total += len(data.get("ground_truth_findings", []))
    return total


def test_ground_truth_finding_count_matches_docs():
    expected = bundled_ground_truth_count()
    failures = []
    for doc in DOC_FILES:
        for no, text in prose_lines(doc):
            if _is_history_row(text):
                continue
            for m in _GROUND_TRUTH_RE.finditer(text):
                if int(m.group(1)) != expected:
                    failures.append(f"{rel(doc)}:{no} → \"{m.group(0).strip()}\"")
    assert not failures, (
        f"bundled truth.json files hold {expected} ground-truth findings, but:\n  "
        + "\n  ".join(failures)
    )


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))


def test_runtime_versions_match_the_distribution():
    import subprocess

    from dfir_mcp.server import SERVER_INFO

    import dfir_agent
    import dfir_audit
    import dfir_corr
    import dfir_mcp

    expected = changelog_released_version()
    for package in (dfir_agent, dfir_audit, dfir_corr, dfir_mcp):
        assert package.__version__ == expected, package.__name__
    assert SERVER_INFO["version"] == expected
    output = subprocess.check_output(
        [sys.executable, str(REPO / "analyze.py"), "--version"], text=True
    )
    assert output.strip() == f"Agentic-DFIR {expected}"

def test_external_cases_are_distinct_from_external_adapters():
    patterns = [pattern for pattern, key in _COUNT_PATTERNS if key == "sift"]
    assert any(p.search("25 external tool adapters") for p in patterns)
    assert any(p.search("25 optional adapters") for p in patterns)
    assert not any(p.search("3 external-evaluation cases") for p in patterns)
