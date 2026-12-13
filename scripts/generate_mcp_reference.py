"""Render the public MCP reference from local declarations without calling tools."""

from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import re
import sys
from html import escape
from importlib import import_module
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "mcp-reference.md"
for package in ("dfir_mcp", "dfir_corr", "dfir_audit"):
    sys.path.insert(0, str(ROOT / package / "src"))

dfir_mcp = import_module("dfir_mcp")


def literal(value: object) -> str:
    """Preserve JSON strings, booleans and empty strings in a table cell."""
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False)
    return "`" + encoded.replace("|", r"\|").replace("`", r"\u0060") + "`"


def prose(text: str) -> str:
    """Keep descriptions on a single line and escape Markdown table delimiters."""
    value = escape(" ".join(text.split()), quote=False)
    return value.replace("|", r"\|").replace("$", r"\$")


def default_text(prop: dict, parameter: inspect.Parameter, required: bool) -> str:
    if required:
        return "—"
    if "default" in prop:
        return literal(prop["default"])
    fallback = parameter.default
    if fallback is inspect.Parameter.empty:
        raise ValueError(f"Optional input {parameter.name} has no handler default")
    if fallback is None:
        return "Omit"
    return literal(fallback) + " (handler)"


def argument_row(
    name: str, prop: dict, parameter: inspect.Parameter, required: bool
) -> str:
    kind = prop["type"]
    if "items" in prop:
        kind = f"array of {prop['items']['type']}"
    details = []
    if "enum" in prop:
        details.append("Allowed values " + ", ".join(map(literal, prop["enum"])))
    for key, label in (("minimum", "Minimum"), ("maximum", "Maximum")):
        if key in prop:
            details.append(f"{label} {literal(prop[key])}")
    if "pattern" in prop:
        details.append("Pattern " + literal(prop["pattern"]))
    if prop.get("description"):
        details.append(prose(prop["description"]))
    cells = [
        f"`{name}`",
        kind,
        "Required" if required else "Optional",
        default_text(prop, parameter, required),
        "<br>".join(details) or "—",
    ]
    return "| " + " | ".join(cells) + " |"


def render_tool(tool: dict) -> list[str]:
    name = tool["name"]
    spec = dfir_mcp._REGISTRY[name]
    handler = spec.handler
    source = Path(inspect.getfile(handler)).resolve().relative_to(ROOT).as_posix()
    schema = tool["inputSchema"]
    params = inspect.signature(handler).parameters
    properties = schema["properties"]
    required = set(schema.get("required", []))
    if not required.issubset(properties):
        raise ValueError(f"Unknown required input in {name}")
    # The first sentence gives the purpose. The registry retains the complete help.
    purpose = re.split(
        r"(?<=[.!?])\s+(?=[A-Z])", tool["description"].strip(), maxsplit=1
    )[0]
    # Retain provenance, privacy and cost notes for these workflows.
    if name in {"parse_jsonl_events", "match_sigma_rules", "sift_plaso_log2timeline"}:
        purpose = tool["description"]
    lines = [
        f"### `{name}`",
        "",
        prose(purpose),
        "",
        f"Handler [`{handler.__module__}.{handler.__name__}`](../{source})",
        "",
    ]
    if properties:
        lines += [
            "| Argument | JSON type | Presence | Default | Limits and notes |",
            "| --- | --- | --- | --- | --- |",
        ]
        for key in sorted(properties, key=lambda k: k not in required):
            lines.append(
                argument_row(key, properties[key], params[key], key in required)
            )
        lines.append("")
    else:
        lines += ["No arguments. Pass `{}`.", ""]
    if schema.get("additionalProperties"):
        lines += ["This tool also accepts additional fields.", ""]
    return lines


def render() -> str:
    tools = sorted(dfir_mcp.list_tools(), key=lambda t: t["name"])
    groups = {
        "Native tools": [t for t in tools if not t["name"].startswith("sift_")],
        "External adapters": [t for t in tools if t["name"].startswith("sift_")],
    }
    lines = [
        "# MCP tool reference",
        "",
        f"The registry exposes {len(tools)} tools. Select a group to find an input schema.",
        "For the investigation workflow, see [Running an investigation](./investigations.md).",
        "",
        "| Group | Registered |",
        "| --- | ---: |",
    ]
    for group, entries in groups.items():
        slug = group.lower().replace(" ", "-")
        lines.append(f"| [{group}](#{slug}) | {len(entries)} |")
    lines += [
        "",
        "Pass arguments as a JSON object. Use paths relative to the evidence root for evidence files.",
        "Keep derived files separate. A registered external adapter may require a binary missing on your host.",
        "Check local availability with `python3 scripts/check_sift_tools.py`.",
        "",
        "Defaults are JSON values from the schema unless marked `handler`.",
        "Where the table says **Omit**, leave out the optional key to use the handler's default.",
        "Do not send `null` unless the type allows it. Minimum and maximum values are inclusive.",
        "Omitted bounds mean the schema lists no bound. The handler may still limit its output.",
        "",
    ]
    for group, entries in groups.items():
        lines += [f"## {group}", ""]
        index = [f"[`{t['name']}`](#{t['name']})" for t in entries]
        for start in range(0, len(index), 4):
            lines.append("- " + ", ".join(index[start : start + 4]))
        lines.append("")
        for tool in entries:
            lines.extend(render_tool(tool))
    # Include full descriptions and all schema fields in the drift check.
    encoded = json.dumps(
        tools, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    lines += [
        "## Regenerating this reference",
        "",
        "Edit the tool declarations and run these commands from the repository root.",
        "The generator reads schemas and handler signatures without opening evidence or invoking tools.",
        "",
        "```bash",
        "python3 scripts/generate_mcp_reference.py",
        "python3 scripts/generate_mcp_reference.py --check",
        "```",
        "",
        f"Registry SHA-256 `{digest}`",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail if the reference is missing or stale.",
    )
    args = parser.parse_args()
    content = render().encode("utf-8")
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_bytes() != content:
            print(
                "Run python3 scripts/generate_mcp_reference.py to refresh docs/mcp-reference.md.",
                file=sys.stderr,
            )
            return 1
        print("docs/mcp-reference.md matches the registry.")
    else:
        OUTPUT.write_bytes(content)
        print("Updated docs/mcp-reference.md.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
