"""Export the editable diagrams and render the illustrated case walkthrough."""

from __future__ import annotations

import argparse
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from PIL import Image, ImageDraw, ImageFont

DOCS = Path(__file__).resolve().parents[1] / "docs"
SCREENSHOTS = DOCS / "screenshots"
DIAGRAMS = ("dfir-architecture", "review-decisions")
MAC_DRAWIO = Path("/Applications/draw.io.app/Contents/MacOS/draw.io")


def export_diagrams() -> None:
    """Check both renders before replacing either published illustration."""
    executable = shutil.which("drawio") or shutil.which("draw.io")
    if not executable and MAC_DRAWIO.is_file():
        executable = str(MAC_DRAWIO)
    if not executable:
        raise SystemExit("Install draw.io Desktop or use --screenshots-only.")

    with TemporaryDirectory(dir=DOCS) as temporary:
        for name in DIAGRAMS:
            source = DOCS / f"{name}.drawio"
            target = Path(temporary) / f"{name}.png"
            if not source.is_file() or source.is_symlink():
                raise SystemExit(f"Expected a local diagram at {source.name}.")
            subprocess.run(
                [
                    executable,
                    "--export",
                    "--format",
                    "png",
                    "--scale",
                    "1.7",
                    "--border",
                    "0",
                    "--output",
                    str(target),
                    str(source),
                ],
                check=True,
                timeout=90,
            )
            with Image.open(target, formats=["PNG"]) as preview:
                if min(preview.size) < 800:
                    raise ValueError(
                        f"Unexpected diagram size for {name}: {preview.size}"
                    )
                preview.verify()
        for name in DIAGRAMS:
            (Path(temporary) / f"{name}.png").replace(DOCS / f"{name}.png")
            print(f"Updated docs/{name}.png")


# Synthetic notes for the two-host walkthrough. No evidence or run outputs are read.
STAGES = (
    (
        "01-init",
        "Test the first hypothesis",
        "Did credential theft lead to access on the file server?",
        (
            ("MCP session", "Check the available tools"),
            ("Process records", "get_process_tree"),
            ("Sign-in records", "analyze_windows_logons"),
        ),
        "Compare both hosts before attributing the sign-in.",
    ),
    (
        "02-investigate",
        "Trace the suspected sequence",
        "Check each step against a separate artifact.",
        (
            ("T1059.001", "PowerShell execution"),
            ("T1003.001", "Possible LSASS memory access"),
            ("T1021.002", "Possible use of an admin share"),
        ),
        "These signals alone cannot establish Pass-the-Hash.",
    ),
    (
        "03-contradiction",
        "Revisit the timeline",
        "An earlier file timestamp challenges the initial sequence.",
        (
            ("14:21:55 UTC", "File timestamp discrepancy"),
            ("14:23:09 UTC", "File server sign-in"),
            ("Earlier access?", "Check scheduled task history"),
        ),
        "Check clock skew and alternate explanations.",
    ),
    (
        "04-final",
        "Review the evidence and audit trail",
        "Keep the original observations separate from the inference.",
        (
            ("Observation", "An earlier task record exists"),
            ("Open question", "Who created the task and why?"),
            ("Audit check", "Verify the linked SHA-256 entries"),
        ),
        "An intact log cannot establish who accessed the host.",
    ),
)


def font(
    size: int, *, mono: bool = False, bold: bool = False
) -> ImageFont.FreeTypeFont:
    family = "DejaVuSansMono" if mono else "DejaVuSans"
    suffix = "-Bold" if bold else ""
    mac = "Menlo" if mono else "Helvetica"
    for path, index in (
        (f"/System/Library/Fonts/{mac}.ttc", int(bold)),
        (f"/usr/share/fonts/truetype/dejavu/{family}{suffix}.ttf", 0),
        (f"{family}{suffix}.ttf", 0),
    ):
        try:
            return ImageFont.truetype(path, size, index=index)
        except OSError:
            continue
    raise SystemExit("Install DejaVu Sans and DejaVu Sans Mono to render the examples.")


def render_stage(
    number: int, title: str, question: str, rows: tuple, note: str
) -> Image.Image:
    width, height = 1280, 710
    navy, teal, slate = "#10263C", "#007461", "#425B70"
    image = Image.new("RGB", (width, height), "#F1F7F9")
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, width, 96), fill=navy)
    draw.rectangle((0, 96, width, 103), fill="#80E4CD")

    def label(
        x: int, y: int, text: str, face: ImageFont.FreeTypeFont, color: str, end: int
    ) -> None:
        bounds = draw.textbbox((x, y), text, font=face, anchor="lm")
        while bounds[2] > end and face.size > 28:
            face = face.font_variant(size=face.size - 1)
            bounds = draw.textbbox((x, y), text, font=face, anchor="lm")
        if bounds[2] > end or bounds[3] > height:
            raise ValueError(f"Text exceeds its allotted space: {text!r}")
        draw.text((x, y), text, font=face, fill=color, anchor="lm")

    label(
        52,
        48,
        "AGENTIC-DFIR   /   ILLUSTRATIVE CASE",
        font(30, mono=True, bold=True),
        "#DFECF5",
        920,
    )
    label(
        1024,
        48,
        f"{number:02} / {len(STAGES):02}",
        font(34, mono=True, bold=True),
        "#80E4CD",
        1230,
    )
    label(52, 175, title, font(55, bold=True), navy, 1230)
    label(52, 244, question, font(35), slate, 1230)
    for i, (key, value) in enumerate(rows):
        top = 302 + i * 94
        draw.rectangle((52, top, 1228, top + 88), fill="#FFFFFF")
        draw.rectangle((52, top, 59, top + 88), fill=teal)
        label(82, top + 43, key, font(32, bold=True), teal, 418)
        label(430, top + 43, value, font(34, mono=True), navy, 1210)
    label(52, 646, note, font(35, bold=True), navy, 1230)
    return image


def screenshots() -> None:
    SCREENSHOTS.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=SCREENSHOTS) as temporary:
        for number, (slug, title, question, rows, note) in enumerate(STAGES, 1):
            image = render_stage(number, title, question, rows, note)
            image.save(Path(temporary) / f"dfir-run-{slug}.png", optimize=True)
        for path in sorted(Path(temporary).glob("*.png")):
            path.replace(SCREENSHOTS / path.name)
            print(f"Updated docs/screenshots/{path.name}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subset = parser.add_mutually_exclusive_group()
    subset.add_argument(
        "--screenshots-only",
        action="store_true",
        help="Render the case illustrations with Pillow.",
    )
    subset.add_argument(
        "--diagrams-only",
        action="store_true",
        help="Export the editable diagrams with draw.io Desktop.",
    )
    args = parser.parse_args()
    if not args.screenshots_only:
        export_diagrams()
    if not args.diagrams_only:
        screenshots()


if __name__ == "__main__":
    main()
