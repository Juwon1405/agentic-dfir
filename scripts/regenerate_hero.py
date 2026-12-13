#!/usr/bin/env python3
"""Render the README, documentation and social covers from one illustration.

Run python3 scripts/regenerate_hero.py with Pillow installed. The artwork is
synthetic. The renderer never opens an evidence file or needs a network connection.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
ART = Path(__file__).with_name("evidence-layers.png")
TITLE = "Agentic-DFIR"
SUMMARY = "Read-only tools. Traceable findings."
SCALE = 2


def face(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    """Use Avenir Next on macOS and a portable sans serif elsewhere."""
    avenir = Path("/System/Library/Fonts/Avenir Next.ttc")
    if avenir.is_file():
        return ImageFont.truetype(avenir, size, index=0 if bold else 5)
    try:
        return ImageFont.truetype(
            "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf", size
        )
    except OSError:
        return ImageFont.load_default(size=size)


def label(
    draw: ImageDraw.ImageDraw,
    text: str,
    x: int,
    center: int,
    size: int,
    limit: int,
    color: str,
    bold: bool = False,
) -> None:
    """Fit each line by its ink bounds so the illustration stays clear."""
    while size > 0:
        font = face(size, bold)
        tracking = round(size * (-0.05 if bold else -0.015))
        width = font.getlength(text) + tracking * (len(text) - 1)
        if width <= limit:
            break
        size -= 1
    left, top, _, bottom = font.getbbox(text)
    y = center - (top + bottom) // 2
    for i, char in enumerate(text):
        offset = font.getlength(text[: i + 1]) - font.getlength(char)
        draw.text((x - left + offset + tracking * i, y), char, font=font, fill=color)


def backdrop(w: int, h: int, cx: int, cy: int) -> Image.Image:
    """Build a soft pool of light behind the slides and a faded reference grid."""
    base = Image.new("RGB", (w, h), "#081427")
    radius = int(w * 0.43)
    light = Image.radial_gradient("L").point(
        lambda v: int(255 * max(0, 1 - v / 180) ** 2)
    )
    mask = light.resize((radius * 2, radius * 2), Image.Resampling.BICUBIC)
    base.paste("#154fa4", (cx - radius, cy - radius, cx + radius, cy + radius), mask)
    grid = ImageDraw.Draw(base, "RGBA")
    step = w // 58
    dot = max(1, step // 27)
    for x in range(step // 2, w, step):
        strength = max(0, min(1, (x / w - 0.38) * 3))
        for y in range(step // 2, h, step):
            grid.ellipse(
                (x - dot, y - dot, x + dot, y + dot),
                (143, 193, 255, int(75 * strength)),
            )
    return base


def trace(draw: ImageDraw.ImageDraw, x: int, y: int, unit: int) -> None:
    """Three paths meet at a single observation."""
    for sign in (-1, 0, 1):
        row = y + sign * unit
        draw.line(
            [(x, row), (x + 2 * unit, row), (x + 3 * unit, y), (x + 6 * unit, y)],
            fill="#78b3ff",
            width=max(2, unit // 6),
            joint="curve",
        )
    end = x + 6 * unit
    r = unit * 2 // 5
    draw.ellipse((end - r, y - r, end + r, y + r), fill="#ff8758")


def render(path: str, width: int, height: int, subtitle: str) -> None:
    w, h = width * SCALE, height * SCALE
    social = width < 2 * height
    margin = round(w * 0.06)
    art_width = round(w * (0.45 if social else 0.39))
    cx, cy = int(w * (0.755 if social else 0.76)), h // 2
    page = backdrop(w, h, cx, cy)
    draw = ImageDraw.Draw(page)
    with Image.open(ART) as source:
        art = source.convert("RGBA")
        art.thumbnail((art_width, int(h * 0.96)), Image.Resampling.LANCZOS)
    page.paste(art, (cx - art.width // 2, cy - art.height // 2), art)
    limit = int(w * (0.462 if social else 0.48))
    title_size = round(w * 0.088)
    trace(draw, margin, cy - round(w * 0.088), round(w * 0.008))
    label(draw, TITLE, margin, cy, title_size, limit, "#f5f9ff", bold=True)
    if social:
        lines = subtitle.replace(". ", ".\n").splitlines()
        for i, line in enumerate(lines):
            label(
                draw,
                line,
                margin,
                cy + 94 * SCALE + i * 55 * SCALE,
                42 * SCALE,
                limit,
                "#add2ff",
            )
    else:
        label(
            draw,
            subtitle,
            margin,
            cy + round(w * 0.074),
            round(w * 0.027),
            limit,
            "#add2ff",
        )
    page.resize((width, height), Image.Resampling.LANCZOS).save(
        ROOT / path, optimize=True
    )


if __name__ == "__main__":
    render("agentic-dfir-hero.png", 1920, 540, SUMMARY)
    render("agentic-dfir-thumbnail.png", 1280, 720, SUMMARY)
    render("docs/banner.png", 1200, 300, "Documentation")
