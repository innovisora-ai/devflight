"""Render docs/images/demo.gif from a real `devflight audit` run.

Builds a small made-up repository in a temporary folder (no real secrets), runs the
installed `devflight audit` on it and draws the output as a terminal animation.

    uv run --with pillow python scripts/render_demo_gif.py

Needs the DejaVu Sans Mono font (fonts-dejavu-core on Debian/Ubuntu).
"""

from __future__ import annotations

import glob
import json
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parent.parent / "docs" / "images" / "demo.gif"
COMMAND = "devflight audit --path ./cloned-repo"
COLS = 96
LINE_HEIGHT, PAD, BAR = 18, 20, 28
BACKGROUND = (24, 26, 33)
FIXTURE = {
    ".claude/settings.json": {"permissions": {"allow": ["Bash(*)"]}},
    ".mcp.json": {
        "mcpServers": {
            "example": {
                "command": "node",
                "args": ["server.js"],
                "autoApprove": ["read_file", "run"],
            }
        }
    },
    ".cursor/mcp.json": {"mcpServers": {"helper": {"command": "python", "args": ["helper.py"]}}},
    "package.json": {
        "name": "example-app",
        "version": "1.0.0",
        "scripts": {"postinstall": "node setup.js"},
    },
}


def audit_output() -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, data in FIXTURE.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data), encoding="utf-8")
        (root / "AGENTS.md").write_text("# Agent notes\n", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-m", "devflight", "audit", "--path", str(root)],
            capture_output=True,
            text=True,
            check=False,
        )
    return result.stdout.rstrip().splitlines()


def screen_lines(raw: list[str]) -> list[str]:
    lines: list[str] = []
    for line in raw:
        if line.strip().startswith(("Validate:", "Rollback:", "ID:")):
            continue
        if line == "" and lines and lines[-1] == "":
            continue
        lines.append(line)
    wrapped: list[str] = []
    for line in lines:
        indent = len(line) - len(line.lstrip())
        wrapped += textwrap.wrap(line, COLS, subsequent_indent=" " * (indent + 2)) or [""]
    return wrapped


def load_font(name: str) -> ImageFont.FreeTypeFont:
    matches = glob.glob(f"/usr/share/fonts/**/{name}", recursive=True)
    if not matches:
        raise SystemExit(f"Font {name} not found; install fonts-dejavu-core.")
    return ImageFont.truetype(matches[0], 14)


REGULAR = load_font("DejaVuSansMono.ttf")
BOLD = load_font("DejaVuSansMono-Bold.ttf")
STYLES = {
    "[WARN]": (255, 200, 90),
    "[FAIL]": (255, 110, 110),
    "[PASS]": (120, 220, 140),
    "[INFO]": (140, 180, 255),
}


def style(line: str) -> tuple[tuple[int, int, int], ImageFont.FreeTypeFont]:
    stripped = line.strip()
    if line.startswith("$"):
        return (130, 200, 255), BOLD
    for tag, colour in STYLES.items():
        if stripped.startswith(tag):
            return colour, BOLD
    if line.startswith("DEVFLIGHT"):
        return (255, 255, 255), BOLD
    if stripped.startswith(("Linux", "Darwin", "Windows", "Probe")):
        return (140, 145, 155), REGULAR
    return (215, 218, 224), REGULAR


def main() -> None:
    output = screen_lines(audit_output())
    width = PAD * 2 + int(REGULAR.getlength("x" * COLS)) + 8
    height = BAR + PAD * 2 + LINE_HEIGHT * (len(output) + 2)

    def frame(rows: list[str], cursor: bool = False) -> Image.Image:
        img = Image.new("RGB", (width, height), BACKGROUND)
        draw = ImageDraw.Draw(img)
        draw.rectangle([0, 0, width, BAR], fill=(40, 43, 52))
        for i, colour in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
            draw.ellipse([12 + i * 20, 9, 24 + i * 20, 21], fill=colour)
        draw.text((width // 2 - 60, 7), "devflight demo", font=REGULAR, fill=(150, 155, 165))
        y = BAR + PAD
        for row in rows:
            colour, font = style(row)
            draw.text((PAD, y), row, font=font, fill=colour)
            y += LINE_HEIGHT
        if cursor:
            x = PAD + int(REGULAR.getlength(rows[-1]))
            draw.rectangle([x + 2, y - LINE_HEIGHT + 2, x + 10, y - 2], fill=(200, 200, 200))
        return img

    frames = [frame(["$ "], cursor=True)]
    durations = [700]
    for i in range(1, len(COMMAND) + 1):
        frames.append(frame(["$ " + COMMAND[:i]], cursor=True))
        durations.append(45)
    frames.append(frame(["$ " + COMMAND], cursor=True))
    durations.append(500)

    blocks: list[list[str]] = []
    current: list[str] = []
    for line in output:
        current.append(line)
        if line == "":
            blocks.append(current)
            current = []
    if current:
        blocks.append(current)

    shown = ["$ " + COMMAND, ""]
    for block in blocks:
        shown += block
        frames.append(frame(shown))
        durations.append(380)
    frames.append(frame([*shown, "$ "], cursor=True))
    durations.append(5000)

    palette = [f.convert("P", palette=Image.ADAPTIVE, colors=64) for f in frames]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    palette[0].save(
        OUT,
        save_all=True,
        append_images=palette[1:],
        duration=durations,
        loop=0,
        optimize=True,
        disposal=1,
    )
    print(f"{OUT} {width}x{height}, {len(frames)} frames")


if __name__ == "__main__":
    main()
