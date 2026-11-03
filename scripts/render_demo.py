"""Render the recorded asciicast as PNG scenes; requires Pillow and ffmpeg."""

import argparse
import json
import shutil
import subprocess
import tempfile
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont


def render(source: Path, destination: Path) -> None:
    executable = shutil.which("ffmpeg")
    if executable is None:
        raise SystemExit("ffmpeg is required")
    records = [json.loads(line) for line in source.read_text().splitlines()]
    events = records[1:]
    font_path = subprocess.run(
        [shutil.which("fc-match") or "fc-match", "-f", "%{file}", "monospace"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    font = ImageFont.truetype(font_path, 20)
    small = ImageFont.truetype(font_path, 17)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="unix-pass-demo-render-") as temporary:
        root = Path(temporary)
        playlist = []
        for index, event in enumerate(events[:-1]):
            frame = Image.new("RGB", (1280, 800), "#101722")
            draw = ImageDraw.Draw(frame)
            draw.rounded_rectangle((20, 20, 1260, 780), radius=16, fill="#172131")
            for x, color in ((45, "#ee6a61"), (70, "#efbd4f"), (95, "#5cc65c")):
                draw.ellipse((x, 40, x + 13, 53), fill=color)
            draw.text(
                (130, 37),
                "unix-pass-mcp | real MCP calls, synthetic credentials",
                font=small,
                fill="#a6b7ce",
            )
            text = event[2].replace("\x1b[2J\x1b[H", "").replace("\r", "")
            lines = [
                part for line in text.splitlines() for part in (textwrap.wrap(line, 94) or [""])
            ]
            for number, line in enumerate(lines[:26]):
                color = "#78dba9" if line.startswith(">") else "#d9e5f4"
                draw.text((43, 88 + number * 24), line, font=font, fill=color)
            draw.text(
                (43, 744),
                f"{index + 1:02d}/{len(events) - 1:02d}   |   github.com/Neanderthal/unix-pass-mcp",
                font=small,
                fill="#8ba1bc",
            )
            path = root / f"scene-{index:02d}.png"
            frame.save(path)
            playlist += [f"file '{path}'", f"duration {events[index + 1][0] - event[0]}"]
        playlist.append(f"file '{path}'")
        listing = root / "scenes.txt"
        listing.write_text("\n".join(playlist) + "\n")
        subprocess.run(
            [
                executable,
                "-y",
                "-loglevel",
                "error",
                "-f",
                "concat",
                "-safe",
                "0",
                "-i",
                str(listing),
                "-vf",
                "fps=10,format=yuv420p",
                "-c:v",
                "libx264",
                "-preset",
                "fast",
                "-crf",
                "24",
                "-movflags",
                "+faststart",
                str(destination),
            ],
            check=True,
        )
    gif = destination.with_suffix(".gif")
    subprocess.run(
        [
            executable,
            "-y",
            "-loglevel",
            "error",
            "-i",
            str(destination),
            "-filter_complex",
            "fps=3,scale=960:-1:flags=lanczos,split[a][b];[a]palettegen[p];[b][p]paletteuse",
            str(gif),
        ],
        check=True,
    )
    print(f"Rendered {destination} and {gif}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, nargs="?", default=Path("docs/assets/demo.cast"))
    parser.add_argument("--output", type=Path, default=Path("docs/assets/demo.mp4"))
    args = parser.parse_args()
    render(args.source, args.output)
