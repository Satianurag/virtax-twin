#!/usr/bin/env python3
"""Render the Virtax Twin demo video (<= 180 s, 1280x720, H.264) from real run evidence.

Frames are rendered with ImageMagick (Menlo, dark terminal style) from the
claim-checked on-screen text in scripts/video_content.py, then assembled with
ffmpeg into docs/media/virtax-twin-demo.mp4 (H.264, yuv420p, faststart) with
docs/media/poster.png and docs/media/beat-sheet.md.

Usage: python3 scripts/make-video.py [--out MP4] [--poster PNG] [--beat-sheet MD]
                                     [--keep-frames DIR]
Requires: magick (ImageMagick 7), ffmpeg/ffprobe, /System/Library/Fonts/Menlo.ttc.
"""

from __future__ import annotations

import argparse
import json
import math
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))

import check_claims  # noqa: E402
import video_content as vc  # noqa: E402

MAGICK = shutil.which("magick") or shutil.which("convert")
FFMPEG = shutil.which("ffmpeg")
FFPROBE = shutil.which("ffprobe")
FONT = "/System/Library/Fonts/Menlo.ttc"

W, H = 1280, 720
FPS = 10

BG_TOP = "#101823"
BG_BOT = "#070a0f"
PANEL = "#0b1118"
PANEL_BORDER = "#243040"
RULE = "#1f2a38"
TEXT = "#e6edf3"
OUT = "#c9d1d9"
DIM = "#8b949e"
MUTED = "#6e7681"
ACCENT = "#79c0ff"
KEY = "#f2cc60"
OK = "#7ee787"
WARN = "#ffa657"
FAIL = "#ff7b72"
PROMPT = "#7ee787"

STYLE_COLOR = {
    "cmd": TEXT,
    "out": OUT,
    "dim": MUTED,
    "ok": OK,
    "warn": WARN,
    "fail": FAIL,
    "key": KEY,
    "accent": ACCENT,
    "plain": TEXT,
}


def cw(size: float) -> float:
    """Measured Menlo advance width (px/char) at a given pointsize."""
    return round(size * 0.6) + 0.02


def esc(text: str) -> str:
    return text.replace("%", "%%")


def fmt_time(seconds: float) -> str:
    s = int(round(seconds))
    return f"{s // 60}:{s % 60:02d}"


def wrap_plain(text: str, max_chars: int) -> list[str]:
    """Greedy word wrap; hard-breaks tokens longer than max_chars."""
    if max_chars < 8:
        max_chars = 8
    words = text.split(" ")
    lines: list[str] = []
    cur = ""
    for word in words:
        while len(word) > max_chars:
            if cur:
                lines.append(cur)
                cur = ""
            lines.append(word[:max_chars])
            word = word[max_chars:]
        if not cur:
            cur = word
        elif len(cur) + 1 + len(word) <= max_chars:
            cur += " " + word
        else:
            lines.append(cur)
            cur = word
    if cur:
        lines.append(cur)
    return lines or [""]


def wrap_line(text: str, max_chars: int) -> list[str]:
    """Wrap one screen line, preserving leading indentation on continuations."""
    if len(text) <= max_chars:
        return [text]
    indent = len(text) - len(text.lstrip(" "))
    prefix = " " * indent
    parts = wrap_plain(text[indent:], max_chars - indent)
    return [prefix + p for p in parts]


def wrap_term_line(text: str, max_chars: int) -> list[str]:
    if text.startswith("$ "):
        parts = wrap_plain(text[2:], max_chars - 2)
        return ["$ " + parts[0]] + ["  " + p for p in parts[1:]]
    return wrap_line(text, max_chars)


class Canvas:
    def __init__(self) -> None:
        self.args = [MAGICK, "-size", f"{W}x{H}", f"gradient:{BG_TOP}-{BG_BOT}"]

    def _draw(self, prim: str, fill: str | None, stroke: str | None = None, sw: float = 1) -> None:
        self.args += ["-fill", fill or "none"]
        if stroke:
            self.args += ["-stroke", stroke, "-strokewidth", f"{sw}"]
        else:
            self.args += ["-stroke", "none"]
        self.args += ["-draw", prim]

    def rect(self, x1: float, y1: float, x2: float, y2: float, fill: str) -> None:
        self._draw(f"rectangle {int(x1)},{int(y1)} {int(x2)},{int(y2)}", fill=fill)

    def rrect(self, x1: float, y1: float, x2: float, y2: float, r: float, fill: str, stroke: str | None = None, sw: float = 1) -> None:
        self._draw(f"roundrectangle {int(x1)},{int(y1)} {int(x2)},{int(y2)} {int(r)},{int(r)}", fill=fill, stroke=stroke, sw=sw)

    def line(self, x1: float, y1: float, x2: float, y2: float, color: str, width: float = 1) -> None:
        self._draw(f"line {int(x1)},{int(y1)} {int(x2)},{int(y2)}", fill="none", stroke=color, sw=width)

    def circle(self, cx: float, cy: float, r: float, fill: str) -> None:
        self._draw(f"circle {int(cx)},{int(cy)} {int(cx + r)},{int(cy)}", fill=fill)

    def text(self, x: float, y: float, size: float, color: str, s: str, align: str = "left") -> None:
        if align != "left":
            w = len(s) * cw(size)
            if align == "right":
                x -= w
            elif align == "center":
                x -= w / 2.0
        self.args += [
            "-font", FONT,
            "-pointsize", f"{size}",
            "-fill", color,
            "-stroke", "none",
            "-annotate", f"+{int(round(x))}+{int(round(y))}",
            esc(s),
        ]

    def save(self, path: Path) -> None:
        subprocess.run(self.args + [str(path)], check=True)


def draw_chrome(c: Canvas, beat_idx: int, n_beats: int, beat_label: str, elapsed: float, total: float) -> None:
    c.rect(0, 0, W, 60, "#0d141d")
    c.line(0, 60, W, 60, RULE)
    c.rect(40, 22, 48, 30, ACCENT)
    c.text(58, 37, 18, TEXT, vc.PRODUCT)
    c.text(206, 37, 15, OUT, f"{beat_idx:02d} / {n_beats:02d} · {beat_label}")
    c.text(1240, 37, 15, DIM, f"{fmt_time(elapsed)} / {fmt_time(total)}", align="right")
    c.rect(0, 664, W, H, "#0d141d")
    c.line(0, 664, W, 664, RULE)
    c.text(40, 692, 12, DIM, vc.FOOTER)
    c.text(1240, 692, 11, MUTED, vc.FOOTER_RIGHT, align="right")
    c.rect(0, 715, W, H, "#16202c")
    frac = 0.0 if total <= 0 else max(0.0, min(1.0, elapsed / total))
    if frac > 0:
        c.rect(0, 715, W * frac, H, ACCENT)


def render_title(c: Canvas, step: dict) -> None:
    maxw = 1120
    sub_lines = wrap_plain(step["subtitle"], int(maxw / cw(17)))
    claim_lines = wrap_plain(step["claim"], int(1090 / cw(19)))
    qual = step.get("qualifier")
    strip = step.get("strip")
    strip_lines = wrap_plain(strip, int(1130 / cw(12))) if strip else []
    total_h = 100 + len(sub_lines) * 27 + 20 + len(claim_lines) * 31 + 46
    if qual:
        total_h += 20 + 66
    if strip:
        total_h += 18 + 14 + len(strip_lines) * 20
    y = 76 + max(8, (574 - total_h) / 2)
    c.text(64, y + 60, 60, TEXT, step["title"])
    c.rect(66, y + 76, 206, y + 81, ACCENT)
    y += 102
    for line in sub_lines:
        c.text(66, y + 16, 17, ACCENT, line)
        y += 27
    y += 16
    box_top = y
    box_h = len(claim_lines) * 31 + 46
    c.rrect(56, box_top, 1224, box_top + box_h, 10, "#0c141d", PANEL_BORDER, 1)
    c.rect(56, box_top + 10, 61, box_top + box_h - 10, ACCENT)
    ty = box_top + 34
    for line in claim_lines:
        c.text(86, ty, 19, TEXT, line)
        ty += 31
    y = box_top + box_h
    if qual:
        y += 20
        c.rrect(56, y, 1224, y + 66, 10, "#1a160d", KEY, 1)
        c.text(84, y + 21, 11, KEY, vc.QUALIFIER_LABEL)
        c.text(84, y + 49, 20, KEY, qual)
        y += 66
    if strip:
        y += 18
        c.line(64, y, 1216, y, RULE)
        y += 24
        for line in strip_lines:
            c.text(64, y, 12, DIM, line)
            y += 20


def render_bullets(c: Canvas, step: dict) -> None:
    y = 126
    c.text(60, y, 28, TEXT, step["heading"])
    c.rect(62, y + 12, 180, y + 16, ACCENT)
    y += 56
    for item in step["items"]:
        lines = wrap_plain(item, int(1110 / cw(20)))
        c.rect(66, y + 7, 74, y + 15, ACCENT)
        for line in lines:
            c.text(92, y + 16, 20, OUT, line)
            y += 28
        y += 14
    if step.get("subheading"):
        y += 8
        c.text(60, y + 14, 17, ACCENT, step["subheading"])
        y += 34
        flow_lines = wrap_plain(step["flow"], int(1100 / cw(17)))
        fh = len(flow_lines) * 26 + 28
        c.rrect(56, y, 1224, y + fh, 10, "#0c141d", PANEL_BORDER, 1)
        ty = y + 30
        for line in flow_lines:
            c.text(80, ty, 17, TEXT, line)
            ty += 26
        y += fh + 18
    if step.get("callout"):
        call_lines = wrap_plain(step["callout"], int(1100 / cw(17)))
        ch = len(call_lines) * 26 + 26
        c.rrect(56, y, 1224, y + ch, 10, "#1a160d", KEY, 1)
        ty = y + 29
        for line in call_lines:
            c.text(80, ty, 17, KEY, line)
            ty += 26


def render_terminal(c: Canvas, step: dict) -> None:
    if step.get("banner"):
        c.rrect(40, 74, 1240, 112, 8, "#2b1d05", KEY, 1)
        c.text(62, 99, 16, KEY, step["banner"])
        panel_top = 122
    else:
        panel_top = 76
    panel_bottom = 654
    c.rrect(36, panel_top, 1244, panel_bottom, 10, PANEL, PANEL_BORDER, 1)
    for i, col in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
        c.circle(58 + i * 16, panel_top + 18, 5, col)
    c.text(112, panel_top + 23, 13, MUTED, step["term_title"])
    c.line(40, panel_top + 38, 1240, panel_top + 38, "#18222e")
    x0 = 58
    text_w = 1244 - x0 - 24
    avail_h = panel_bottom - (panel_top + 50) - 10
    chosen = None
    for size in (20, 19, 18, 17, 16, 15, 14, 13):
        maxc = int(text_w / cw(size))
        wrapped = []
        for ln in step["lines"]:
            for wl in wrap_term_line(ln["t"], maxc):
                wrapped.append((ln["s"], wl))
        lh = int(round(size * 1.42))
        if len(wrapped) * lh <= avail_h:
            chosen = (size, lh, wrapped)
            break
    if chosen is None:
        size = 13
        maxc = int(text_w / cw(size))
        lh = int(round(size * 1.35))
        wrapped = [(ln["s"], wl) for ln in step["lines"] for wl in wrap_term_line(ln["t"], maxc)]
        chosen = (size, lh, wrapped)
    size, lh, wrapped = chosen
    y = panel_top + 50 + size
    for style, wl in wrapped:
        if style == "cmd" and wl.startswith("$ "):
            c.text(x0, y, size, PROMPT, "$")
            c.text(x0 + 2 * cw(size), y, size, TEXT, wl[2:])
        else:
            lead = len(wl) - len(wl.lstrip(" "))
            body = wl[lead:]
            col = OUT if style == "cmd" else STYLE_COLOR.get(style, OUT)
            c.text(x0 + lead * cw(size), y, size, col, body)
        y += lh


def render_table(c: Canvas, step: dict) -> None:
    c.text(44, 110, 18, TEXT, step["heading"])
    c.rect(46, 122, 160, 126, ACCENT)
    c.rrect(36, 136, 1244, 654, 10, PANEL, PANEL_BORDER, 1)
    cols = step["cols"]
    size = 14
    hy = 168
    for col in cols:
        if col["align"] == "right":
            c.text(col["x"] + col["w"], hy, 13, ACCENT, col["label"], align="right")
        else:
            c.text(col["x"], hy, 13, ACCENT, col["label"])
    c.line(48, 180, 1232, 180, RULE)
    c.line(360, 150, 360, 644, "#18222e")
    c.line(976, 150, 976, 644, "#18222e")
    rows = step["rows"]
    row_area_top = 190
    row_area_bottom = 646
    row_h = min(46.0, (row_area_bottom - row_area_top) / max(1, len(rows)))
    row_top = row_area_top
    for ri, row in enumerate(rows):
        y = row_top + ri * row_h
        if ri % 2 == 1:
            c.rect(40, y, 1240, y + row_h, "#0e1620")
        baseline = int(y + row_h * 0.68)
        for ci, (col, cell) in enumerate(zip(cols, row)):
            if ci == 0:
                color = TEXT
            elif ci == 1:
                color = KEY
            elif ci == 3:
                color = DIM
            else:
                color = OUT
            maxc = int(col["w"] / cw(size))
            text = cell if len(cell) <= maxc else cell[: maxc - 1] + "…"
            if col["align"] == "right":
                c.text(col["x"] + col["w"], baseline, size, color, text, align="right")
            else:
                c.text(col["x"], baseline, size, color, text)


def render_closing(c: Canvas, step: dict) -> None:
    panels = [
        (36, 84, 590, 560, step["left_title"], step["left_items"]),
        (644, 84, 600, 560, step["right_title"], step["right_items"]),
    ]
    for x, y, w, h, title, items in panels:
        c.rrect(x, y, x + w, y + h, 10, PANEL, PANEL_BORDER, 1)
        c.text(x + 24, y + 38, 16, ACCENT, title)
        c.line(x + 20, y + 52, x + w - 20, y + 52, RULE)
        ty = y + 84
        maxc = int((w - 62) / cw(16))
        for item in items:
            lines = wrap_plain(item, maxc)
            c.rect(x + 24, ty - 11, x + 29, ty - 3, ACCENT)
            for line in lines:
                c.text(x + 42, ty, 16, OUT, line)
                ty += 24
            ty += 12


RENDERERS = {
    "title": render_title,
    "bullets": render_bullets,
    "terminal": render_terminal,
    "table": render_table,
    "closing": render_closing,
}


def render_frames(frames_dir: Path) -> list[dict]:
    frames: list[dict] = []
    total = vc.total_duration()
    spans = vc.beat_spans()
    n_beats = len(vc.BEATS)
    idx = 0
    for beat_idx, (beat, beat_start, _beat_end) in enumerate(spans, 1):
        t = beat_start
        for step_idx, step in enumerate(beat["steps"], 1):
            idx += 1
            c = Canvas()
            draw_chrome(c, beat_idx, n_beats, beat["label"], t, total)
            RENDERERS[step["layout"]](c, step)
            path = frames_dir / f"frame-{idx:03d}.png"
            c.save(path)
            frames.append(
                {
                    "index": idx,
                    "path": path,
                    "beat_idx": beat_idx,
                    "beat_id": beat["id"],
                    "beat_label": beat["label"],
                    "step_idx": step_idx,
                    "step": step,
                    "start": t,
                    "duration": float(step["duration"]),
                }
            )
            t += float(step["duration"])
    return frames


def encode(frames: list[dict], out_mp4: Path, work_dir: Path, total_duration: float) -> None:
    concat = work_dir / "concat.txt"
    lines: list[str] = []
    for f in frames:
        lines.append(f"file '{f['path'].name}'")
        lines.append(f"duration {f['duration']:.3f}")
    lines.append(f"file '{frames[-1]['path'].name}'")
    concat.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out_mp4.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        FFMPEG, "-hide_banner", "-loglevel", "error", "-y",
        "-f", "concat", "-safe", "0", "-i", str(concat),
        "-vf", f"fps={FPS},format=yuv420p",
        "-c:v", "libx264", "-preset", "medium", "-crf", "20",
        "-profile:v", "high", "-level", "4.0", "-pix_fmt", "yuv420p",
        "-movflags", "+faststart", "-an",
        "-t", f"{total_duration:.3f}",
        str(out_mp4),
    ]
    subprocess.run(cmd, check=True, cwd=str(work_dir))


def atom_order(mp4: Path) -> list[str]:
    """Top-level MP4 atom types in file order (to confirm faststart)."""
    order: list[str] = []
    size_total = mp4.stat().st_size
    with mp4.open("rb") as fh:
        pos = 0
        while pos + 8 <= size_total:
            fh.seek(pos)
            hdr = fh.read(8)
            if len(hdr) < 8:
                break
            size = int.from_bytes(hdr[:4], "big")
            kind = hdr[4:8].decode("latin-1")
            order.append(kind)
            if size == 1:
                ext = fh.read(8)
                size = int.from_bytes(ext, "big")
            elif size == 0:
                break
            if size < 8:
                break
            pos += size
    return order


def probe(mp4: Path) -> dict:
    res = subprocess.run(
        [FFPROBE, "-v", "error", "-print_format", "json", "-show_format", "-show_streams", str(mp4)],
        check=True, capture_output=True, text=True,
    )
    return json.loads(res.stdout)


def verify_output(mp4: Path, poster: Path) -> dict:
    info = probe(mp4)
    streams = info.get("streams", [])
    video = [s for s in streams if s.get("codec_type") == "video"]
    if not video:
        raise SystemExit("verify failed: no video stream")
    v = video[0]
    fmt = info.get("format", {})
    duration = float(fmt.get("duration", 0.0))
    width = int(v.get("width", 0))
    height = int(v.get("height", 0))
    codec = v.get("codec_name", "")
    pix_fmt = v.get("pix_fmt", "")
    atoms = atom_order(mp4)
    faststart = "moov" in atoms and "mdat" in atoms and atoms.index("moov") < atoms.index("mdat")
    problems: list[str] = []
    if duration > 180.0 or duration < 1.0:
        problems.append(f"duration {duration:.2f}s outside 1..180s")
    if (width, height) != (1280, 720):
        problems.append(f"resolution {width}x{height} != 1280x720")
    if codec != "h264":
        problems.append(f"codec {codec} != h264")
    if pix_fmt != "yuv420p":
        problems.append(f"pix_fmt {pix_fmt} != yuv420p")
    if not faststart:
        problems.append(f"faststart failed (atoms: {atoms[:6]})")
    if not poster.exists():
        problems.append("poster missing")
    if problems:
        raise SystemExit("verify failed: " + "; ".join(problems))
    return {
        "duration_s": round(duration, 3),
        "width": width,
        "height": height,
        "codec": codec,
        "pix_fmt": pix_fmt,
        "profile": v.get("profile"),
        "fps": v.get("r_frame_rate"),
        "size_bytes": mp4.stat().st_size,
        "size_mib": round(mp4.stat().st_size / (1024 * 1024), 2),
        "faststart": faststart,
        "atoms": atoms[:6],
        "poster_bytes": poster.stat().st_size,
    }


def write_beat_sheet(path: Path, frames: list[dict]) -> None:
    total = vc.total_duration()
    out: list[str] = []
    out.append("# Virtax Twin demo video — beat sheet\n")
    out.append(
        f"Generated by `scripts/make-video.py` from `scripts/video_content.py`. "
        f"Total duration **{total:.1f} s** (cap 180 s), 1280x720, H.264/yuv420p, {FPS} fps, no narration audio. "
        f"Evidence commit `{vc.COMMIT}`; hosts twin-a (OCI) + twin-b (EFI), boxd 16 vCPU / 32 GiB, fra; "
        f"controlled benign scenario; 2026-12-29/30 UTC.\n"
    )
    out.append("| Beat | Start | End | Length | Label |")
    out.append("|---:|---:|---:|---:|---|")
    for i, (beat, start, end) in enumerate(vc.beat_spans(), 1):
        out.append(f"| {i} | {fmt_time(start)} | {fmt_time(end)} | {end - start:.0f} s | {beat['label']} |")
    out.append("")
    out.append("## On-screen text per beat (final step of each beat)\n")
    for i, (beat, start, end) in enumerate(vc.beat_spans(), 1):
        out.append(f"### {i}. {beat['label']} — {fmt_time(start)}–{fmt_time(end)} ({end - start:.0f} s)\n")
        step = beat["steps"][-1]
        if step["layout"] == "terminal":
            if step.get("banner"):
                out.append(f"Banner: **{step['banner']}**\n")
            out.append(f"Terminal title: `{step['term_title']}`\n")
            out.append("```text")
            out.extend(ln["t"] for ln in step["lines"])
            out.append("```\n")
        elif step["layout"] == "title":
            out.append(f"Title: **{step['title']}**\n")
            out.append(f"Subtitle: {step['subtitle']}\n")
            out.append(f"Claim: {step['claim']}\n")
            if step.get("qualifier"):
                out.append(f"Qualifier: **{step['qualifier']}**\n")
            if step.get("strip"):
                out.append(f"Evidence strip: {step['strip']}\n")
        elif step["layout"] == "bullets":
            out.append(f"Heading: **{step['heading']}**\n")
            for item in step["items"]:
                out.append(f"- {item}")
            if step.get("subheading"):
                out.append(f"\n{step['subheading']}\n")
            if step.get("flow"):
                out.append(f"Flow: {step['flow']}\n")
            if step.get("callout"):
                out.append(f"Callout: **{step['callout']}**\n")
        elif step["layout"] == "table":
            out.append(f"Heading: {step['heading']}\n")
            cols = step["cols"]
            out.append("| " + " | ".join(c["label"] for c in cols) + " |")
            out.append("|" + "|".join(["---"] * len(cols)) + "|")
            for row in step["rows"]:
                out.append("| " + " | ".join(row) + " |")
            out.append("")
        elif step["layout"] == "closing":
            out.append(f"**{step['left_title']}**\n")
            for item in step["left_items"]:
                out.append(f"- {item}")
            out.append(f"\n**{step['right_title']}**\n")
            for item in step["right_items"]:
                out.append(f"- {item}")
            out.append("")
    out.append(f"Chrome on every frame: `{vc.PRODUCT}` · beat label · timecode / {fmt_time(total)} · "
               f"`{vc.FOOTER}` · `{vc.FOOTER_RIGHT}`.\n")
    path.write_text("\n".join(out), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=str(ROOT / "docs/media/virtax-twin-demo.mp4"))
    ap.add_argument("--poster", default=str(ROOT / "docs/media/poster.png"))
    ap.add_argument("--beat-sheet", default=str(ROOT / "docs/media/beat-sheet.md"))
    ap.add_argument("--keep-frames", default=None, help="keep rendered PNG frames in this directory")
    args = ap.parse_args()

    for name, path in (("magick", MAGICK), ("ffmpeg", FFMPEG), ("ffprobe", FFPROBE)):
        if not path:
            print(f"error: {name} not found on PATH", file=sys.stderr)
            return 2
    if not Path(FONT).exists():
        print(f"error: Menlo font not found at {FONT}", file=sys.stderr)
        return 2

    rc = check_claims.main()
    if rc != 0:
        print("refusing to render: claim check failed", file=sys.stderr)
        return rc

    out_mp4 = Path(args.out).resolve()
    poster = Path(args.poster).resolve()
    beat_sheet = Path(args.beat_sheet).resolve()

    work = Path(tempfile.mkdtemp(prefix="twin-video-"))
    try:
        frames = render_frames(work)
        print(f"rendered {len(frames)} frames ({vc.total_duration():.1f} s) with ImageMagick")
        hook_final = next(f for f in frames if f["beat_id"] == "hook" and f["step_idx"] == len(vc.BEATS[0]["steps"]))
        poster.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(hook_final["path"], poster)
        encode(frames, out_mp4, work, vc.total_duration())
        stats = verify_output(out_mp4, poster)
        write_beat_sheet(beat_sheet, frames)
        if args.keep_frames:
            keep = Path(args.keep_frames).resolve()
            keep.mkdir(parents=True, exist_ok=True)
            for f in frames:
                shutil.copyfile(f["path"], keep / f["path"].name)
            print(f"kept frames in {keep}")
        print(f"video:  {out_mp4} ({stats['size_mib']} MiB)")
        print(f"poster: {poster} ({stats['poster_bytes']} B)")
        print(f"sheet:  {beat_sheet}")
        print(
            "verified: "
            f"{stats['width']}x{stats['height']} {stats['codec']}/{stats['pix_fmt']} "
            f"duration={stats['duration_s']}s fps={stats['fps']} faststart={stats['faststart']} "
            f"atoms={stats['atoms']}"
        )
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
