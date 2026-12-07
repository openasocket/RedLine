#!/usr/bin/env node
// Dual Adaptive visual brand asset generator for RedLine (Juris Jules — Julian <-> Julia).
// Derives ALL logos, badges, seals, and framed portrait SVGs/PNGs exclusively from the
// checked-in Option B hero portraits (assets/julian*.png, assets/julia*.png) — zero
// illustrative clip-art icons or procedural emblems.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { atomicWriteFileSafe } from '../lib/fs-safe.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

export const FONT_SANS =
  "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, 'Liberation Sans', 'DejaVu Sans', sans-serif";
export const FONT_SERIF =
  "Didot, 'Bodoni MT', Georgia, 'Times New Roman', 'Liberation Serif', 'DejaVu Serif', serif";
export const FONT_MONO =
  "'SFMono-Regular', Menlo, Consolas, 'Liberation Mono', 'DejaVu Sans Mono', monospace";

export function escapeXml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function xmlComment(text) {
  const raw = String(text);
  if (raw.includes('--') || raw.trimEnd().endsWith('-')) {
    throw new Error(`Invalid XML comment (cannot contain "--" or end with "-"): ${raw}`);
  }
  const sanitized = raw.replace(/&/g, 'and');
  return `<!-- ${sanitized} -->`;
}

const THEMES = {
  light: {
    name: 'Legal Pad Light',
    bg: '#FDFBF3',
    bgPanel: '#F5EEDB',
    headerBg: '#EAE0C8',
    rule: '#E4DAC1',
    crimson: '#B91C1C',
    crimsonSoft: '#FEF2F2',
    ink: '#1C1917',
    muted: '#57534E',
    check: '#15803D',
    brass: '#B45309',
    brassSoft: '#FFF8EB',
    border: '#D6CCB4',
    frameBg: '#FFFFFF',
  },
  dark: {
    name: 'Chambers Dark',
    bg: '#141210',
    bgPanel: '#1E1A17',
    headerBg: '#2A221E',
    rule: '#2C2520',
    crimson: '#EF4444',
    crimsonSoft: '#301616',
    ink: '#F5F0E6',
    muted: '#B5AA9C',
    check: '#34D399',
    brass: '#F59E0B',
    brassSoft: '#2E2112',
    border: '#3C322A',
    frameBg: '#130F10',
  },
};

function writeAsset(filePath, content) {
  atomicWriteFileSafe(filePath, content, {
    mode: 0o644,
    label: path.relative(ROOT, filePath) || filePath,
  });
}

const PORTRAIT_COMPOSITOR_PY = String.raw`
import math
import os
import sys
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

mode = sys.argv[1]
assets_dir = Path(sys.argv[2])
out_dir = Path(sys.argv[3])
out_dir.mkdir(parents=True, exist_ok=True)


def load_mono_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    candidates = [
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/Monaco.ttf",
        "/Library/Fonts/Courier New Bold.ttf" if bold else "/Library/Fonts/Courier New.ttf",
        (
            "/System/Library/Fonts/Supplemental/Courier New Bold.ttf"
            if bold
            else "/System/Library/Fonts/Supplemental/Courier New.ttf"
        ),
        (
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
            if bold
            else "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
        ),
        (
            "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf"
            if bold
            else "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf"
        ),
        "C:/Windows/Fonts/consolab.ttf" if bold else "C:/Windows/Fonts/consola.ttf",
    ]
    for c in candidates:
        if os.path.exists(c):
            try:
                idx = 1 if (bold and c.endswith(".ttc")) else 0
                return ImageFont.truetype(c, size=size, index=idx)
            except Exception:
                try:
                    return ImageFont.truetype(c, size=size)
                except Exception:
                    continue
    return ImageFont.load_default()


def load_trimmed_square_sticker(path: Path) -> Image.Image:
    im = Image.open(path).convert("RGBA")
    bbox = im.getchannel("A").getbbox()
    if bbox:
        im = im.crop(bbox)
    w, h = im.size
    side = max(w, h)
    sq = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    sq.alpha_composite(im, ((side - w) // 2, (side - h) // 2))
    return sq


def save_scaled_png(img: Image.Image, dest: Path, size: int) -> None:
    resized = img.resize((size, size), Image.Resampling.LANCZOS)
    resized.save(dest, format="PNG", optimize=True)


def draw_four_point_spark(draw: ImageDraw.ImageDraw, cx: float, cy: float, r_outer: float, r_inner: float, fill: tuple):
    pts = [
        (cx, cy - r_outer),
        (cx + r_inner, cy - r_inner),
        (cx + r_outer, cy),
        (cx + r_inner, cy + r_inner),
        (cx, cy + r_outer),
        (cx - r_inner, cy + r_inner),
        (cx - r_outer, cy),
        (cx - r_inner, cy - r_inner),
    ]
    draw.polygon(pts, fill=fill)


def _star4_points(cx: float, cy: float, r_outer: float, r_inner: float) -> list[tuple[float, float]]:
    pts = []
    for i in range(8):
        ang = -math.pi / 2 + i * (math.pi / 4)
        r = r_outer if i % 2 == 0 else r_inner
        pts.append((cx + math.cos(ang) * r, cy + math.sin(ang) * r))
    return pts


def _rosette_points(cx: float, cy: float, r_outer: float, notches: int, tooth_depth: float) -> list[tuple[float, float]]:
    pts = []
    total = notches * 2
    r_inner = r_outer - tooth_depth
    for i in range(total):
        ang = -math.pi / 2 + i * (2 * math.pi / total)
        r = r_outer if i % 2 == 0 else r_inner
        pts.append((cx + math.cos(ang) * r, cy + math.sin(ang) * r))
    return pts


def build_badge_png(sticker_img: Image.Image, theme: str, persona: str) -> Image.Image:
    W, H = 912, 56
    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    divider_x = 224
    title = "REDLINE"
    is_julia = persona == "julia"

    if theme == "light":
        bg_left = (245, 238, 219, 255)
        bg_right = (253, 251, 243, 255)
        border_col = (28, 25, 23, 235)
        title_col = (28, 25, 23, 255)
        dot_col = (180, 83, 9, 255) if is_julia else (185, 28, 28, 255)
        segments = [
            ("\u2713 ", (21, 128, 61, 255)),
            ("POLICY-PARITY", (21, 128, 61, 255)),
            (" \u00b7 ", (140, 128, 114, 255)),
            ("LICENSE-CLEAN", (185, 28, 28, 255)),
            (" \u00b7 ", (140, 128, 114, 255)),
            ("REGULATORY-READY", (180, 83, 9, 255)),
        ]
    else:
        bg_left = (20, 18, 16, 255)
        bg_right = (30, 26, 23, 255)
        border_col = (217, 119, 6, 230) if is_julia else (220, 38, 38, 230)
        title_col = (245, 240, 230, 255)
        dot_col = (245, 158, 11, 255) if is_julia else (239, 68, 68, 255)
        segments = [
            ("\u2713 ", (52, 211, 153, 255)),
            ("POLICY-PARITY", (52, 211, 153, 255)),
            (" \u00b7 ", (156, 144, 134, 255)),
            ("LICENSE-CLEAN", (248, 113, 113, 255)),
            (" \u00b7 ", (156, 144, 134, 255)),
            ("REGULATORY-READY", (251, 191, 36, 255)),
        ]

    draw.rounded_rectangle([1, 1, W - 2, H - 2], radius=12, fill=bg_right, outline=border_col, width=2)
    left_mask = Image.new("L", (W, H), 0)
    lm_draw = ImageDraw.Draw(left_mask)
    lm_draw.rounded_rectangle([2, 2, W - 3, H - 3], radius=11, fill=255)
    lm_draw.rectangle([divider_x, 0, W, H], fill=0)
    left_layer = Image.new("RGBA", (W, H), bg_left)
    img.paste(left_layer, (0, 0), left_mask)
    draw.line([(divider_x, 2), (divider_x, H - 3)], fill=border_col, width=2)

    head_h = 46
    head = sticker_img.resize((head_h, head_h), Image.Resampling.LANCZOS)
    img.alpha_composite(head, (12, (H - head_h) // 2))
    draw.ellipse([48, 37, 58, 47], fill=dot_col)

    font_title = load_mono_font(22, bold=True)
    font_seg = load_mono_font(19, bold=True)

    tb = draw.textbbox((0, 0), title, font=font_title)
    title_y = (H - (tb[3] - tb[1])) // 2 - tb[1]
    draw.text((70, title_y), title, fill=title_col, font=font_title)

    full_seg = "".join(t for t, _ in segments)
    sb = draw.textbbox((0, 0), full_seg, font=font_seg)
    seg_w = sb[2] - sb[0]
    seg_y = (H - (sb[3] - sb[1])) // 2 - sb[1]
    cx = divider_x + max(18, (W - divider_x - seg_w) // 2)
    for text, col in segments:
        draw.text((cx, seg_y), text, fill=col, font=font_seg)
        bbox = draw.textbbox((cx, seg_y), text, font=font_seg)
        cx = bbox[2]

    return img


def build_seal_png(sticker_img: Image.Image, theme: str, persona: str) -> Image.Image:
    """Build canonical 512x512 serrated tax-stamp verification medallion (2x supersampled)."""
    S = 2  # 2x supersampling -> 1024x1024 downsampled to 512x512 via LANCZOS
    W = H = 512 * S
    cx = cy = 256 * S
    is_julia = persona == "julia"

    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    if theme == "light":
        ground = (253, 251, 243, 255)      # #FDFBF3 Legal Pad Light
        surface = (245, 238, 219, 255)     # #F5EEDB Warm Legal Pad Parchment
        ink = (28, 25, 23, 255)            # #1C1917 Legal Ink
        rim_outline = (28, 25, 23, 64)
        if is_julia:
            accent = (180, 83, 9, 255)       # #B45309 Legal Brass
            accent2 = (185, 28, 28, 255)     # #B91C1C RedLine Crimson
            ribbon_fill = (154, 67, 7, 255)  # #9A4307 Deep Burnished Brass (WCAG AA >= 6.3:1 w/ #FFF)
        else:
            accent = (185, 28, 28, 255)      # #B91C1C RedLine Crimson
            accent2 = (21, 128, 61, 255)     # #15803D Compliance Green
            ribbon_fill = (153, 27, 27, 255) # #991B1B Deep RedLine Crimson (WCAG AA >= 8.2:1 w/ #FFF)
    else:
        ground = (20, 18, 16, 255)         # #141210 Chambers Dark
        surface = (30, 26, 23, 255)        # #1E1A17 Chambers Espresso Panel
        ink = (245, 240, 230, 255)         # #F5F0E6 Warm Parchment Ink
        rim_outline = (245, 240, 230, 55)
        if is_julia:
            accent = (217, 119, 6, 255)      # #D97706 Chambers Amber/Brass
            accent2 = (239, 68, 68, 255)     # #EF4444 Chambers Crimson
            ribbon_fill = (180, 83, 9, 255)  # #B45309 Burnished Brass (WCAG AA >= 5.0:1 w/ #FFF)
        else:
            accent = (239, 68, 68, 255)      # #EF4444 Chambers Crimson
            accent2 = (52, 211, 153, 255)    # #34D399 Signal Emerald
            ribbon_fill = (185, 28, 28, 255) # #B91C1C RedLine Crimson (WCAG AA >= 6.4:1 w/ #FFF)

    # 1. Outer 36-tooth serrated tax-stamp rosette (transparent outside teeth)
    rosette = _rosette_points(cx, cy, 238 * S, 36, 16 * S)
    draw.polygon(rosette, fill=accent)

    # 2. Inner verification ring band
    r_band = 210 * S
    draw.ellipse([cx - r_band, cy - r_band, cx + r_band, cy + r_band], fill=ground)

    r_ring1 = 203 * S
    draw.ellipse([cx - r_ring1, cy - r_ring1, cx + r_ring1, cy + r_ring1], outline=accent2, width=5 * S)

    r_ring2 = 182 * S
    draw.ellipse([cx - r_ring2, cy - r_ring2, cx + r_ring2, cy + r_ring2], outline=accent, width=int(2.5 * S))

    # 3. 6 perimeter 4-point stars along the open left/right verification ring arcs
    #    (2, 3, 4, 8, 9, 10 o'clock — omitted behind top/bottom pills so zero clipping)
    for i in (0, 1, 5, 6, 7, 11):
        ang = i * (2 * math.pi / 12)
        sx = cx + math.cos(ang) * (192.5 * S)
        sy = cy + math.sin(ang) * (192.5 * S)
        star_col = accent2 if i in (0, 6) else accent
        draw.polygon(_star4_points(sx, sy, 8.0 * S, 2.8 * S), fill=star_col)

    # 4. Centerpiece circular portrait medallion
    med_cx, med_cy = cx, 256 * S
    r_med = 156 * S
    draw.ellipse(
        [med_cx - r_med, med_cy - r_med, med_cx + r_med, med_cy + r_med],
        fill=surface,
    )

    # Clip monochrome comic-ink die-cut sticker portrait cleanly to r=150 and alpha-composite
    # over the themed surface fill (preserving dark Chambers backdrop in dark mode).
    r_clip = 150 * S
    portrait_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    char_size = int(264 * S)
    char_resized = sticker_img.resize((char_size, char_size), Image.Resampling.LANCZOS)
    px = int(med_cx - char_size // 2)
    py = int(med_cy - char_size // 2 - 2 * S)
    portrait_layer.alpha_composite(char_resized, (px, py))

    clip_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(clip_mask).ellipse(
        [med_cx - r_clip, med_cy - r_clip, med_cx + r_clip, med_cy + r_clip],
        fill=255,
    )
    r_ch, g_ch, b_ch, a_ch = portrait_layer.split()
    clipped_alpha = Image.composite(a_ch, Image.new("L", (W, H), 0), clip_mask)
    clipped_portrait = Image.merge("RGBA", (r_ch, g_ch, b_ch, clipped_alpha))
    img.alpha_composite(clipped_portrait)

    # Crisp primary-accent outer rim + subtle inner hairline
    draw.ellipse(
        [med_cx - r_med, med_cy - r_med, med_cx + r_med, med_cy + r_med],
        outline=accent,
        width=int(4.5 * S),
    )
    r_inner_rim = 149 * S
    draw.ellipse(
        [med_cx - r_inner_rim, med_cy - r_inner_rim, med_cx + r_inner_rim, med_cy + r_inner_rim],
        outline=rim_outline,
        width=int(1.5 * S),
    )

    # 5. Top identity pill: REDLINE · JURIS JULIAN / REDLINE · JURIS JULIA
    top_w, top_h = 306 * S, 40 * S
    top_x = cx - top_w // 2
    top_y = 54 * S
    draw.rounded_rectangle(
        [top_x, top_y, top_x + top_w, top_y + top_h],
        radius=20 * S,
        fill=ground,
        outline=accent,
        width=3 * S,
    )
    f_top = load_mono_font(15 * S, bold=True)
    top_label = "REDLINE \u00b7 JURIS JULIA" if is_julia else "REDLINE \u00b7 JURIS JULIAN"
    tb = draw.textbbox((0, 0), top_label, font=f_top)
    tw, th = tb[2] - tb[0], tb[3] - tb[1]
    draw.text(
        (cx - tw / 2 - tb[0], top_y + (top_h - th) / 2 - tb[1]),
        top_label,
        fill=ink,
        font=f_top,
    )

    # 6. Bottom verification ribbon pill: [vector check] 3-GATE VERIFIED [vector 4-point star]
    bot_w, bot_h = 312 * S, 44 * S
    bot_x = cx - bot_w // 2
    bot_y = 406 * S
    draw.rounded_rectangle(
        [bot_x, bot_y, bot_x + bot_w, bot_y + bot_h],
        radius=22 * S,
        fill=ribbon_fill,
        outline=ground,
        width=int(3.5 * S),
    )
    f_bot = load_mono_font(16 * S, bold=True)
    bot_label = "3-GATE VERIFIED"
    bb = draw.textbbox((0, 0), bot_label, font=f_bot)
    bw, bh = bb[2] - bb[0], bb[3] - bb[1]
    check_w = 14 * S
    star_w = 14 * S
    gap = 11 * S
    total_w = check_w + gap + bw + gap + star_w
    start_x = cx - total_w / 2
    mid_y = bot_y + bot_h / 2

    # Geometric vector checkmark (left)
    ck_x = start_x
    draw.line(
        [
            (ck_x, mid_y + 1 * S),
            (ck_x + 4.5 * S, mid_y + 5.5 * S),
            (ck_x + 13 * S, mid_y - 5.5 * S),
        ],
        fill=(255, 255, 255, 255),
        width=int(2.8 * S),
        joint="curve",
    )
    # Centered label
    text_x = start_x + check_w + gap
    draw.text(
        (text_x - bb[0], mid_y - bh / 2 - bb[1]),
        bot_label,
        fill=(255, 255, 255, 255),
        font=f_bot,
    )
    # Geometric vector 4-point star (right)
    star_cx = text_x + bw + gap + star_w / 2
    draw.polygon(_star4_points(star_cx, mid_y, 7.2 * S, 2.5 * S), fill=(255, 255, 255, 255))

    return img.resize((512, 512), Image.Resampling.LANCZOS)


julian_sticker = load_trimmed_square_sticker(assets_dir / "julian-sticker.png")
julia_sticker = load_trimmed_square_sticker(assets_dir / "julia-sticker.png")


def emit_canonical_seals(dest_dir: Path) -> None:
    julian_light = build_seal_png(julian_sticker, "light", "julian")
    julian_dark = build_seal_png(julian_sticker, "dark", "julian")
    julia_light = build_seal_png(julia_sticker, "light", "julia")
    julia_dark = build_seal_png(julia_sticker, "dark", "julia")
    # Light-identity persona contract: default seal.png = LIGHT, plus explicit -light/-dark & dual-variant twins
    seal_outputs = {
        "seal.png": julian_light,
        "seal-light.png": julian_light,
        "seal-dark.png": julian_dark,
        "seal-julian.png": julian_light,
        "seal-julian-light.png": julian_light,
        "seal-julian-dark.png": julian_dark,
        "seal-julia.png": julia_light,
        "seal-julia-light.png": julia_light,
        "seal-julia-dark.png": julia_dark,
    }
    for fname, im in seal_outputs.items():
        im.save(dest_dir / fname, format="PNG", optimize=True)


if mode == "thumbs":
    save_scaled_png(julian_sticker, out_dir / "julian-72.png", 72)
    save_scaled_png(julian_sticker, out_dir / "julian-168.png", 168)
    save_scaled_png(julian_sticker, out_dir / "julian-320.png", 320)
    save_scaled_png(julia_sticker, out_dir / "julia-72.png", 72)
    save_scaled_png(julia_sticker, out_dir / "julia-320.png", 320)
    emit_canonical_seals(out_dir)
elif mode == "derived":
    badge_outputs = {
        "badge.png": build_badge_png(julian_sticker, "light", "julian"),
        "badge-dark.png": build_badge_png(julian_sticker, "dark", "julian"),
        "badge-julia.png": build_badge_png(julia_sticker, "light", "julia"),
        "badge-julia-dark.png": build_badge_png(julia_sticker, "dark", "julia"),
    }
    for fname, im in badge_outputs.items():
        im.save(out_dir / fname, format="PNG", optimize=True)
    emit_canonical_seals(out_dir)
else:
    raise SystemExit(f"Unknown compositor mode: {mode}")
`;

function runPortraitCompositor(mode, assetsDir, outDir) {
  const runners = [
    { cmd: 'python3', args: ['-', mode, assetsDir, outDir] },
    { cmd: 'uv', args: ['run', '--with', 'pillow', 'python3', '-', mode, assetsDir, outDir] },
  ];
  let lastErr = '';
  for (const runner of runners) {
    const res = spawnSync(runner.cmd, runner.args, {
      input: PORTRAIT_COMPOSITOR_PY,
      encoding: 'utf8',
      shell: false,
      timeout: 60000,
    });
    if (!res.error && res.status === 0) {
      return;
    }
    lastErr = res.stderr || (res.error ? res.error.message : `exit ${res.status}`);
  }
  throw new Error(`Failed to render portrait assets via Pillow (${mode}): ${lastErr.trim()}`);
}

function pngDataUri(filePath) {
  return `data:image/png;base64,${fs.readFileSync(filePath).toString('base64')}`;
}

function assertSourcePortraits(assetsDir) {
  const required = [
    'julian.png',
    'julian-dark.png',
    'julian-sticker.png',
    'julia.png',
    'julia-dark.png',
    'julia-sticker.png',
  ];
  for (const src of required) {
    if (!fs.existsSync(path.join(assetsDir, src))) {
      throw new Error(`Missing source hero portrait: assets/${src}`);
    }
  }
}

// --- Portrait-Derived SVG Builders (Zero Illustrative Icons) ---

function svgLogo(themeKey, portraitUri) {
  const t = THEMES[themeKey];
  const safeTheme = escapeXml(themeKey);
  const titleText = escapeXml(`RedLine — Juris Jules (${t.name})`);
  const fontSerif = escapeXml(FONT_SERIF);
  const fontSans = escapeXml(FONT_SANS);
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 540 132" width="540" height="132" role="img" aria-label="${titleText}">
  <title>${titleText}</title>
  <defs>
    <linearGradient id="rl-bg-${safeTheme}" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="${escapeXml(t.bg)}"/>
      <stop offset="100%" stop-color="${escapeXml(t.bgPanel)}"/>
    </linearGradient>
    <clipPath id="rl-logo-clip-${safeTheme}">
      <rect x="22" y="22" width="88" height="88" rx="20"/>
    </clipPath>
  </defs>
  <rect x="2" y="2" width="536" height="128" rx="18" fill="url(#rl-bg-${safeTheme})" stroke="${escapeXml(t.border)}" stroke-width="2"/>
  <rect x="20" y="20" width="92" height="92" rx="22" fill="${escapeXml(t.frameBg)}" stroke="${escapeXml(t.crimson)}" stroke-width="2"/>
  ${xmlComment('Scaled Option B Juris Julian hero portrait')}
  <g clip-path="url(#rl-logo-clip-${safeTheme})">
    <image href="${escapeXml(portraitUri)}" x="24" y="24" width="84" height="84" preserveAspectRatio="xMidYMid meet"/>
  </g>
  <text x="132" y="62" fill="${escapeXml(t.ink)}" font-family="${fontSerif}" font-size="44" font-weight="700" letter-spacing="0.4">Red<tspan fill="${escapeXml(t.crimson)}">Line</tspan></text>
  <line x1="132" y1="76" x2="512" y2="76" stroke="${escapeXml(t.crimson)}" stroke-width="2" stroke-linecap="round"/>
  <text x="132" y="99" fill="${escapeXml(t.muted)}" font-family="${fontSans}" font-size="11" font-weight="700" letter-spacing="1.2">${escapeXml(`JURIS JULES (JULIAN ↔ JULIA) · ${t.name.toUpperCase()}`)}</text>
  <text x="512" y="99" text-anchor="end" fill="${escapeXml(t.brass)}" font-family="${fontSerif}" font-size="13" font-weight="700" letter-spacing="0.8">Crew✦</text>
</svg>
`;
}

function svgPortrait(themeKey, persona, portraitUri) {
  const t = THEMES[themeKey];
  const isJulia = persona === 'julia';
  const label = isJulia ? 'JULIA' : 'JULIAN';
  const accent = isJulia ? t.brass : t.crimson;
  const safeId = escapeXml(`${persona}-${themeKey}`);
  const titleText = escapeXml(`RedLine — Juris ${label} (${t.name})`);
  const fontSerif = escapeXml(FONT_SERIF);
  const fontSans = escapeXml(FONT_SANS);
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512" role="img" aria-label="${titleText}">
  <title>${titleText}</title>
  <defs>
    <linearGradient id="rl-port-${safeId}" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="${escapeXml(t.bg)}"/>
      <stop offset="100%" stop-color="${escapeXml(t.bgPanel)}"/>
    </linearGradient>
    <clipPath id="rl-port-clip-${safeId}">
      <rect x="76" y="42" width="360" height="360" rx="48"/>
    </clipPath>
  </defs>
  <rect x="16" y="16" width="480" height="480" rx="64" fill="url(#rl-port-${safeId})" stroke="${escapeXml(accent)}" stroke-width="5"/>
  <rect x="72" y="38" width="368" height="368" rx="52" fill="${escapeXml(t.frameBg)}" stroke="${escapeXml(t.border)}" stroke-width="2.5"/>
  ${xmlComment(`Scaled Option B Juris ${label} hero portrait`)}
  <g clip-path="url(#rl-port-clip-${safeId})">
    <image href="${escapeXml(portraitUri)}" x="86" y="52" width="340" height="340" preserveAspectRatio="xMidYMid meet"/>
  </g>
  <text x="256" y="446" text-anchor="middle" fill="${escapeXml(t.ink)}" font-family="${fontSerif}" font-size="26" font-weight="700" letter-spacing="3">${escapeXml(`JURIS ${label}`)}</text>
  <text x="256" y="472" text-anchor="middle" fill="${escapeXml(accent)}" font-family="${fontSans}" font-size="12" font-weight="700" letter-spacing="2">${escapeXml('REDLINE · PRE-FLIGHT · C✦')}</text>
</svg>
`;
}

function svgBadge(themeKey, persona, portraitUri) {
  const t = THEMES[themeKey];
  const isJulia = persona === 'julia';
  const personaTag = isJulia ? 'JULIA' : 'JULIAN';
  const accent = isJulia ? t.brass : t.crimson;
  const borderCol = themeKey === 'light' ? t.ink : accent;
  const titleText = escapeXml(`RedLine ${personaTag} Pre-Flight Badge (${t.name})`);
  const fontSerif = escapeXml(FONT_SERIF);
  const fontSans = escapeXml(FONT_SANS);
  const fontMono = escapeXml(FONT_MONO);
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 46" width="640" height="46" role="img" aria-label="${titleText}">
  <title>${titleText}</title>
  <rect x="1" y="1" width="638" height="44" rx="9" fill="${escapeXml(t.bg)}" stroke="${escapeXml(borderCol)}" stroke-width="1.5"/>
  <path d="M10 1 H176 V45 H10 Q1 45 1 36 V10 Q1 1 10 1 Z" fill="${escapeXml(t.bgPanel)}"/>
  <line x1="176" y1="1" x2="176" y2="45" stroke="${escapeXml(borderCol)}" stroke-width="1.5"/>
  ${xmlComment(`Scaled Option B Juris ${personaTag} hero portrait`)}
  <image href="${escapeXml(portraitUri)}" x="8" y="4" width="38" height="38" preserveAspectRatio="xMidYMid meet"/>
  <circle cx="42" cy="36" r="4" fill="${escapeXml(accent)}"/>
  <text x="56" y="28" fill="${escapeXml(t.ink)}" font-family="${fontSerif}" font-size="17" font-weight="700" letter-spacing="1.1">RED<tspan fill="${escapeXml(t.crimson)}">LINE</tspan></text>
  <text x="196" y="27" fill="${escapeXml(t.check)}" font-family="${fontMono}" font-size="12" font-weight="700" letter-spacing="0.6">✓ POLICY-PARITY<tspan fill="${escapeXml(t.muted)}"> · </tspan><tspan fill="${escapeXml(t.crimson)}">LICENSE-CLEAN</tspan><tspan fill="${escapeXml(t.muted)}"> · </tspan><tspan fill="${escapeXml(t.brass)}" font-family="${fontSans}">REGULATORY-READY</tspan></text>
</svg>
`;
}

function svgSeal(themeKey, persona, sealPngUri) {
  const t = THEMES[themeKey];
  const isJulia = persona === 'julia';
  const personaTag = isJulia ? 'Juris Julia' : 'Juris Julian';
  const titleText = escapeXml(`RedLine ${personaTag} Pre-Flight Verification Seal (${t.name})`);
  const ariaText = escapeXml(
    `RedLine ${personaTag} — 3-Gate Pre-Flight Verified Serrated Tax-Stamp Medallion (${t.name})`
  );
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512" role="img" aria-label="${ariaText}">
  <title>${titleText}</title>
  <image href="${escapeXml(sealPngUri)}" x="0" y="0" width="512" height="512"/>
</svg>
`;
}

export function buildAllSvgs() {
  const assetsDir = path.join(ROOT, 'assets');
  assertSourcePortraits(assetsDir);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'redline-svg-thumbs-'));
  const generated = [];
  const emit = (relPath, content) => {
    const full = path.join(ROOT, relPath);
    writeAsset(full, content);
    generated.push(relPath);
  };

  try {
    runPortraitCompositor('thumbs', assetsDir, tmpDir);
    const julian72 = pngDataUri(path.join(tmpDir, 'julian-72.png'));
    const julian168 = pngDataUri(path.join(tmpDir, 'julian-168.png'));
    const julian320 = pngDataUri(path.join(tmpDir, 'julian-320.png'));
    const julia72 = pngDataUri(path.join(tmpDir, 'julia-72.png'));
    const julia320 = pngDataUri(path.join(tmpDir, 'julia-320.png'));

    const sealJulianLight = pngDataUri(path.join(tmpDir, 'seal.png'));
    const sealJulianDark = pngDataUri(path.join(tmpDir, 'seal-dark.png'));
    const sealJuliaLight = pngDataUri(path.join(tmpDir, 'seal-julia.png'));
    const sealJuliaDark = pngDataUri(path.join(tmpDir, 'seal-julia-dark.png'));

    // Portrait-Derived Logos (Light & Dark)
    emit('assets/logo.svg', svgLogo('light', julian168));
    emit('assets/logo-dark.svg', svgLogo('dark', julian168));

    // Portrait-Derived Persona Cards (Julian & Julia, Light & Dark)
    emit('assets/julian.svg', svgPortrait('light', 'julian', julian320));
    emit('assets/julian-dark.svg', svgPortrait('dark', 'julian', julian320));
    emit('assets/julia.svg', svgPortrait('light', 'julia', julia320));
    emit('assets/julia-dark.svg', svgPortrait('dark', 'julia', julia320));

    // Portrait-Derived Badges (Julian & Julia, Light & Dark)
    emit('assets/badge.svg', svgBadge('light', 'julian', julian72));
    emit('assets/badge-dark.svg', svgBadge('dark', 'julian', julian72));
    emit('assets/badge-julia.svg', svgBadge('light', 'julia', julia72));
    emit('assets/badge-julia-dark.svg', svgBadge('dark', 'julia', julia72));

    // Canonical 512x512 Serrated Tax-Stamp Verification Seals (exact PNG/SVG parity)
    // Light-identity default: seal.svg = LIGHT, plus explicit -light/-dark & dual-variant twins
    emit('assets/seal.svg', svgSeal('light', 'julian', sealJulianLight));
    emit('assets/seal-light.svg', svgSeal('light', 'julian', sealJulianLight));
    emit('assets/seal-dark.svg', svgSeal('dark', 'julian', sealJulianDark));
    emit('assets/seal-julian.svg', svgSeal('light', 'julian', sealJulianLight));
    emit('assets/seal-julian-light.svg', svgSeal('light', 'julian', sealJulianLight));
    emit('assets/seal-julian-dark.svg', svgSeal('dark', 'julian', sealJulianDark));
    emit('assets/seal-julia.svg', svgSeal('light', 'julia', sealJuliaLight));
    emit('assets/seal-julia-light.svg', svgSeal('light', 'julia', sealJuliaLight));
    emit('assets/seal-julia-dark.svg', svgSeal('dark', 'julia', sealJuliaDark));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  return generated;
}

export function buildDerivedPortraitAssets() {
  const assetsDir = path.join(ROOT, 'assets');
  assertSourcePortraits(assetsDir);

  const generated = [];
  const emit = (relPath, buf) => {
    const full = path.join(ROOT, relPath);
    writeAsset(full, buf);
    generated.push(relPath);
  };

  // Portrait Logos (1024x1024 Light & Dark from refreshed Juris Julian portraits)
  emit('assets/logo.png', fs.readFileSync(path.join(assetsDir, 'julian.png')));
  emit('assets/logo-dark.png', fs.readFileSync(path.join(assetsDir, 'julian-dark.png')));

  // Portrait-Composited Badges (912x56) & Canonical 512x512 Serrated Tax-Stamp Seals
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'redline-assets-'));
  try {
    runPortraitCompositor('derived', assetsDir, tmpDir);
    const renderedNames = [
      'badge.png',
      'badge-dark.png',
      'badge-julia.png',
      'badge-julia-dark.png',
      'seal.png',
      'seal-light.png',
      'seal-dark.png',
      'seal-julian.png',
      'seal-julian-light.png',
      'seal-julian-dark.png',
      'seal-julia.png',
      'seal-julia-light.png',
      'seal-julia-dark.png',
    ];
    for (const name of renderedNames) {
      emit(`assets/${name}`, fs.readFileSync(path.join(tmpDir, name)));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  return generated;
}

export function buildAllAssets() {
  return [...buildAllSvgs(), ...buildDerivedPortraitAssets()];
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const args = process.argv.slice(2);
  const svgOnly = args.includes('--svg-only');
  const derivedOnly = args.includes('--derived-only');
  const unknownArgs = args.filter((a) => a !== '--svg-only' && a !== '--derived-only');
  if (unknownArgs.length > 0 || (svgOnly && derivedOnly)) {
    process.stderr.write(
      `Invalid argument(s): ${args.join(', ')}\nUsage: node scripts/build-assets.mjs [--svg-only | --derived-only]\n`
    );
    process.exit(2);
  }
  const files = svgOnly
    ? buildAllSvgs()
    : derivedOnly
      ? buildDerivedPortraitAssets()
      : buildAllAssets();
  const kind = svgOnly
    ? 'portrait-derived SVG assets'
    : derivedOnly
      ? 'portrait-derived PNG assets'
      : 'Dual Adaptive portrait-derived visual assets';
  process.stdout.write(`Generated ${files.length} RedLine ${kind}.\n`);
}
