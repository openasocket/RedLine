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
    W, H = 660, 316
    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    is_julia = persona == "julia"

    header_text = "PRE-FLIGHT VERIFIED WITH REDLINE"
    headline = "JURIS JULIA PRE-FLIGHT VERIFIED" if is_julia else "JURIS JULIAN PRE-FLIGHT VERIFIED"
    checks = [
        "\u2713 Policy-Matches-Code: telemetry, SDKs & policies synced",
        "\u2713 License-Clean: SPDX & attribution notices verified",
        "\u2713 Regulatory-Ready: consent, delete & store gates wired",
        "\u2713 Pre-Flight Rigor: fail-closed guard, not legal advice",
    ]
    pill_text = "VERIFIED: POLICY-CLEAN  \u00b7  LICENSE-CLEAN  \u00b7  REG-READY"
    footer_left = "redline / juris-julia" if is_julia else "redline / juris-julian"
    footer_right = "\u00b7  Pre-flight compliance before you ship"

    if theme == "light":
        card_outer_bg = (253, 251, 243, 255)
        card_inner_bg = (245, 238, 219, 255)
        outer_border = (180, 83, 9, 255) if is_julia else (185, 28, 28, 255)
        inner_border = (185, 28, 28, 150) if is_julia else (180, 83, 9, 150)
        header_bg = (234, 224, 200, 255)
        header_col = (28, 25, 23, 255)
        dot_col = (180, 83, 9, 255) if is_julia else (185, 28, 28, 255)
        head_col = (28, 25, 23, 255)
        check_mark_col = (21, 128, 61, 255)
        check_text_col = (55, 48, 43, 255)
        pill_bg = (254, 242, 242, 255) if not is_julia else (255, 248, 235, 255)
        pill_col = (180, 83, 9, 255) if is_julia else (185, 28, 28, 255)
        divider_col = (214, 204, 180, 255)
        foot_left_col = (185, 28, 28, 255)
        foot_right_col = (87, 83, 78, 255)
    else:
        card_outer_bg = (20, 18, 16, 255)
        card_inner_bg = (30, 26, 23, 255)
        outer_border = (217, 119, 6, 255) if is_julia else (220, 38, 38, 255)
        inner_border = (248, 113, 113, 130) if is_julia else (245, 158, 11, 130)
        header_bg = (42, 34, 30, 255)
        header_col = (251, 191, 36, 255) if is_julia else (248, 113, 113, 255)
        dot_col = (245, 158, 11, 255) if is_julia else (239, 68, 68, 255)
        head_col = (245, 240, 230, 255)
        check_mark_col = (52, 211, 153, 255)
        check_text_col = (214, 205, 194, 255)
        pill_bg = (48, 22, 22, 255) if not is_julia else (46, 33, 18, 255)
        pill_col = (251, 191, 36, 255) if is_julia else (248, 113, 113, 255)
        divider_col = (68, 57, 49, 255)
        foot_left_col = (248, 113, 113, 255) if not is_julia else (251, 191, 36, 255)
        foot_right_col = (181, 170, 156, 255)

    draw.rounded_rectangle([2, 2, W - 3, H - 3], radius=24, fill=card_outer_bg, outline=outer_border, width=3)
    draw.rounded_rectangle([8, 8, W - 9, H - 9], radius=20, fill=card_inner_bg, outline=inner_border, width=1)
    draw.rounded_rectangle([14, 14, W - 15, 56], radius=14, fill=header_bg)

    f_header = load_mono_font(16, bold=True)
    f_head = load_mono_font(18, bold=True)
    f_check = load_mono_font(12, bold=False)
    f_pill = load_mono_font(12, bold=True)
    f_foot_b = load_mono_font(13, bold=True)
    f_foot = load_mono_font(12, bold=False)

    draw_four_point_spark(draw, 36, 35, 9, 2.8, dot_col)
    hb = draw.textbbox((0, 0), header_text, font=f_header)
    header_y = 14 + ((56 - 14) - (hb[3] - hb[1])) // 2 - hb[1]
    draw.text((54, header_y), header_text, fill=header_col, font=f_header)
    draw.ellipse([W - 48, 25, W - 28, 45], fill=dot_col)

    char_size = 164
    char_resized = sticker_img.resize((char_size, char_size), Image.Resampling.LANCZOS)
    img.alpha_composite(char_resized, (14, 72))

    rx = 186
    draw.text((rx, 72), headline, fill=head_col, font=f_head)

    cy = 106
    for line in checks:
        draw.text((rx, cy), line[:1], fill=check_mark_col, font=f_check)
        draw.text((rx + 14, cy), line[1:], fill=check_text_col, font=f_check)
        cy += 25

    pill_box = [rx, 212, W - 24, 250]
    draw.rounded_rectangle(pill_box, radius=10, fill=pill_bg, outline=pill_col, width=2)
    pb = draw.textbbox((0, 0), pill_text, font=f_pill)
    pill_x = rx + max(10, ((W - 24 - rx) - (pb[2] - pb[0])) // 2)
    pill_y = 212 + ((250 - 212) - (pb[3] - pb[1])) // 2 - pb[1]
    draw.text((pill_x, pill_y), pill_text, fill=pill_col, font=f_pill)

    draw.line([(24, 270), (W - 24, 270)], fill=divider_col, width=1)
    draw.text((24, 283), footer_left, fill=foot_left_col, font=f_foot_b)
    fb = draw.textbbox((24, 283), footer_left, font=f_foot_b)
    draw.text((fb[2] + 8, 284), footer_right, fill=foot_right_col, font=f_foot)

    return img


julian_sticker = load_trimmed_square_sticker(assets_dir / "julian-sticker.png")
julia_sticker = load_trimmed_square_sticker(assets_dir / "julia-sticker.png")

if mode == "thumbs":
    save_scaled_png(julian_sticker, out_dir / "julian-72.png", 72)
    save_scaled_png(julian_sticker, out_dir / "julian-168.png", 168)
    save_scaled_png(julian_sticker, out_dir / "julian-200.png", 200)
    save_scaled_png(julian_sticker, out_dir / "julian-320.png", 320)
    save_scaled_png(julia_sticker, out_dir / "julia-72.png", 72)
    save_scaled_png(julia_sticker, out_dir / "julia-200.png", 200)
    save_scaled_png(julia_sticker, out_dir / "julia-320.png", 320)
elif mode == "derived":
    outputs = {
        "badge.png": build_badge_png(julian_sticker, "light", "julian"),
        "badge-dark.png": build_badge_png(julian_sticker, "dark", "julian"),
        "badge-julia.png": build_badge_png(julia_sticker, "light", "julia"),
        "badge-julia-dark.png": build_badge_png(julia_sticker, "dark", "julia"),
        "seal.png": build_seal_png(julian_sticker, "light", "julian"),
        "seal-dark.png": build_seal_png(julian_sticker, "dark", "julian"),
        "seal-julia.png": build_seal_png(julia_sticker, "light", "julia"),
        "seal-julia-dark.png": build_seal_png(julia_sticker, "dark", "julia"),
    }
    for fname, im in outputs.items():
        im.save(out_dir / fname, format="PNG", optimize=True)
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

function svgSeal(themeKey, persona, portraitUri) {
  const t = THEMES[themeKey];
  const isJulia = persona === 'julia';
  const personaTag = isJulia ? 'JULIA' : 'JULIAN';
  const accent = isJulia ? t.brass : t.crimson;
  const pillBg = isJulia ? t.brassSoft : t.crimsonSoft;
  const titleText = escapeXml(`RedLine ${personaTag} Pre-Flight Verification Seal (${t.name})`);
  const fontSerif = escapeXml(FONT_SERIF);
  const fontSans = escapeXml(FONT_SANS);
  const fontMono = escapeXml(FONT_MONO);
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 660 316" width="660" height="316" role="img" aria-label="${titleText}">
  <title>${titleText}</title>
  <rect x="2" y="2" width="656" height="312" rx="24" fill="${escapeXml(t.bg)}" stroke="${escapeXml(accent)}" stroke-width="3"/>
  <rect x="8" y="8" width="644" height="300" rx="20" fill="${escapeXml(t.bgPanel)}" stroke="${escapeXml(t.border)}" stroke-width="1"/>
  <rect x="14" y="14" width="632" height="42" rx="14" fill="${escapeXml(t.headerBg)}"/>
  <text x="30" y="40" fill="${escapeXml(themeKey === 'light' ? t.ink : accent)}" font-family="${fontMono}" font-size="14" font-weight="700" letter-spacing="1.2">${escapeXml('✦  PRE-FLIGHT VERIFIED WITH REDLINE')}</text>
  <circle cx="622" cy="35" r="10" fill="${escapeXml(accent)}"/>
  ${xmlComment(`Scaled Option B Juris ${personaTag} hero portrait`)}
  <image href="${escapeXml(portraitUri)}" x="14" y="72" width="164" height="164" preserveAspectRatio="xMidYMid meet"/>
  <text x="188" y="92" fill="${escapeXml(t.ink)}" font-family="${fontSerif}" font-size="20" font-weight="700" letter-spacing="0.8">${escapeXml(`JURIS ${personaTag} PRE-FLIGHT VERIFIED`)}</text>
  <text x="188" y="120" fill="${escapeXml(t.ink)}" font-family="${fontSans}" font-size="12.5"><tspan fill="${escapeXml(t.check)}" font-weight="700">✓</tspan> Policy-Matches-Code: telemetry, SDKs &amp; policies synced</text>
  <text x="188" y="145" fill="${escapeXml(t.ink)}" font-family="${fontSans}" font-size="12.5"><tspan fill="${escapeXml(t.check)}" font-weight="700">✓</tspan> License-Clean: SPDX &amp; attribution notices verified</text>
  <text x="188" y="170" fill="${escapeXml(t.ink)}" font-family="${fontSans}" font-size="12.5"><tspan fill="${escapeXml(t.check)}" font-weight="700">✓</tspan> Regulatory-Ready: consent, delete &amp; store gates wired</text>
  <text x="188" y="195" fill="${escapeXml(t.ink)}" font-family="${fontSans}" font-size="12.5"><tspan fill="${escapeXml(t.check)}" font-weight="700">✓</tspan> Pre-Flight Rigor: fail-closed guard, not legal advice</text>
  <rect x="188" y="212" width="448" height="38" rx="10" fill="${escapeXml(pillBg)}" stroke="${escapeXml(accent)}" stroke-width="2"/>
  <text x="412" y="236" text-anchor="middle" fill="${escapeXml(accent)}" font-family="${fontMono}" font-size="12" font-weight="700" letter-spacing="0.8">${escapeXml('VERIFIED: POLICY-CLEAN · LICENSE-CLEAN · REG-READY')}</text>
  <line x1="24" y1="270" x2="636" y2="270" stroke="${escapeXml(t.border)}" stroke-width="1"/>
  <text x="24" y="294" fill="${escapeXml(accent)}" font-family="${fontMono}" font-size="12.5" font-weight="700">${escapeXml(`redline / juris-${persona}`)}<tspan fill="${escapeXml(t.muted)}" font-family="${fontSans}" font-weight="400">${escapeXml('  ·  Pre-flight compliance before you ship')}</tspan></text>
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
    const julian200 = pngDataUri(path.join(tmpDir, 'julian-200.png'));
    const julian320 = pngDataUri(path.join(tmpDir, 'julian-320.png'));
    const julia72 = pngDataUri(path.join(tmpDir, 'julia-72.png'));
    const julia200 = pngDataUri(path.join(tmpDir, 'julia-200.png'));
    const julia320 = pngDataUri(path.join(tmpDir, 'julia-320.png'));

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

    // Portrait-Derived Verification Seals (Julian & Julia, Light & Dark)
    emit('assets/seal.svg', svgSeal('light', 'julian', julian200));
    emit('assets/seal-dark.svg', svgSeal('dark', 'julian', julian200));
    emit('assets/seal-julia.svg', svgSeal('light', 'julia', julia200));
    emit('assets/seal-julia-dark.svg', svgSeal('dark', 'julia', julia200));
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

  // Portrait-Composited Badges (912x56) & Seals (660x316) for Julian & Julia (Light & Dark)
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'redline-assets-'));
  try {
    runPortraitCompositor('derived', assetsDir, tmpDir);
    const renderedNames = [
      'badge.png',
      'badge-dark.png',
      'badge-julia.png',
      'badge-julia-dark.png',
      'seal.png',
      'seal-dark.png',
      'seal-julia.png',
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
