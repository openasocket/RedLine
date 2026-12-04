#!/usr/bin/env node
// Pure Node.js (>=18) zero-dependency Dual Adaptive visual brand asset generator for RedLine
// (Juris Jules — Julian <-> Julia). Harmonized with Crew Universe Didot C✦ / Crew✦ mark.
// Uses only built-in node:path, node:url, node:zlib, and shared ../lib/fs-safe.js.

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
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
    rule: '#E4DAC1',
    margin: '#DC2626',
    crimson: '#B91C1C',
    crimsonDeep: '#881313',
    crimsonSoft: '#FEE2E2',
    ink: '#1C1917',
    muted: '#57534E',
    brass: '#B45309',
    brassLight: '#D97706',
    border: '#D6CCB4',
    paperHi: '#FFFDF8',
  },
  dark: {
    name: 'Chambers Dark',
    bg: '#141210',
    bgPanel: '#1E1A17',
    rule: '#2C2520',
    margin: '#7F1D1D',
    crimson: '#EF4444',
    crimsonDeep: '#991B1B',
    crimsonSoft: '#3B1515',
    ink: '#F5F0E6',
    muted: '#B5AA9C',
    brass: '#D97706',
    brassLight: '#F59E0B',
    border: '#3C322A',
    paperHi: '#241F1B',
  },
};

function hexToRgba(hex, alpha = 255) {
  const clean = hex.replace('#', '');
  const n = parseInt(clean, 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255, alpha];
}

// --- Pure Node PNG / ICO / ICNS Encoders ---

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makePngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    const rowOff = y * (stride + 1);
    raw[rowOff] = 0; // filter None
    rgba.copy(raw, rowOff + 1, y * stride, (y + 1) * stride);
  }
  const compressed = zlib.deflateSync(raw, { level: 6 });

  return Buffer.concat([
    sig,
    makePngChunk('IHDR', ihdr),
    makePngChunk('IDAT', compressed),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function encodeIco(frames) {
  // Modern ICO container embedding PNG buffers (16x16, 32x32, 48x48).
  const count = frames.length;
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // icon type
  header.writeUInt16LE(count, 4);

  const entries = [];
  let offset = 6 + count * 16;
  for (const frame of frames) {
    const ent = Buffer.alloc(16);
    ent[0] = frame.size >= 256 ? 0 : frame.size;
    ent[1] = frame.size >= 256 ? 0 : frame.size;
    ent[2] = 0; // color palette
    ent[3] = 0; // reserved
    ent.writeUInt16LE(1, 4); // planes
    ent.writeUInt16LE(32, 6); // bpp
    ent.writeUInt32LE(frame.png.length, 8);
    ent.writeUInt32LE(offset, 12);
    offset += frame.png.length;
    entries.push(ent);
  }
  return Buffer.concat([header, ...entries, ...frames.map((f) => f.png)]);
}

function encodeIcns(chunks) {
  // macOS ICNS container embedding PNG chunks (`icp4`, `icp5`, `ic07`, `ic08`, `ic09`, `ic10`).
  const bodyParts = [];
  for (const { type, png } of chunks) {
    const hdr = Buffer.alloc(8);
    hdr.write(type, 0, 4, 'ascii');
    hdr.writeUInt32BE(8 + png.length, 4);
    bodyParts.push(hdr, png);
  }
  const body = Buffer.concat(bodyParts);
  const fileHdr = Buffer.alloc(8);
  fileHdr.write('icns', 0, 4, 'ascii');
  fileHdr.writeUInt32BE(8 + body.length, 4);
  return Buffer.concat([fileHdr, body]);
}

// --- Pure-JS Anti-Aliased Software Rasterizer ---

class Canvas {
  constructor(width, height, bgHex = null) {
    this.w = width;
    this.h = height;
    this.buf = Buffer.alloc(width * height * 4);
    if (bgHex) {
      const [r, g, b, a] = hexToRgba(bgHex, 255);
      for (let i = 0; i < this.buf.length; i += 4) {
        this.buf[i] = r;
        this.buf[i + 1] = g;
        this.buf[i + 2] = b;
        this.buf[i + 3] = a;
      }
    }
  }

  blendPixel(x, y, r, g, b, a) {
    if (x < 0 || y < 0 || x >= this.w || y >= this.h || a <= 0) return;
    const idx = (y * this.w + x) * 4;
    const srcA = Math.min(1, a / 255);
    const dstA = this.buf[idx + 3] / 255;
    const outA = srcA + dstA * (1 - srcA);
    if (outA <= 0) return;
    this.buf[idx] = Math.round((r * srcA + this.buf[idx] * dstA * (1 - srcA)) / outA);
    this.buf[idx + 1] = Math.round((g * srcA + this.buf[idx + 1] * dstA * (1 - srcA)) / outA);
    this.buf[idx + 2] = Math.round((b * srcA + this.buf[idx + 2] * dstA * (1 - srcA)) / outA);
    this.buf[idx + 3] = Math.round(outA * 255);
  }

  fillRect(x, y, w, h, hex, alpha = 255) {
    const [r, g, b] = hexToRgba(hex, alpha);
    const x0 = Math.max(0, Math.floor(x));
    const y0 = Math.max(0, Math.floor(y));
    const x1 = Math.min(this.w, Math.ceil(x + w));
    const y1 = Math.min(this.h, Math.ceil(y + h));
    for (let py = y0; py < y1; py++) {
      for (let px = x0; px < x1; px++) {
        this.blendPixel(px, py, r, g, b, alpha);
      }
    }
  }

  fillRoundedRect(x, y, w, h, radius, hex, alpha = 255) {
    const [r, g, b] = hexToRgba(hex, alpha);
    const rad = Math.min(radius, w / 2, h / 2);
    const cx = x + w / 2;
    const cy = y + h / 2;
    const bx = w / 2 - rad;
    const by = h / 2 - rad;
    const x0 = Math.max(0, Math.floor(x - 1));
    const y0 = Math.max(0, Math.floor(y - 1));
    const x1 = Math.min(this.w - 1, Math.ceil(x + w + 1));
    const y1 = Math.min(this.h - 1, Math.ceil(y + h + 1));

    for (let py = y0; py <= y1; py++) {
      const dy = Math.abs(py + 0.5 - cy) - by;
      const qy = Math.max(dy, 0);
      for (let px = x0; px <= x1; px++) {
        const dx = Math.abs(px + 0.5 - cx) - bx;
        const qx = Math.max(dx, 0);
        const dist = Math.hypot(qx, qy) + Math.min(Math.max(dx, dy), 0) - rad;
        if (dist <= -0.5) {
          this.blendPixel(px, py, r, g, b, alpha);
        } else if (dist < 0.5) {
          this.blendPixel(px, py, r, g, b, alpha * (0.5 - dist));
        }
      }
    }
  }

  strokeRoundedRect(x, y, w, h, radius, strokeW, hex, alpha = 255) {
    const [r, g, b] = hexToRgba(hex, alpha);
    const rad = Math.min(radius, w / 2, h / 2);
    const cx = x + w / 2;
    const cy = y + h / 2;
    const bx = w / 2 - rad;
    const by = h / 2 - rad;
    const half = strokeW / 2;
    const pad = Math.ceil(half + 2);
    const x0 = Math.max(0, Math.floor(x - pad));
    const y0 = Math.max(0, Math.floor(y - pad));
    const x1 = Math.min(this.w - 1, Math.ceil(x + w + pad));
    const y1 = Math.min(this.h - 1, Math.ceil(y + h + pad));

    for (let py = y0; py <= y1; py++) {
      const dy = Math.abs(py + 0.5 - cy) - by;
      const qy = Math.max(dy, 0);
      for (let px = x0; px <= x1; px++) {
        const dx = Math.abs(px + 0.5 - cx) - bx;
        const qx = Math.max(dx, 0);
        const sdf = Math.hypot(qx, qy) + Math.min(Math.max(dx, dy), 0) - rad;
        const dist = Math.abs(sdf) - half;
        if (dist <= -0.5) {
          this.blendPixel(px, py, r, g, b, alpha);
        } else if (dist < 0.5) {
          this.blendPixel(px, py, r, g, b, alpha * (0.5 - dist));
        }
      }
    }
  }

  fillCircle(cx, cy, radius, hex, alpha = 255) {
    const [r, g, b] = hexToRgba(hex, alpha);
    const x0 = Math.max(0, Math.floor(cx - radius - 1));
    const y0 = Math.max(0, Math.floor(cy - radius - 1));
    const x1 = Math.min(this.w - 1, Math.ceil(cx + radius + 1));
    const y1 = Math.min(this.h - 1, Math.ceil(cy + radius + 1));
    for (let py = y0; py <= y1; py++) {
      const dy = py + 0.5 - cy;
      for (let px = x0; px <= x1; px++) {
        const dx = px + 0.5 - cx;
        const dist = Math.hypot(dx, dy) - radius;
        if (dist <= -0.5) {
          this.blendPixel(px, py, r, g, b, alpha);
        } else if (dist < 0.5) {
          this.blendPixel(px, py, r, g, b, alpha * (0.5 - dist));
        }
      }
    }
  }

  strokeCircle(cx, cy, radius, strokeW, hex, alpha = 255) {
    const [r, g, b] = hexToRgba(hex, alpha);
    const half = strokeW / 2;
    const outer = radius + half + 1;
    const x0 = Math.max(0, Math.floor(cx - outer));
    const y0 = Math.max(0, Math.floor(cy - outer));
    const x1 = Math.min(this.w - 1, Math.ceil(cx + outer));
    const y1 = Math.min(this.h - 1, Math.ceil(cy + outer));
    for (let py = y0; py <= y1; py++) {
      const dy = py + 0.5 - cy;
      for (let px = x0; px <= x1; px++) {
        const dx = px + 0.5 - cx;
        const dist = Math.abs(Math.hypot(dx, dy) - radius) - half;
        if (dist <= -0.5) {
          this.blendPixel(px, py, r, g, b, alpha);
        } else if (dist < 0.5) {
          this.blendPixel(px, py, r, g, b, alpha * (0.5 - dist));
        }
      }
    }
  }

  fillScallopedSeal(cx, cy, baseR, amp, teeth, hex, alpha = 255) {
    const [r, g, b] = hexToRgba(hex, alpha);
    const maxR = baseR + amp + 2;
    const x0 = Math.max(0, Math.floor(cx - maxR));
    const y0 = Math.max(0, Math.floor(cy - maxR));
    const x1 = Math.min(this.w - 1, Math.ceil(cx + maxR));
    const y1 = Math.min(this.h - 1, Math.ceil(cy + maxR));
    for (let py = y0; py <= y1; py++) {
      const dy = py + 0.5 - cy;
      for (let px = x0; px <= x1; px++) {
        const dx = px + 0.5 - cx;
        const rad = Math.hypot(dx, dy);
        if (rad > maxR) continue;
        const ang = Math.atan2(dy, dx);
        const edge = baseR + amp * Math.cos(ang * teeth);
        const dist = rad - edge;
        if (dist <= -0.5) {
          this.blendPixel(px, py, r, g, b, alpha);
        } else if (dist < 0.5) {
          this.blendPixel(px, py, r, g, b, alpha * (0.5 - dist));
        }
      }
    }
  }

  drawSegment(x1, y1, x2, y2, thickness, hex, alpha = 255) {
    const [r, g, b] = hexToRgba(hex, alpha);
    const half = thickness / 2;
    const vx = x2 - x1;
    const vy = y2 - y1;
    const lenSq = vx * vx + vy * vy || 1e-6;
    const minX = Math.max(0, Math.floor(Math.min(x1, x2) - half - 2));
    const minY = Math.max(0, Math.floor(Math.min(y1, y2) - half - 2));
    const maxX = Math.min(this.w - 1, Math.ceil(Math.max(x1, x2) + half + 2));
    const maxY = Math.min(this.h - 1, Math.ceil(Math.max(y1, y2) + half + 2));

    for (let py = minY; py <= maxY; py++) {
      const wy = py + 0.5 - y1;
      for (let px = minX; px <= maxX; px++) {
        const wx = px + 0.5 - x1;
        const t = Math.max(0, Math.min(1, (wx * vx + wy * vy) / lenSq));
        const dist = Math.hypot(wx - vx * t, wy - vy * t) - half;
        if (dist <= -0.5) {
          this.blendPixel(px, py, r, g, b, alpha);
        } else if (dist < 0.5) {
          this.blendPixel(px, py, r, g, b, alpha * (0.5 - dist));
        }
      }
    }
  }

  fillFourPointStar(cx, cy, outerR, innerRatio, hex, alpha = 255) {
    // Crew Universe 4-point crisp spark diamond star (✦)
    const [r, g, b] = hexToRgba(hex, alpha);
    const x0 = Math.max(0, Math.floor(cx - outerR - 1));
    const y0 = Math.max(0, Math.floor(cy - outerR - 1));
    const x1 = Math.min(this.w - 1, Math.ceil(cx + outerR + 1));
    const y1 = Math.min(this.h - 1, Math.ceil(cy + outerR + 1));
    const k = Math.max(0.16, Math.min(0.45, innerRatio));
    for (let py = y0; py <= y1; py++) {
      const ay = Math.abs(py + 0.5 - cy) / outerR;
      for (let px = x0; px <= x1; px++) {
        const ax = Math.abs(px + 0.5 - cx) / outerR;
        // Concave superellipse astroid shape for crisp Didot ✦ star
        const val = Math.pow(ax, 0.58) + Math.pow(ay, 0.58);
        const threshold = 1.0 - (0.32 - k) * 0.35;
        const dist = (val - threshold) * outerR * 0.65;
        if (dist <= -0.5) {
          this.blendPixel(px, py, r, g, b, alpha);
        } else if (dist < 0.5) {
          this.blendPixel(px, py, r, g, b, alpha * (0.5 - dist));
        }
      }
    }
  }

  toPng() {
    return encodePng(this.w, this.h, this.buf);
  }
}

// --- Vector Stroke Glyph Renderer for Crisp PNG Typography ---

const GLYPH_STROKES = {
  A: [[0, 1, 0.5, 0], [0.5, 0, 1, 1], [0.22, 0.66, 0.78, 0.66]],
  C: [[0.92, 0.2, 0.65, 0.02], [0.65, 0.02, 0.28, 0.06], [0.28, 0.06, 0.08, 0.32], [0.08, 0.32, 0.08, 0.68], [0.08, 0.68, 0.28, 0.94], [0.28, 0.94, 0.65, 0.98], [0.65, 0.98, 0.92, 0.8]],
  D: [[0.12, 0, 0.12, 1], [0.12, 0, 0.62, 0.04], [0.62, 0.04, 0.92, 0.28], [0.92, 0.28, 0.92, 0.72], [0.92, 0.72, 0.62, 0.96], [0.62, 0.96, 0.12, 1]],
  E: [[0.14, 0, 0.14, 1], [0.14, 0, 0.92, 0], [0.14, 0.5, 0.78, 0.5], [0.14, 1, 0.92, 1]],
  F: [[0.14, 0, 0.14, 1], [0.14, 0, 0.92, 0], [0.14, 0.5, 0.76, 0.5]],
  G: [[0.9, 0.2, 0.62, 0.02], [0.62, 0.02, 0.24, 0.08], [0.24, 0.08, 0.08, 0.34], [0.08, 0.34, 0.08, 0.68], [0.08, 0.68, 0.26, 0.94], [0.26, 0.94, 0.68, 0.98], [0.68, 0.98, 0.92, 0.8], [0.92, 0.8, 0.92, 0.54], [0.54, 0.54, 0.92, 0.54]],
  H: [[0.14, 0, 0.14, 1], [0.86, 0, 0.86, 1], [0.14, 0.5, 0.86, 0.5]],
  I: [[0.5, 0, 0.5, 1], [0.24, 0, 0.76, 0], [0.24, 1, 0.76, 1]],
  J: [[0.76, 0, 0.76, 0.72], [0.76, 0.72, 0.56, 0.96], [0.56, 0.96, 0.26, 0.96], [0.26, 0.96, 0.12, 0.78], [0.5, 0, 0.94, 0]],
  L: [[0.16, 0, 0.16, 1], [0.16, 1, 0.9, 1]],
  N: [[0.14, 1, 0.14, 0], [0.14, 0, 0.86, 1], [0.86, 1, 0.86, 0]],
  O: [[0.5, 0, 0.84, 0.14], [0.84, 0.14, 0.94, 0.5], [0.94, 0.5, 0.84, 0.86], [0.84, 0.86, 0.5, 1], [0.5, 1, 0.16, 0.86], [0.16, 0.86, 0.06, 0.5], [0.06, 0.5, 0.16, 0.14], [0.16, 0.14, 0.5, 0]],
  P: [[0.14, 0, 0.14, 1], [0.14, 0, 0.72, 0], [0.72, 0, 0.92, 0.18], [0.92, 0.18, 0.92, 0.36], [0.92, 0.36, 0.72, 0.54], [0.72, 0.54, 0.14, 0.54]],
  R: [[0.14, 0, 0.14, 1], [0.14, 0, 0.72, 0], [0.72, 0, 0.92, 0.16], [0.92, 0.16, 0.92, 0.36], [0.92, 0.36, 0.72, 0.52], [0.72, 0.52, 0.14, 0.52], [0.52, 0.52, 0.92, 1]],
  S: [[0.86, 0.14, 0.62, 0.02], [0.62, 0.02, 0.28, 0.04], [0.28, 0.04, 0.12, 0.22], [0.12, 0.22, 0.26, 0.44], [0.26, 0.44, 0.74, 0.56], [0.74, 0.56, 0.9, 0.76], [0.9, 0.76, 0.72, 0.96], [0.72, 0.96, 0.32, 0.98], [0.32, 0.98, 0.1, 0.84]],
  T: [[0.06, 0, 0.94, 0], [0.5, 0, 0.5, 1]],
  U: [[0.14, 0, 0.14, 0.72], [0.14, 0.72, 0.32, 0.96], [0.32, 0.96, 0.68, 0.96], [0.68, 0.96, 0.86, 0.72], [0.86, 0.72, 0.86, 0]],
  W: [[0.06, 0, 0.26, 1], [0.26, 1, 0.5, 0.38], [0.5, 0.38, 0.74, 1], [0.74, 1, 0.94, 0]],
  Y: [[0.1, 0, 0.5, 0.5], [0.9, 0, 0.5, 0.5], [0.5, 0.5, 0.5, 1]],
  '3': [[0.14, 0.12, 0.48, 0], [0.48, 0, 0.84, 0.16], [0.84, 0.16, 0.76, 0.42], [0.76, 0.42, 0.44, 0.48], [0.44, 0.48, 0.86, 0.62], [0.86, 0.62, 0.86, 0.84], [0.86, 0.84, 0.5, 1], [0.5, 1, 0.14, 0.88]],
  '-': [[0.18, 0.5, 0.82, 0.5]],
  '·': [[0.46, 0.46, 0.54, 0.54]],
  ' ': [],
};

function drawText(canvas, text, x, y, charW, charH, strokeW, hex, alpha = 255, gap = 0.28) {
  let cursor = x;
  const step = charW * (1 + gap);
  for (const rawCh of text.toUpperCase()) {
    const strokes = GLYPH_STROKES[rawCh];
    if (strokes) {
      for (const [x1, y1, x2, y2] of strokes) {
        canvas.drawSegment(
          cursor + x1 * charW,
          y + y1 * charH,
          cursor + x2 * charW,
          y + y2 * charH,
          strokeW,
          hex,
          alpha
        );
      }
    }
    cursor += rawCh === ' ' ? step * 0.6 : step;
  }
}

// --- Shared Raster Symbol Helper (Legal Folio + Scales + Redline Mark + Crew ✦) ---

function drawRedlineCrest(canvas, cx, cy, size, theme, persona = 'julian', style = 'emblem') {
  const r = size * 0.44;
  const isJulia = persona === 'julia';

  if (style === 'seal') {
    canvas.fillScallopedSeal(cx, cy, r, size * 0.032, 24, theme.brass, 255);
    canvas.fillCircle(cx, cy, r * 0.88, theme.crimsonDeep, 255);
    canvas.strokeCircle(cx, cy, r * 0.78, Math.max(1.5, size * 0.014), theme.brassLight, 230);
    canvas.fillCircle(cx, cy, r * 0.71, theme.bgPanel, 255);
  } else {
    // Framed legal pad / chambers rounded square medallion
    const box = size * 0.84;
    const x0 = cx - box / 2;
    const y0 = cy - box / 2;
    const rad = box * (isJulia ? 0.24 : 0.18);
    canvas.fillRoundedRect(x0, y0, box, box, rad, theme.bgPanel, 255);

    // Subtle legal pad horizontal ledger rules inside the emblem
    const ruleStep = box * 0.14;
    for (let ry = y0 + box * 0.24; ry < y0 + box * 0.84; ry += ruleStep) {
      canvas.drawSegment(x0 + box * 0.12, ry, x0 + box * 0.88, ry, Math.max(1, size * 0.008), theme.rule, 200);
    }
    // Signature double vertical redline margin lines
    const mX = x0 + box * 0.22;
    canvas.drawSegment(mX, y0 + box * 0.1, mX, y0 + box * 0.9, Math.max(1, size * 0.01), theme.margin, 150);
    canvas.drawSegment(mX + box * 0.035, y0 + box * 0.1, mX + box * 0.035, y0 + box * 0.9, Math.max(1, size * 0.008), theme.margin, 110);

    canvas.strokeRoundedRect(x0, y0, box, box, rad, Math.max(2, size * 0.025), isJulia ? theme.brass : theme.crimson, 255);
    canvas.strokeRoundedRect(
      x0 + size * 0.04,
      y0 + size * 0.04,
      box - size * 0.08,
      box - size * 0.08,
      Math.max(4, rad - size * 0.03),
      Math.max(1, size * 0.012),
      theme.border,
      200
    );
  }

  // Scales of compliance balance beam + pillar
  const s = style === 'seal' ? size * 0.62 : size * 0.72;
  const strokeMain = Math.max(1.8, s * 0.055);
  const strokeThin = Math.max(1.2, s * 0.032);
  const beamY = cy - s * 0.16;
  const leftPanX = cx - s * 0.25;
  const rightPanX = cx + s * 0.25;
  const panY = cy + s * 0.06;

  // Pillar & pedestal
  canvas.drawSegment(cx, beamY - s * 0.08, cx, cy + s * 0.24, strokeMain, theme.ink, 255);
  canvas.drawSegment(cx - s * 0.18, cy + s * 0.24, cx + s * 0.18, cy + s * 0.24, strokeMain, theme.ink, 255);
  // Balance beam
  canvas.drawSegment(leftPanX, beamY, rightPanX, beamY, strokeMain, theme.brass, 255);
  // Pan suspension triangles & bowls
  canvas.drawSegment(leftPanX, beamY, leftPanX - s * 0.08, panY, strokeThin, theme.muted, 230);
  canvas.drawSegment(leftPanX, beamY, leftPanX + s * 0.08, panY, strokeThin, theme.muted, 230);
  canvas.drawSegment(leftPanX - s * 0.1, panY, leftPanX + s * 0.1, panY, strokeMain, theme.ink, 255);

  canvas.drawSegment(rightPanX, beamY, rightPanX - s * 0.08, panY, strokeThin, theme.muted, 230);
  canvas.drawSegment(rightPanX, beamY, rightPanX + s * 0.08, panY, strokeThin, theme.muted, 230);
  canvas.drawSegment(rightPanX - s * 0.1, panY, rightPanX + s * 0.1, panY, strokeMain, theme.ink, 255);

  // Signature crimson redline stroke/underline (editorial markup slash/check)
  if (isJulia) {
    // Julia: crisp precision crimson redline double-rule + rising proof mark
    canvas.drawSegment(cx - s * 0.28, cy + s * 0.34, cx + s * 0.28, cy + s * 0.34, strokeMain * 1.15, theme.crimson, 255);
    canvas.drawSegment(cx - s * 0.14, cy + s * 0.12, cx - s * 0.02, cy + s * 0.22, strokeMain * 1.1, theme.crimson, 255);
    canvas.drawSegment(cx - s * 0.02, cy + s * 0.22, cx + s * 0.24, cy - s * 0.08, strokeMain * 1.1, theme.crimson, 255);
  } else {
    // Julian: authoritative crimson double redline rule + diagonal counsel slash
    canvas.drawSegment(cx - s * 0.30, cy + s * 0.33, cx + s * 0.30, cy + s * 0.33, strokeMain * 1.2, theme.crimson, 255);
    canvas.drawSegment(cx - s * 0.24, cy + s * 0.40, cx + s * 0.24, cy + s * 0.40, strokeThin * 1.1, theme.crimson, 210);
    canvas.drawSegment(cx - s * 0.16, cy - s * 0.05, cx + s * 0.16, cy + s * 0.16, strokeMain, theme.crimson, 235);
  }

  // Crew Universe 4-point Didot ✦ spark star at top crown
  canvas.fillFourPointStar(cx, cy - s * 0.32, Math.max(3, s * 0.12), 0.24, theme.crimson, 255);
  canvas.fillFourPointStar(cx, cy - s * 0.32, Math.max(1.8, s * 0.055), 0.24, theme.brassLight, 255);
}

// --- SVG Generators ---

function svgLogo(themeKey) {
  const t = THEMES[themeKey];
  const safeTheme = escapeXml(themeKey);
  const titleText = escapeXml(`RedLine — Juris Jules (${t.name})`);
  const fontSerif = escapeXml(FONT_SERIF);
  const fontSans = escapeXml(FONT_SANS);
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 220" width="760" height="220" role="img" aria-label="${titleText}">
  <title>${titleText}</title>
  <defs>
    <linearGradient id="rl-bg-${safeTheme}" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${escapeXml(t.bg)}"/>
      <stop offset="100%" stop-color="${escapeXml(t.bgPanel)}"/>
    </linearGradient>
    <linearGradient id="rl-brass-${safeTheme}" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${escapeXml(t.brassLight)}"/>
      <stop offset="100%" stop-color="${escapeXml(t.brass)}"/>
    </linearGradient>
  </defs>
  <rect x="6" y="6" width="748" height="208" rx="18" fill="url(#rl-bg-${safeTheme})" stroke="${escapeXml(t.border)}" stroke-width="2"/>
  ${xmlComment('Legal pad subtle horizontal ledger rules')}
  <g stroke="${escapeXml(t.rule)}" stroke-width="1" opacity="0.85">
    <line x1="26" y1="54" x2="734" y2="54"/>
    <line x1="26" y1="90" x2="734" y2="90"/>
    <line x1="26" y1="126" x2="734" y2="126"/>
    <line x1="26" y1="162" x2="734" y2="162"/>
    <line x1="26" y1="194" x2="734" y2="194"/>
  </g>
  ${xmlComment('Double vertical crimson legal-pad margin rule')}
  <line x1="204" y1="20" x2="204" y2="200" stroke="${escapeXml(t.margin)}" stroke-width="1.5" opacity="0.55"/>
  <line x1="210" y1="20" x2="210" y2="200" stroke="${escapeXml(t.margin)}" stroke-width="1" opacity="0.38"/>

  ${xmlComment('Left Legal Crest Medallion')}
  <g transform="translate(106, 110)">
    <rect x="-70" y="-70" width="140" height="140" rx="22" fill="${escapeXml(t.paperHi)}" stroke="${escapeXml(t.crimson)}" stroke-width="3"/>
    <rect x="-61" y="-61" width="122" height="122" rx="16" fill="none" stroke="${escapeXml(t.brass)}" stroke-width="1.4" opacity="0.8"/>
    ${xmlComment('Crew ✦ spark crown')}
    <path d="M0,-51 L4,-38 L17,-34 L4,-30 L0,-17 L-4,-30 L-17,-34 L-4,-38 Z" fill="${escapeXml(t.crimson)}"/>
    <circle cx="0" cy="-34" r="2.8" fill="${escapeXml(t.brassLight)}"/>
    ${xmlComment('Balanced compliance scales')}
    <line x1="0" y1="-16" x2="0" y2="30" stroke="${escapeXml(t.ink)}" stroke-width="4" stroke-linecap="round"/>
    <line x1="-22" y1="30" x2="22" y2="30" stroke="${escapeXml(t.ink)}" stroke-width="4" stroke-linecap="round"/>
    <line x1="-38" y1="-8" x2="38" y2="-8" stroke="url(#rl-brass-${safeTheme})" stroke-width="3.6" stroke-linecap="round"/>
    <path d="M-38,-8 L-48,14 L-28,14 Z" fill="none" stroke="${escapeXml(t.muted)}" stroke-width="2" stroke-linejoin="round"/>
    <line x1="-51" y1="14" x2="-25" y2="14" stroke="${escapeXml(t.ink)}" stroke-width="3.5" stroke-linecap="round"/>
    <path d="M38,-8 L28,14 L48,14 Z" fill="none" stroke="${escapeXml(t.muted)}" stroke-width="2" stroke-linejoin="round"/>
    <line x1="25" y1="14" x2="51" y2="14" stroke="${escapeXml(t.ink)}" stroke-width="3.5" stroke-linecap="round"/>
    ${xmlComment('Crimson redline double markup rule')}
    <line x1="-42" y1="43" x2="42" y2="43" stroke="${escapeXml(t.crimson)}" stroke-width="4.5" stroke-linecap="round"/>
    <line x1="-30" y1="51" x2="30" y2="51" stroke="${escapeXml(t.crimson)}" stroke-width="2" stroke-linecap="round" opacity="0.75"/>
  </g>

  ${xmlComment('Crew Universe Didot C✦ Eyebrow')}
  <text x="234" y="50" font-family="${fontSerif}" font-size="15" font-weight="700" letter-spacing="2.8" fill="${escapeXml(t.brass)}">${escapeXml('CREW✦ SHIP & RUN · C✦ UNIVERSE')}</text>

  ${xmlComment('Primary Didot Wordmark')}
  <text x="232" y="114" font-family="${fontSerif}" font-size="66" font-weight="700" letter-spacing="1.2" fill="${escapeXml(t.ink)}">Red<tspan fill="${escapeXml(t.crimson)}">Line</tspan></text>
  ${xmlComment('Editorial redline double-underline beneath wordmark')}
  <line x1="234" y1="126" x2="508" y2="126" stroke="${escapeXml(t.crimson)}" stroke-width="3.5" stroke-linecap="round"/>
  <line x1="234" y1="133" x2="458" y2="133" stroke="${escapeXml(t.brass)}" stroke-width="1.5" stroke-linecap="round" opacity="0.85"/>

  ${xmlComment('Section mark § seal accent on right')}
  <g transform="translate(672, 92)">
    <circle cx="0" cy="0" r="36" fill="${escapeXml(t.crimsonSoft)}" stroke="${escapeXml(t.crimson)}" stroke-width="2"/>
    <circle cx="0" cy="0" r="29" fill="none" stroke="${escapeXml(t.brass)}" stroke-width="1.2" stroke-dasharray="3 3"/>
    <text x="0" y="12" text-anchor="middle" font-family="${fontSerif}" font-size="36" font-weight="700" fill="${escapeXml(t.crimson)}">§</text>
  </g>

  ${xmlComment('Alter-Ego & 3 Gates Subtitle')}
  <text x="234" y="160" font-family="${fontSerif}" font-size="18" font-weight="600" letter-spacing="1.1" fill="${escapeXml(t.ink)}">${escapeXml('JURIS JULES · JULIAN ↔ JULIA')}</text>
  <text x="234" y="186" font-family="${fontSans}" font-size="13" font-weight="600" letter-spacing="1.4" fill="${escapeXml(t.muted)}">${escapeXml('POLICY-MATCHES-CODE · LICENSE-CLEAN · REGULATORY-READY')}</text>
</svg>
`;
}

function svgEmblem(themeKey, persona) {
  const t = THEMES[themeKey];
  const isJulia = persona === 'julia';
  const accent = isJulia ? t.brass : t.crimson;
  const altAccent = isJulia ? t.crimson : t.brass;
  const label = isJulia ? 'JULIA' : 'JULIAN';
  const radius = isJulia ? 52 : 38;
  const titleText = escapeXml(`RedLine ${label} Emblem (${t.name})`);
  const fontSerif = escapeXml(FONT_SERIF);
  const fontSans = escapeXml(FONT_SANS);
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256" role="img" aria-label="${titleText}">
  <title>${titleText}</title>
  <rect x="10" y="10" width="236" height="236" rx="${radius}" fill="${escapeXml(t.bg)}" stroke="${escapeXml(accent)}" stroke-width="6"/>
  <rect x="22" y="22" width="212" height="212" rx="${radius - 10}" fill="${escapeXml(t.bgPanel)}" stroke="${escapeXml(t.border)}" stroke-width="2"/>
  <g stroke="${escapeXml(t.rule)}" stroke-width="1.2" opacity="0.85">
    <line x1="38" y1="68" x2="218" y2="68"/>
    <line x1="38" y1="104" x2="218" y2="104"/>
    <line x1="38" y1="140" x2="218" y2="140"/>
    <line x1="38" y1="176" x2="218" y2="176"/>
  </g>
  <line x1="56" y1="34" x2="56" y2="222" stroke="${escapeXml(t.margin)}" stroke-width="1.6" opacity="0.5"/>
  <line x1="62" y1="34" x2="62" y2="222" stroke="${escapeXml(t.margin)}" stroke-width="1" opacity="0.35"/>

  ${xmlComment('Crew ✦ Spark Crown')}
  <path d="M128,36 L134,52 L150,58 L134,64 L128,80 L122,64 L106,58 L122,52 Z" fill="${escapeXml(t.crimson)}"/>
  <circle cx="128" cy="58" r="3.8" fill="${escapeXml(t.brassLight)}"/>

  ${xmlComment('Scales + Monogram')}
  <g transform="translate(128, 128)">
    <line x1="0" y1="-34" x2="0" y2="28" stroke="${escapeXml(t.ink)}" stroke-width="5.5" stroke-linecap="round"/>
    <line x1="-30" y1="28" x2="30" y2="28" stroke="${escapeXml(t.ink)}" stroke-width="5.5" stroke-linecap="round"/>
    <line x1="-54" y1="-22" x2="54" y2="-22" stroke="${escapeXml(altAccent)}" stroke-width="5" stroke-linecap="round"/>
    <path d="M-54,-22 L-68,6 L-40,6 Z" fill="none" stroke="${escapeXml(t.muted)}" stroke-width="2.6" stroke-linejoin="round"/>
    <line x1="-72" y1="6" x2="-36" y2="6" stroke="${escapeXml(t.ink)}" stroke-width="4.5" stroke-linecap="round"/>
    <path d="M54,-22 L40,6 L68,6 Z" fill="none" stroke="${escapeXml(t.muted)}" stroke-width="2.6" stroke-linejoin="round"/>
    <line x1="36" y1="6" x2="72" y2="6" stroke="${escapeXml(t.ink)}" stroke-width="4.5" stroke-linecap="round"/>
    ${
      isJulia
        ? `<polyline points="-22,6 -4,24 34,-18" fill="none" stroke="${escapeXml(t.crimson)}" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/>`
        : `<line x1="-26" y1="-10" x2="26" y2="18" stroke="${escapeXml(t.crimson)}" stroke-width="5" stroke-linecap="round"/>`
    }
    <line x1="-56" y1="42" x2="56" y2="42" stroke="${escapeXml(t.crimson)}" stroke-width="5.5" stroke-linecap="round"/>
  </g>

  <text x="128" y="206" text-anchor="middle" font-family="${fontSerif}" font-size="22" font-weight="700" letter-spacing="3" fill="${escapeXml(t.ink)}">${escapeXml(label)}</text>
  <text x="128" y="224" text-anchor="middle" font-family="${fontSans}" font-size="10.5" font-weight="700" letter-spacing="2" fill="${escapeXml(t.brass)}">${escapeXml('JURIS JULES · C✦')}</text>
</svg>
`;
}

function svgBadge(themeKey, persona) {
  const t = THEMES[themeKey];
  const isJulia = persona === 'julia';
  const personaTag = isJulia ? 'JULIA' : 'JULIAN';
  const accent = isJulia ? t.brass : t.crimson;
  const titleText = escapeXml(`RedLine ${personaTag} Badge (${t.name})`);
  const fontSerif = escapeXml(FONT_SERIF);
  const fontSans = escapeXml(FONT_SANS);
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 360 96" width="360" height="96" role="img" aria-label="${titleText}">
  <title>${titleText}</title>
  <rect x="4" y="4" width="352" height="88" rx="16" fill="${escapeXml(t.bg)}" stroke="${escapeXml(accent)}" stroke-width="3"/>
  <rect x="10" y="10" width="340" height="76" rx="12" fill="${escapeXml(t.bgPanel)}" stroke="${escapeXml(t.border)}" stroke-width="1.2"/>
  <line x1="94" y1="16" x2="94" y2="80" stroke="${escapeXml(t.margin)}" stroke-width="1.5" opacity="0.5"/>
  <line x1="99" y1="16" x2="99" y2="80" stroke="${escapeXml(t.margin)}" stroke-width="1" opacity="0.35"/>

  <g transform="translate(50, 48)">
    <circle cx="0" cy="0" r="30" fill="${escapeXml(t.crimsonDeep)}" stroke="${escapeXml(t.brassLight)}" stroke-width="2.4"/>
    <path d="M0,-22 L3.5,-12 L13.5,-8.5 L3.5,-5 L0,5 L-3.5,-5 L-13.5,-8.5 L-3.5,-12 Z" fill="${escapeXml(t.brassLight)}"/>
    <text x="0" y="19" text-anchor="middle" font-family="${fontSerif}" font-size="22" font-weight="700" fill="#FDFBF3">§</text>
  </g>

  <text x="114" y="41" font-family="${fontSerif}" font-size="27" font-weight="700" fill="${escapeXml(t.ink)}">Red<tspan fill="${escapeXml(t.crimson)}">Line</tspan> <tspan font-size="14" fill="${escapeXml(t.brass)}">${escapeXml(`· ${personaTag}`)}</tspan></text>
  <line x1="114" y1="49" x2="328" y2="49" stroke="${escapeXml(t.crimson)}" stroke-width="2" stroke-linecap="round"/>
  <text x="114" y="69" font-family="${fontSans}" font-size="11" font-weight="700" letter-spacing="1.2" fill="${escapeXml(t.muted)}">${escapeXml('PRE-FLIGHT · C✦ SHIP & RUN')}</text>
</svg>
`;
}

function svgSeal(themeKey, persona) {
  const t = THEMES[themeKey];
  const isJulia = persona === 'julia';
  const personaTag = isJulia ? 'JULIA' : 'JULIAN';
  const titleText = escapeXml(`RedLine ${personaTag} Seal (${t.name})`);
  const fontSerif = escapeXml(FONT_SERIF);
  const fontSans = escapeXml(FONT_SANS);
  const teeth = 24;
  const pts = [];
  for (let i = 0; i < teeth * 2; i++) {
    const ang = (i * Math.PI) / teeth;
    const rad = i % 2 === 0 ? 116 : 106;
    pts.push(`${(128 + Math.cos(ang) * rad).toFixed(1)},${(128 + Math.sin(ang) * rad).toFixed(1)}`);
  }
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256" role="img" aria-label="${titleText}">
  <title>${titleText}</title>
  <polygon points="${pts.join(' ')}" fill="${escapeXml(t.brass)}" stroke="${escapeXml(t.crimsonDeep)}" stroke-width="2.5"/>
  <circle cx="128" cy="128" r="98" fill="${escapeXml(t.crimsonDeep)}" stroke="${escapeXml(t.brassLight)}" stroke-width="3"/>
  <circle cx="128" cy="128" r="84" fill="${escapeXml(t.bg)}" stroke="${escapeXml(t.brass)}" stroke-width="2" stroke-dasharray="4 3"/>

  ${xmlComment("Crew ✦ Spark at 12 o'clock")}
  <path d="M128,46 L133,59 L146,64 L133,69 L128,82 L123,69 L110,64 L123,59 Z" fill="${escapeXml(t.crimson)}"/>
  <circle cx="128" cy="64" r="3" fill="${escapeXml(t.brassLight)}"/>

  ${xmlComment('Center Scales & Section Mark')}
  <g transform="translate(128, 128)">
    <line x1="0" y1="-26" x2="0" y2="22" stroke="${escapeXml(t.ink)}" stroke-width="4.5" stroke-linecap="round"/>
    <line x1="-24" y1="22" x2="24" y2="22" stroke="${escapeXml(t.ink)}" stroke-width="4.5" stroke-linecap="round"/>
    <line x1="-44" y1="-16" x2="44" y2="-16" stroke="${escapeXml(t.brass)}" stroke-width="4.2" stroke-linecap="round"/>
    <path d="M-44,-16 L-55,6 L-33,6 Z" fill="none" stroke="${escapeXml(t.muted)}" stroke-width="2.2"/>
    <line x1="-58" y1="6" x2="-30" y2="6" stroke="${escapeXml(t.ink)}" stroke-width="3.8" stroke-linecap="round"/>
    <path d="M44,-16 L33,6 L55,6 Z" fill="none" stroke="${escapeXml(t.muted)}" stroke-width="2.2"/>
    <line x1="30" y1="6" x2="58" y2="6" stroke="${escapeXml(t.ink)}" stroke-width="3.8" stroke-linecap="round"/>
    ${
      isJulia
        ? `<polyline points="-18,2 -2,18 28,-14" fill="none" stroke="${escapeXml(t.crimson)}" stroke-width="4.8" stroke-linecap="round" stroke-linejoin="round"/>`
        : `<line x1="-24" y1="-6" x2="24" y2="14" stroke="${escapeXml(t.crimson)}" stroke-width="4.5" stroke-linecap="round"/>`
    }
    <line x1="-44" y1="34" x2="44" y2="34" stroke="${escapeXml(t.crimson)}" stroke-width="4.5" stroke-linecap="round"/>
  </g>

  <text x="128" y="184" text-anchor="middle" font-family="${fontSerif}" font-size="16" font-weight="700" letter-spacing="2.4" fill="${escapeXml(t.ink)}">${escapeXml(`REDLINE · ${personaTag}`)}</text>
  <text x="128" y="201" text-anchor="middle" font-family="${fontSans}" font-size="9.5" font-weight="700" letter-spacing="1.6" fill="${escapeXml(t.brass)}">${escapeXml('PRE-FLIGHT · C✦')}</text>
</svg>
`;
}

// --- PNG Renderers ---

function renderLogoPng(themeKey) {
  const t = THEMES[themeKey];
  const c = new Canvas(760, 220, t.bg);
  c.fillRoundedRect(6, 6, 748, 208, 18, t.bgPanel, 255);
  c.strokeRoundedRect(6, 6, 748, 208, 18, 2.5, t.border, 255);

  for (const ry of [54, 90, 126, 162, 194]) {
    c.drawSegment(26, ry, 734, ry, 1.2, t.rule, 200);
  }
  c.drawSegment(204, 20, 204, 200, 1.8, t.margin, 145);
  c.drawSegment(210, 20, 210, 200, 1.2, t.margin, 100);

  drawRedlineCrest(c, 106, 110, 164, t, 'julian', 'emblem');

  drawText(c, 'CREW SHIP RUN', 236, 36, 9, 12, 2.0, t.brass, 255, 0.35);
  drawText(c, 'RED', 234, 68, 36, 48, 6.2, t.ink, 255, 0.24);
  drawText(c, 'LINE', 376, 68, 36, 48, 6.2, t.crimson, 255, 0.24);
  c.drawSegment(234, 128, 556, 128, 4.0, t.crimson, 255);
  c.drawSegment(234, 136, 496, 136, 2.0, t.brass, 220);

  drawText(c, 'JURIS JULES', 236, 152, 12, 16, 2.6, t.ink, 255, 0.3);
  drawText(c, 'POLICY · LICENSE · REGULATORY', 236, 178, 8.5, 11, 1.7, t.muted, 245, 0.28);

  // Right seal badge accent
  c.fillCircle(676, 94, 34, t.crimsonSoft, 255);
  c.strokeCircle(676, 94, 34, 2.5, t.crimson, 255);
  c.fillFourPointStar(676, 94, 18, 0.24, t.crimson, 255);
  c.fillFourPointStar(676, 94, 8, 0.24, t.brassLight, 255);

  return c.toPng();
}

function renderEmblemPng(themeKey, persona, size = 256) {
  const t = THEMES[themeKey];
  const c = new Canvas(size, size, t.bg);
  drawRedlineCrest(c, size / 2, size / 2, size, t, persona, 'emblem');
  return c.toPng();
}

function renderBadgePng(themeKey, persona) {
  const t = THEMES[themeKey];
  const isJulia = persona === 'julia';
  const c = new Canvas(360, 96, t.bg);
  c.fillRoundedRect(4, 4, 352, 88, 16, t.bgPanel, 255);
  c.strokeRoundedRect(4, 4, 352, 88, 16, 3, isJulia ? t.brass : t.crimson, 255);
  c.drawSegment(94, 14, 94, 82, 1.6, t.margin, 135);
  c.drawSegment(99, 14, 99, 82, 1.1, t.margin, 95);

  drawRedlineCrest(c, 50, 48, 72, t, persona, 'seal');

  drawText(c, 'RED', 114, 22, 14, 20, 3.0, t.ink, 255, 0.24);
  drawText(c, 'LINE', 168, 22, 14, 20, 3.0, t.crimson, 255, 0.24);
  drawText(c, isJulia ? 'JULIA' : 'JULIAN', 248, 27, 9.5, 13, 2.1, t.brass, 255, 0.28);
  c.drawSegment(114, 50, 336, 50, 2.4, t.crimson, 255);
  drawText(c, '3 GATES · PRE-FLIGHT', 114, 62, 8, 11, 1.7, t.muted, 245, 0.28);

  return c.toPng();
}

function renderSealPng(themeKey, persona, size = 256) {
  const t = THEMES[themeKey];
  const c = new Canvas(size, size);
  drawRedlineCrest(c, size / 2, size / 2, size, t, persona, 'seal');
  return c.toPng();
}

function renderAppIconPng(size) {
  const t = THEMES.light;
  const c = new Canvas(size, size);
  const pad = size * 0.04;
  const box = size - pad * 2;
  c.fillRoundedRect(pad, pad, box, box, box * 0.22, t.bg, 255);
  drawRedlineCrest(c, size / 2, size / 2, size * 0.94, t, 'julian', 'emblem');
  return c.toPng();
}

function writeAsset(filePath, content) {
  atomicWriteFileSafe(filePath, content, {
    mode: 0o644,
    label: path.relative(ROOT, filePath) || filePath,
  });
}

export function buildAllSvgs() {
  const generated = [];
  const emit = (relPath, content) => {
    const full = path.join(ROOT, relPath);
    writeAsset(full, content);
    generated.push(relPath);
  };

  // Logos (Light & Dark)
  emit('assets/logo.svg', svgLogo('light'));
  emit('assets/logo-dark.svg', svgLogo('dark'));

  // Alter-Ego Emblems (Julian & Julia, Light & Dark)
  emit('assets/julian.svg', svgEmblem('light', 'julian'));
  emit('assets/julian-dark.svg', svgEmblem('dark', 'julian'));
  emit('assets/julia.svg', svgEmblem('light', 'julia'));
  emit('assets/julia-dark.svg', svgEmblem('dark', 'julia'));

  // Badges (Julian & Julia, Light & Dark)
  emit('assets/badge.svg', svgBadge('light', 'julian'));
  emit('assets/badge-dark.svg', svgBadge('dark', 'julian'));
  emit('assets/badge-julia.svg', svgBadge('light', 'julia'));
  emit('assets/badge-julia-dark.svg', svgBadge('dark', 'julia'));

  // Seals (Julian & Julia, Light & Dark)
  emit('assets/seal.svg', svgSeal('light', 'julian'));
  emit('assets/seal-dark.svg', svgSeal('dark', 'julian'));
  emit('assets/seal-julia.svg', svgSeal('light', 'julia'));
  emit('assets/seal-julia-dark.svg', svgSeal('dark', 'julia'));

  return generated;
}

export function buildAllAssets() {
  const generated = [...buildAllSvgs()];
  const emit = (relPath, bufOrStr) => {
    const full = path.join(ROOT, relPath);
    writeAsset(full, bufOrStr);
    generated.push(relPath);
  };

  // Raster Logos (Light & Dark)
  emit('assets/logo.png', renderLogoPng('light'));
  emit('assets/logo-dark.png', renderLogoPng('dark'));

  // Raster Alter-Ego Emblems (Julian & Julia, Light & Dark)
  emit('assets/julian.png', renderEmblemPng('light', 'julian', 256));
  emit('assets/julian-dark.png', renderEmblemPng('dark', 'julian', 256));
  emit('assets/julia.png', renderEmblemPng('light', 'julia', 256));
  emit('assets/julia-dark.png', renderEmblemPng('dark', 'julia', 256));

  // Raster Badges (Julian & Julia, Light & Dark)
  emit('assets/badge.png', renderBadgePng('light', 'julian'));
  emit('assets/badge-dark.png', renderBadgePng('dark', 'julian'));
  emit('assets/badge-julia.png', renderBadgePng('light', 'julia'));
  emit('assets/badge-julia-dark.png', renderBadgePng('dark', 'julia'));

  // Raster Seals (Julian & Julia, Light & Dark)
  emit('assets/seal.png', renderSealPng('light', 'julian', 256));
  emit('assets/seal-dark.png', renderSealPng('dark', 'julian', 256));
  emit('assets/seal-julia.png', renderSealPng('light', 'julia', 256));
  emit('assets/seal-julia-dark.png', renderSealPng('dark', 'julia', 256));

  // Icons + Multi-Res ICO + macOS ICNS
  const png16 = renderAppIconPng(16);
  const png32 = renderAppIconPng(32);
  const png48 = renderAppIconPng(48);
  const png128 = renderAppIconPng(128);
  const png180 = renderAppIconPng(180);
  const png192 = renderAppIconPng(192);
  const png256 = renderAppIconPng(256);
  const png512 = renderAppIconPng(512);
  const png1024 = renderAppIconPng(1024);

  emit('assets/icons/favicon-16x16.png', png16);
  emit('assets/icons/favicon-32x32.png', png32);
  emit('assets/icons/favicon-48x48.png', png48);
  emit('assets/icons/apple-touch-icon.png', png180);
  emit('assets/icons/icon-192.png', png192);
  emit('assets/icons/icon-512.png', png512);
  emit('assets/icons/icon-1024.png', png1024);

  emit(
    'favicon.ico',
    encodeIco([
      { size: 16, png: png16 },
      { size: 32, png: png32 },
      { size: 48, png: png48 },
    ])
  );

  emit(
    'assets/icons/redline.icns',
    encodeIcns([
      { type: 'icp4', png: png16 },
      { type: 'icp5', png: png32 },
      { type: 'ic07', png: png128 },
      { type: 'ic08', png: png256 },
      { type: 'ic09', png: png512 },
      { type: 'ic10', png: png1024 },
    ])
  );

  return generated;
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const args = process.argv.slice(2);
  const svgOnly = args.includes('--svg-only');
  const unknownArgs = args.filter((a) => a !== '--svg-only');
  if (unknownArgs.length > 0) {
    process.stderr.write(
      `Unknown argument(s): ${unknownArgs.join(', ')}\nUsage: node scripts/build-assets.mjs [--svg-only]\n`
    );
    process.exit(2);
  }
  const files = svgOnly ? buildAllSvgs() : buildAllAssets();
  const kind = svgOnly ? 'SVG brand assets' : 'Dual Adaptive visual assets';
  process.stdout.write(`Generated ${files.length} RedLine ${kind}.\n`);
}
