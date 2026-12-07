'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { pathToFileURL } = require('node:url');
const { spawnSync } = require('node:child_process');

const REPO_ROOT = path.resolve(__dirname, '..');
const ASSETS_DIR = path.join(REPO_ROOT, 'assets');

const XML_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.:-]*$/;
const VALID_ENTITY_RE = /^&(?:amp|lt|gt|quot|apos|#[0-9]+|#x[0-9a-fA-F]+);/;

function assertValidXmlReferences(text, context) {
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '&') {
      const rest = text.slice(i);
      const m = VALID_ENTITY_RE.exec(rest);
      if (!m) {
        throw new Error(`Invalid or unescaped "&" in ${context}: ${rest.slice(0, 24)}`);
      }
      i += m[0].length - 1;
    }
  }
}

// Strict pure-JS XML 1.0 tokenizer and structural validator (zero external deps).
function validateStrictXml(xml, label = 'xml') {
  if (typeof xml !== 'string' || xml.length === 0) {
    throw new Error(`${label}: empty XML input`);
  }

  let i = 0;
  const len = xml.length;
  const stack = [];
  let rootCount = 0;
  let rootName = null;
  let seenRootClose = false;
  const comments = [];

  if (xml.startsWith('\uFEFF')) {
    i = 1;
  }

  if (xml.startsWith('<?xml', i)) {
    const endDecl = xml.indexOf('?>', i + 5);
    if (endDecl === -1) {
      throw new Error(`${label}: unterminated XML declaration`);
    }
    i = endDecl + 2;
  }

  while (i < len) {
    if (xml[i] === '<') {
      // Comment: <!-- ... -->
      if (xml.startsWith('<!--', i)) {
        const endComment = xml.indexOf('-->', i + 4);
        if (endComment === -1) {
          throw new Error(`${label}: unterminated XML comment`);
        }
        const body = xml.slice(i + 4, endComment);
        if (body.includes('--')) {
          throw new Error(`${label}: invalid "--" sequence inside XML comment: ${body}`);
        }
        if (body.endsWith('-')) {
          throw new Error(`${label}: XML comment cannot end with "-": ${body}`);
        }
        comments.push(body);
        i = endComment + 3;
        continue;
      }

      // Processing instruction: <?...?>
      if (xml.startsWith('<?', i)) {
        const endPi = xml.indexOf('?>', i + 2);
        if (endPi === -1) {
          throw new Error(`${label}: unterminated processing instruction`);
        }
        i = endPi + 2;
        continue;
      }

      // Closing tag: </name>
      if (xml.startsWith('</', i)) {
        const endTag = xml.indexOf('>', i + 2);
        if (endTag === -1) {
          throw new Error(`${label}: unterminated closing tag`);
        }
        const closeName = xml.slice(i + 2, endTag).trim();
        if (!XML_NAME_RE.test(closeName)) {
          throw new Error(`${label}: invalid closing tag name "${closeName}"`);
        }
        if (stack.length === 0) {
          throw new Error(`${label}: unexpected closing tag </${closeName}>`);
        }
        const expected = stack.pop();
        if (expected !== closeName) {
          throw new Error(`${label}: mismatched closing tag </${closeName}>, expected </${expected}>`);
        }
        if (stack.length === 0) {
          seenRootClose = true;
        }
        i = endTag + 1;
        continue;
      }

      // Opening or self-closing tag
      if (seenRootClose) {
        throw new Error(`${label}: content after root element closed`);
      }

      i += 1; // skip '<'
      const nameStart = i;
      while (i < len && !/[\s/>]/.test(xml[i])) {
        i += 1;
      }
      const tagName = xml.slice(nameStart, i);
      if (!XML_NAME_RE.test(tagName)) {
        throw new Error(`${label}: invalid opening tag name "${tagName}"`);
      }

      const seenAttrs = new Set();
      let selfClosing = false;

      while (i < len) {
        while (i < len && /\s/.test(xml[i])) i += 1;
        if (i >= len) {
          throw new Error(`${label}: unterminated opening tag <${tagName}>`);
        }
        if (xml.startsWith('/>', i)) {
          selfClosing = true;
          i += 2;
          break;
        }
        if (xml[i] === '>') {
          i += 1;
          break;
        }

        // Parse attribute name
        const attrStart = i;
        while (i < len && !/[\s=/>]/.test(xml[i])) i += 1;
        const attrName = xml.slice(attrStart, i);
        if (!XML_NAME_RE.test(attrName)) {
          throw new Error(`${label}: invalid attribute name "${attrName}" on <${tagName}>`);
        }
        if (seenAttrs.has(attrName)) {
          throw new Error(`${label}: duplicate attribute "${attrName}" on <${tagName}>`);
        }
        seenAttrs.add(attrName);

        while (i < len && /\s/.test(xml[i])) i += 1;
        if (xml[i] !== '=') {
          throw new Error(`${label}: expected "=" after attribute "${attrName}" on <${tagName}>`);
        }
        i += 1;
        while (i < len && /\s/.test(xml[i])) i += 1;

        const quote = xml[i];
        if (quote !== '"' && quote !== "'") {
          throw new Error(`${label}: attribute "${attrName}" on <${tagName}> must be quoted`);
        }
        i += 1;
        const valStart = i;
        while (i < len && xml[i] !== quote) {
          if (xml[i] === '<') {
            throw new Error(`${label}: unescaped "<" inside attribute "${attrName}" on <${tagName}>`);
          }
          i += 1;
        }
        if (i >= len) {
          throw new Error(`${label}: unterminated attribute value for "${attrName}" on <${tagName}>`);
        }
        const attrVal = xml.slice(valStart, i);
        assertValidXmlReferences(attrVal, `${label} attribute ${tagName}@${attrName}`);
        i += 1; // skip closing quote
      }

      if (stack.length === 0) {
        rootCount += 1;
        rootName = tagName;
        if (rootCount > 1) {
          throw new Error(`${label}: multiple root elements found`);
        }
      }
      if (!selfClosing) {
        stack.push(tagName);
      } else if (stack.length === 0) {
        seenRootClose = true;
      }
      continue;
    }

    // Text node
    const nextLt = xml.indexOf('<', i);
    const textEnd = nextLt === -1 ? len : nextLt;
    const text = xml.slice(i, textEnd);
    if (stack.length === 0) {
      if (text.trim().length > 0) {
        throw new Error(`${label}: unexpected non-whitespace text outside root element: ${text.trim()}`);
      }
    } else {
      if (text.includes(']]>')) {
        throw new Error(`${label}: invalid "]]>" sequence in text node`);
      }
      assertValidXmlReferences(text, `${label} text inside <${stack[stack.length - 1]}>`);
    }
    i = textEnd;
  }

  if (stack.length > 0) {
    throw new Error(`${label}: unclosed XML tag(s): ${stack.join(', ')}`);
  }
  if (rootCount !== 1) {
    throw new Error(`${label}: expected exactly 1 root element, found ${rootCount}`);
  }

  return { rootName, comments };
}

test('pure-JS strict XML validator catches malformed XML constructs', () => {
  assert.throws(
    () => validateStrictXml('<svg><text>A & B</text></svg>', 'unescaped-amp'),
    /unescaped "&"/i
  );
  assert.throws(
    () => validateStrictXml('<svg aria-label="A & B"/>', 'attr-amp'),
    /unescaped "&"/i
  );
  assert.throws(
    () => validateStrictXml('<svg aria-label="a < b"/>', 'attr-lt'),
    /unescaped "<"/i
  );
  assert.throws(
    () => validateStrictXml('<svg><!-- bad -- comment --></svg>', 'bad-comment-double-dash'),
    /invalid "--"/i
  );
  assert.throws(
    () => validateStrictXml('<svg><!-- bad trailing dash---></svg>', 'bad-comment-trailing-dash'),
    /cannot end with "-"/i
  );
  assert.throws(
    () => validateStrictXml('<svg><g></svg>', 'mismatched-tag'),
    /mismatched closing tag/i
  );
  assert.throws(
    () => validateStrictXml('<svg><g></g>', 'unclosed-tag'),
    /unclosed XML tag/i
  );
  assert.throws(
    () => validateStrictXml('<svg width="10" width="20"/>', 'dup-attr'),
    /duplicate attribute/i
  );
});

test('every assets/*.svg is well-formed XML with clean comments and Windows/Linux font fallbacks', () => {
  const svgFiles = fs
    .readdirSync(ASSETS_DIR)
    .filter((f) => f.endsWith('.svg'))
    .sort();

  assert.equal(svgFiles.length, 19, `expected 19 SVG assets in assets/, found ${svgFiles.length}`);

  for (const file of svgFiles) {
    const absPath = path.join(ASSETS_DIR, file);
    const content = fs.readFileSync(absPath, 'utf8');

    const { rootName, comments } = validateStrictXml(content, file);
    assert.equal(rootName, 'svg', `${file}: root element must be <svg>`);
    assert.ok(content.includes('xmlns="http://www.w3.org/2000/svg"'), `${file}: missing SVG xmlns`);

    for (const commentBody of comments) {
      assert.equal(
        commentBody.includes('&'),
        false,
        `${file}: XML comment should not contain raw "&": ${commentBody}`
      );
      assert.equal(
        commentBody.includes('--'),
        false,
        `${file}: XML comment must not contain "--": ${commentBody}`
      );
    }

    // Verify Windows & Linux cross-platform font fallbacks on vector text-bearing SVGs
    if (content.includes('<text')) {
      assert.ok(content.includes('Segoe UI'), `${file}: missing Windows font fallback (Segoe UI)`);
      assert.ok(
        content.includes('Liberation Sans') && content.includes('DejaVu Sans'),
        `${file}: missing Linux sans-serif fallbacks (Liberation Sans / DejaVu Sans)`
      );
      assert.ok(
        content.includes('Liberation Serif') && content.includes('DejaVu Serif'),
        `${file}: missing Linux serif fallbacks (Liberation Serif / DejaVu Serif)`
      );
    }

    // Every brand SVG must embed a scaled hero portrait or canonical seal PNG (no clip-art icons)
    const imgMatch = content.match(/<image\s+href="data:image\/png;base64,([A-Za-z0-9+/=]+)"/);
    assert.ok(imgMatch, `${file}: must embed a portrait/seal PNG via <image href="data:image/png;base64,...">`);
    const decoded = Buffer.from(imgMatch[1], 'base64');
    assert.equal(
      decoded.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])),
      true,
      `${file}: embedded data URI must decode to a valid PNG image`
    );
  }

  // Opportunistic cross-check with xmllint when available on PATH
  const absPaths = svgFiles.map((f) => path.join(ASSETS_DIR, f));
  const xmllintCheck = spawnSync('xmllint', ['--noout', ...absPaths], {
    encoding: 'utf8',
    shell: false,
    timeout: 10000,
  });
  if (!xmllintCheck.error || xmllintCheck.error.code !== 'ENOENT') {
    assert.equal(
      xmllintCheck.status,
      0,
      `xmllint failed on assets/*.svg: ${xmllintCheck.stderr || xmllintCheck.stdout}`
    );
  }

  // Opportunistic cross-check with Python xml.etree.ElementTree when available on PATH
  const pyScript = [
    'import sys, xml.etree.ElementTree as ET',
    'for p in sys.argv[1:]:',
    '    ET.parse(p)',
  ].join('\n');
  const pyCheck = spawnSync('python3', ['-c', pyScript, ...absPaths], {
    encoding: 'utf8',
    shell: false,
    timeout: 10000,
  });
  if (!pyCheck.error || pyCheck.error.code !== 'ENOENT') {
    assert.equal(
      pyCheck.status,
      0,
      `python3 xml.etree.ElementTree failed on assets/*.svg: ${pyCheck.stderr || pyCheck.stdout}`
    );
  }
});

test('scripts/build-assets.mjs exports escapeXml, xmlComment, font stacks, and buildAllSvgs', async () => {
  const buildAssetsUrl = pathToFileURL(path.join(REPO_ROOT, 'scripts', 'build-assets.mjs')).href;
  const mod = await import(buildAssetsUrl);

  assert.equal(typeof mod.escapeXml, 'function');
  assert.equal(typeof mod.xmlComment, 'function');
  assert.equal(typeof mod.buildAllSvgs, 'function');
  assert.equal(typeof mod.buildAllAssets, 'function');

  // escapeXml covers all 5 XML special characters
  assert.equal(
    mod.escapeXml(`A & B <tag attr="x" single='y'>`),
    'A &amp; B &lt;tag attr=&quot;x&quot; single=&apos;y&apos;&gt;'
  );

  // xmlComment replaces & with "and" and rejects "--" or trailing "-"
  assert.equal(mod.xmlComment('Alter-Ego & 3 Gates'), '<!-- Alter-Ego and 3 Gates -->');
  assert.throws(() => mod.xmlComment('bad -- comment'), /Invalid XML comment/i);
  assert.throws(() => mod.xmlComment('trailing dash-'), /Invalid XML comment/i);
  assert.throws(() => mod.xmlComment('trailing dash with space -  '), /Invalid XML comment/i);

  // Cross-platform font stacks include Windows & Linux fallbacks
  assert.ok(mod.FONT_SANS.includes('Segoe UI'));
  assert.ok(mod.FONT_SANS.includes('Liberation Sans'));
  assert.ok(mod.FONT_SANS.includes('DejaVu Sans'));
  assert.ok(mod.FONT_SERIF.includes('Liberation Serif'));
  assert.ok(mod.FONT_SERIF.includes('DejaVu Serif'));
  assert.ok(mod.FONT_MONO.includes('Consolas'));
  assert.ok(mod.FONT_MONO.includes('Liberation Mono'));
  assert.ok(mod.FONT_MONO.includes('DejaVu Sans Mono'));
});

function inspectPngMetadata(buf, label) {
  assert.equal(
    buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])),
    true,
    `${label}: invalid PNG signature`
  );
  let offset = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = -1;
  const idatChunks = [];
  while (offset + 8 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    const data = buf.subarray(dataStart, dataEnd);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
    } else if (type === 'IDAT') {
      idatChunks.push(data);
    } else if (type === 'IEND') {
      break;
    }
    offset = dataEnd + 4;
  }
  assert.equal(bitDepth, 8, `${label}: expected 8-bit PNG`);
  assert.equal(colorType, 6, `${label}: expected RGBA (colorType=6) PNG`);
  const raw = zlib.inflateSync(Buffer.concat(idatChunks));
  // First pixel (0, 0) in scanline 0: filter byte at 0, RGBA at 1..4 (Sub/Up/Avg/Paeth with 0 neighbors all decode pixel 0 directly)
  const cornerAlpha = raw[4];
  return { width, height, cornerAlpha };
}

test('canonical 512x512 serrated tax-stamp verification seals enforce PNG/SVG parity, transparency, and light-identity polarity', () => {
  const sealNames = [
    'seal',
    'seal-light',
    'seal-dark',
    'seal-julian',
    'seal-julian-light',
    'seal-julian-dark',
    'seal-julia',
    'seal-julia-light',
    'seal-julia-dark',
  ];

  const pngByName = new Map();
  for (const name of sealNames) {
    const pngPath = path.join(ASSETS_DIR, `${name}.png`);
    const svgPath = path.join(ASSETS_DIR, `${name}.svg`);
    assert.equal(fs.existsSync(pngPath), true, `Missing ${name}.png`);
    assert.equal(fs.existsSync(svgPath), true, `Missing ${name}.svg`);

    const pngBuf = fs.readFileSync(pngPath);
    const svgText = fs.readFileSync(svgPath, 'utf8');
    pngByName.set(name, pngBuf);

    // 512x512 RGBA with transparent outer canvas outside the serrated teeth
    const meta = inspectPngMetadata(pngBuf, `${name}.png`);
    assert.equal(meta.width, 512, `${name}.png must be 512px wide`);
    assert.equal(meta.height, 512, `${name}.png must be 512px tall`);
    assert.equal(meta.cornerAlpha, 0, `${name}.png must have transparent outer canvas (alpha=0 at 0,0)`);

    // Exact 512x512 viewBox + lossless paired PNG parity inside SVG
    assert.ok(
      svgText.includes('viewBox="0 0 512 512"') &&
        svgText.includes('width="512"') &&
        svgText.includes('height="512"'),
      `${name}.svg must declare viewBox="0 0 512 512" width="512" height="512"`
    );
    const imgMatch = svgText.match(
      /<image\s+href="data:image\/png;base64,([A-Za-z0-9+/=]+)"\s+x="0"\s+y="0"\s+width="512"\s+height="512"\s*\/>/
    );
    assert.ok(imgMatch, `${name}.svg must embed full 512x512 paired PNG`);
    const embeddedPng = Buffer.from(imgMatch[1], 'base64');
    assert.equal(
      embeddedPng.equals(pngBuf),
      true,
      `${name}.svg embedded PNG must match assets/${name}.png byte-for-byte`
    );
  }

  // Light-identity polarity & dual-variant contract
  assert.equal(pngByName.get('seal').equals(pngByName.get('seal-light')), true, 'seal.png must equal seal-light.png (LIGHT default)');
  assert.equal(pngByName.get('seal').equals(pngByName.get('seal-julian')), true, 'seal.png must equal seal-julian.png');
  assert.equal(pngByName.get('seal').equals(pngByName.get('seal-julian-light')), true, 'seal.png must equal seal-julian-light.png');
  assert.equal(pngByName.get('seal-dark').equals(pngByName.get('seal-julian-dark')), true, 'seal-dark.png must equal seal-julian-dark.png');
  assert.equal(pngByName.get('seal-julia').equals(pngByName.get('seal-julia-light')), true, 'seal-julia.png must equal seal-julia-light.png');

  assert.equal(pngByName.get('seal').equals(pngByName.get('seal-dark')), false, 'light and dark Julian seals must differ');
  assert.equal(pngByName.get('seal-julia').equals(pngByName.get('seal-julia-dark')), false, 'light and dark Julia seals must differ');
  assert.equal(pngByName.get('seal').equals(pngByName.get('seal-julia')), false, 'Julian and Julia seals must differ');
});
