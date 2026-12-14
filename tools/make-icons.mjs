// Build the app icons (pixel-terminal lock glyph) as PNG files.
// No dependencies: a tiny PNG encoder on top of node:zlib.
import { deflateSync } from "node:zlib";
import { writeFileSync, mkdirSync } from "node:fs";

const CRC = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const name = Buffer.from(type, "latin1");
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([name, data])), 0);
  return Buffer.concat([len, name, data, crc]);
}

function encodePng(width, height, rgba) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    raw[y * (stride + 1)] = 0;
    Buffer.from(rgba.buffer, rgba.byteOffset + y * stride, stride).copy(raw, y * (stride + 1) + 1);
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw, { level: 9 })),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

/* ---- shape helpers (normalized 0..1 coordinates) ---- */

const clamp01 = (v) => (v < 0 ? 0 : v > 1 ? 1 : v);

function sdRoundRect(x, y, cx, cy, hw, hh, r) {
  const qx = Math.abs(x - cx) - (hw - r);
  const qy = Math.abs(y - cy) - (hh - r);
  const ox = Math.max(qx, 0);
  const oy = Math.max(qy, 0);
  return Math.hypot(ox, oy) + Math.min(Math.max(qx, qy), 0) - r;
}

function sdCircle(x, y, cx, cy, r) {
  return Math.hypot(x - cx, y - cy) - r;
}

function sdRing(x, y, cx, cy, radius, thickness) {
  return Math.abs(Math.hypot(x - cx, y - cy) - radius) - thickness / 2;
}

const BG = [5, 6, 5, 255];
const GREEN = [0, 255, 102, 255];
const RED = [255, 30, 56, 255];

function paint(size, { maskable = false } = {}) {
  const rgba = new Uint8Array(size * size * 4);
  const edge = 1.6 / size;
  const zoom = maskable ? 0.82 : 1;
  const map = (v) => (v - 0.5) / zoom + 0.5;

  const cover = (d) => clamp01(0.5 - d / (2 * edge));

  for (let py = 0; py < size; py += 1) {
    for (let px = 0; px < size; px += 1) {
      let r = BG[0];
      let g = BG[1];
      let b = BG[2];
      let a = 255;
      const x = map((px + 0.5) / size);
      const y = map((py + 0.5) / size);

      const layers = [
        // outer frame
        [sdRoundRect(x, y, 0.5, 0.5, 0.455, 0.455, 0.075), GREEN, true],
        // lock shackle (upper half only)
        [Math.max(sdRing(x, y, 0.5, 0.545, 0.115, 0.04), y - 0.545), GREEN, false],
        // lock body
        [sdRoundRect(x, y, 0.5, 0.635, 0.175, 0.13, 0.04), GREEN, false],
        // keyhole
        [sdCircle(x, y, 0.5, 0.62, 0.034), RED, false],
        [sdRoundRect(x, y, 0.5, 0.668, 0.012, 0.035, 0.0), RED, false],
      ];

      for (const [d, color, stroke] of layers) {
        let c;
        if (stroke) {
          // the frame is a ring, not a filled block
          const inner = sdRoundRect(x, y, 0.5, 0.5, 0.4, 0.4, 0.05);
          c = Math.min(cover(d), clamp01(0.5 + inner / (2 * edge)));
        } else {
          c = cover(d);
        }
        if (c <= 0) continue;
        r = r * (1 - c) + color[0] * c;
        g = g * (1 - c) + color[1] * c;
        b = b * (1 - c) + color[2] * c;
      }

      const i = (py * size + px) * 4;
      rgba[i] = Math.round(r);
      rgba[i + 1] = Math.round(g);
      rgba[i + 2] = Math.round(b);
      rgba[i + 3] = a;
    }
  }
  return rgba;
}

mkdirSync("icons", { recursive: true });
const outputs = [
  ["icons/icon-192.png", 192, {}],
  ["icons/icon-512.png", 512, {}],
  ["icons/icon-maskable-512.png", 512, { maskable: true }],
  ["icons/apple-touch-icon.png", 180, {}],
];
for (const [file, size, opts] of outputs) {
  writeFileSync(file, encodePng(size, size, paint(size, opts)));
  console.log(`${file} ${size}x${size}`);
}
