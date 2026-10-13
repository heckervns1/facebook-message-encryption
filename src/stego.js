// src/stego.js
// Lõi giấu tin bằng ký tự Unicode khối Tags (vô hình).
// Mỗi byte UTF-8 thành 2 ký tự tag (16 ký tự = 1 nibble hex),
// bọc giữa mốc đầu U+200C và mốc cuối U+E007F.

const START = 0x200C;   // ZWNJ
const END   = 0xE007F;  // cancel tag
const ALPHABET = Array.from({ length: 16 }, (_, i) => 0xE0041 + i);
const ALPHABET_MAP = Object.fromEntries(ALPHABET.map((cp, i) => [cp, i]));
const S = String.fromCodePoint(START);
const E = String.fromCodePoint(END);
const tagChar = n => String.fromCodePoint(ALPHABET[n]);

const te = new TextEncoder();
const td = new TextDecoder();

export function encode(str) {
  const bytes = te.encode(str);
  let out = S;
  for (const b of bytes) out += tagChar(b >> 4) + tagChar(b & 15);
  return out + E;
}

function extractPayload(s) {
  const si = s.indexOf(S); if (si < 0) return null;
  const ei = s.indexOf(E, si + 1); if (ei < 0) return null;
  return s.slice(si + 1, ei);
}

export function decode(s) {
  const p = extractPayload(s); if (p === null) return null;
  const cps = [...p].map(ch => ALPHABET_MAP[ch.codePointAt(0)]);
  if (cps.some(v => v === undefined) || cps.length % 2 !== 0) return null;
  const bytes = new Uint8Array(cps.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = (cps[2 * i] << 4) | cps[2 * i + 1];
  try { return td.decode(bytes); } catch { return null; }
}

export function hasHidden(s) {
  return extractPayload(s) !== null;
}

// Thay đoạn ẩn đầu tiên (gồm cả hai mốc) bằng chuỗi thay thế
export function replaceHidden(s, replacement) {
  const si = s.indexOf(S); if (si < 0) return s;
  const ei = s.indexOf(E, si + 1); if (ei < 0) return s;
  return s.slice(0, si) + replacement + s.slice(ei + 1);
}

// Phần người thường nhìn thấy (bỏ mọi ký tự ẩn)
export function visibleText(s) {
  return [...s].filter(ch => {
    const c = ch.codePointAt(0);
    return !(c === START || (c >= 0xE0000 && c <= 0xE007F));
  }).join("");
}
