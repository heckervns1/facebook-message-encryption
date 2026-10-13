// src/crypto.js
// Lõi mã hóa đối xứng: AES-GCM 256-bit, khóa dẫn xuất từ PIN bằng PBKDF2-SHA256.
// Payload: "ENC1:" + base64(salt[16] || iv[12] || ciphertext)

export const PBKDF2_ITERATIONS = 150000;
export const SALT_LEN = 16;      // byte
export const IV_LEN   = 12;      // byte, chuẩn cho AES-GCM
export const ENC_MARKER = "ENC1:"; // tiền tố + version

const te = new TextEncoder();
const td = new TextDecoder();

function bytesToB64(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}
function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveKey(pin, salt) {
  const base = await crypto.subtle.importKey(
    "raw", te.encode(pin), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encrypt(plaintext, pin) {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const iv   = crypto.getRandomValues(new Uint8Array(IV_LEN));
  const key  = await deriveKey(pin, salt);
  const ct   = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, te.encode(plaintext))
  );
  const out = new Uint8Array(SALT_LEN + IV_LEN + ct.length);
  out.set(salt, 0);
  out.set(iv, SALT_LEN);
  out.set(ct, SALT_LEN + IV_LEN);
  return ENC_MARKER + bytesToB64(out);
}

export async function decrypt(payload, pin) {
  try {
    if (typeof payload !== "string" || !payload.startsWith(ENC_MARKER)) return null;
    const data = b64ToBytes(payload.slice(ENC_MARKER.length));
    if (data.length < SALT_LEN + IV_LEN + 1) return null;
    const salt = data.slice(0, SALT_LEN);
    const iv   = data.slice(SALT_LEN, SALT_LEN + IV_LEN);
    const ct   = data.slice(SALT_LEN + IV_LEN);
    const key  = await deriveKey(pin, salt);
    const pt   = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
    return td.decode(pt);
  } catch {
    return null; // sai PIN hoặc ciphertext bị sửa thì GCM tự ném lỗi
  }
}

export function isEncrypted(s) {
  return typeof s === "string" && s.startsWith(ENC_MARKER);
}
