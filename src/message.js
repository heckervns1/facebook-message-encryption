// src/message.js
// Lớp ghép crypto + stego với quy ước #bí mật# trong tin.
// - hideInMessage:   lấy phần trong #...#, mã hóa (nếu có PIN) rồi giấu vào tin mồi.
// - revealFromMessage: phát hiện đoạn ẩn, giải mã (nếu cần), trả về display dạng
//   "<phần hiện> \n tin nhắn ẩn: <nội dung>"

import { encrypt, decrypt, isEncrypted } from "./crypto.js";
import { encode, decode, hasHidden, visibleText } from "./stego.js";

const RAW_MARKER = "RAW1:";                  // đánh dấu tin chỉ giấu, không mã hóa
export const SECRET_RE = /\s*#([\s\S]+?)#\s*/; // phần cần giấu nằm trong #...#

// text: cả câu người dùng gõ. pin: null = chỉ giấu, có pin = mã hóa rồi giấu.
export async function hideInMessage(text, pin) {
  const m = text.match(SECRET_RE);
  if (!m) return text; // không có gì để giấu, giữ nguyên
  const secret  = m[1];
  const payload = pin ? await encrypt(secret, pin) : RAW_MARKER + secret;
  return text.replace(SECRET_RE, " " + encode(payload));
}

// Dựng chuỗi hiển thị: phần hiện, xuống dòng, rồi "tin nhắn ẩn: ..."
function formatDisplay(text, body) {
  return visibleText(text) + "\ntin nhắn ẩn: " + body;
}

// Trả về object: { found, encrypted, locked, wrongPin, secret, display }
export async function revealFromMessage(text, pin) {
  if (!hasHidden(text)) return { found: false, display: text };
  const payload = decode(text);
  if (payload === null) return { found: false, display: text };

  if (isEncrypted(payload)) {
    if (!pin) {
      return { found: true, encrypted: true, locked: true, secret: null,
               display: formatDisplay(text, "[tin đã mã hóa, cần PIN]") };
    }
    const s = await decrypt(payload, pin);
    if (s === null) {
      return { found: true, encrypted: true, locked: true, wrongPin: true, secret: null,
               display: formatDisplay(text, "[sai PIN]") };
    }
    return { found: true, encrypted: true, locked: false, secret: s,
             display: formatDisplay(text, s) };
  }

  const s = payload.startsWith(RAW_MARKER) ? payload.slice(RAW_MARKER.length) : payload;
  return { found: true, encrypted: false, locked: false, secret: s,
           display: formatDisplay(text, s) };
}
