// ==UserScript==
// @name         mes_encryption_lan
// @namespace    https://github.com/truongdoquocanh26122006-sys/facebook-message-encryption
// @version      0.1.5
// @description  Mã hóa và giấu tin nhắn Facebook Messenger, gõ #bí mật# để mã hóa
// @author       Qa
// @match        https://*.facebook.com/*
// @match        https://*.messenger.com/*
// @require      https://cdnjs.cloudflare.com/ajax/libs/tweetnacl/1.0.3/nacl.min.js
// @require      https://cdnjs.cloudflare.com/ajax/libs/js-sha256/0.11.0/sha256.min.js
// @grant        none
// @run-at       document-idle
// ==/UserScript==

(function () {
  "use strict";

  // phan crypto: pbkdf2 doi pin ra khoa + secretbox de ma hoa
  const SALT_LEN = 16, NONCE_LEN = 24, PBKDF2_ITER = 20000, ENC_MARKER = "ENC:", RAW_MARKER = "RAW:";
  const te = new TextEncoder(), td = new TextDecoder();
  const u8 = s => te.encode(s);

  function hmacArr(key, msg) { return sha256.hmac.create(key).update(msg).array(); }

  // doi pin + salt ra khoa 32 byte
  function pbkdf2(pass, salt, iter, dkLen) {
    const int1 = new Uint8Array(salt.length + 4);
    int1.set(salt, 0); int1[salt.length + 3] = 1;
    let u = hmacArr(pass, int1), t = u.slice();
    for (let i = 1; i < iter; i++) { u = hmacArr(pass, u); for (let j = 0; j < 32; j++) t[j] ^= u[j]; }
    return new Uint8Array(t.slice(0, dkLen));
  }

  const toB64 = b => { let s = ""; for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s); };
  const fromB64 = s => { const bin = atob(s), o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; };

  // ma hoa, tra ve ENC: + base64(salt|nonce|box)
  function encrypt(plaintext, pin) {
    const salt = nacl.randomBytes(SALT_LEN);
    const key = pbkdf2(u8(pin), salt, PBKDF2_ITER, 32);
    const nonce = nacl.randomBytes(NONCE_LEN);
    const box = nacl.secretbox(u8(plaintext), nonce, key);
    const out = new Uint8Array(SALT_LEN + NONCE_LEN + box.length);
    out.set(salt, 0); out.set(nonce, SALT_LEN); out.set(box, SALT_LEN + NONCE_LEN);
    return ENC_MARKER + toB64(out);
  }

  // giai ma, sai pin hoac hong thi tra null
  function decrypt(payload, pin) {
    try {
      if (!payload.startsWith(ENC_MARKER)) return null;
      const d = fromB64(payload.slice(ENC_MARKER.length));
      if (d.length < SALT_LEN + NONCE_LEN + 1) return null;
      const salt = d.slice(0, SALT_LEN), nonce = d.slice(SALT_LEN, SALT_LEN + NONCE_LEN), box = d.slice(SALT_LEN + NONCE_LEN);
      const key = pbkdf2(u8(pin), salt, PBKDF2_ITER, 32);
      const m = nacl.secretbox.open(box, nonce, key);
      return m ? td.decode(m) : null;
    } catch { return null; }
  }

  // phan giau tin bang ky tu tag an (lay cach cua ban v4.6)
  const PADDING_START = "‌", PADDING_END = "\u{e0061}";
  const CHARS = [
    "\u{e0062}","\u{e0063}","\u{e0064}","\u{e0065}","\u{e0066}","\u{e0067}","\u{e0068}","\u{e0069}",
    "\u{e006a}","\u{e006b}","\u{e006c}","\u{e006d}","\u{e006e}","\u{e006f}","\u{e0070}","\u{e0071}",
    "\u{e0072}","\u{e0073}","\u{e0074}","\u{e0075}","\u{e0076}","\u{e0077}","\u{e0078}","\u{e0079}",
    "\u{e007a}","\u{e007f}"
  ];
  const CHARS_MAP = CHARS.reduce((c, v, i) => (c[v] = i, c), {});
  const lenCalc = (base, n) => { let L = 0, c = 1; while (c < n) { c *= base; L++; } return L; };
  const BASE = CHARS.length, LEN = lenCalc(BASE, 1114112);
  const charConvert = ch => { let cc = ch.codePointAt(0), a = []; while (cc > 0) { a.push(cc % BASE); cc = ~~(cc / BASE); } while (a.length < LEN) a.push(0); return a.reverse(); };

  // chuoi -> ky tu an
  const encode = s => PADDING_START + [...s].map(charConvert).map(a => a.reduce((x, d) => x + CHARS[d], "")).join("") + PADDING_END;
  const encodedPattern = new RegExp(`${PADDING_START}([${CHARS.join("")}]+?)${PADDING_END}`, "u");

  // ky tu an -> chuoi
  function decode(s) {
    const m = encodedPattern.exec(s); if (!m) return null;
    let cur = [], res = "";
    for (const c of [...m[1]]) {
      cur.push(CHARS_MAP[c]);
      if (cur.length >= LEN) {
        cur = cur.reverse(); let cc = 0, mul = 1;
        for (const d of cur) { cc += d * mul; mul *= BASE; }
        res += String.fromCodePoint(cc); cur = [];
      }
    }
    return res;
  }
  const hasEncoded = s => encodedPattern.test(s);
  // don tin thuong: bo moi ky tu an cua he nay (U+200C va khoi tag) truoc khi gui
  const STEGO_STRIP = /[\u200c\u{E0000}-\u{E007F}]/gu;
  const stripStego = s => s.replace(STEGO_STRIP, "");

  // trang thai + pin, luu trong phien
  const state = { enabled: true, pin: null };
  const outCache = new Map();
  const inCache  = new Map();
  try {
    state.pin = sessionStorage.getItem("fbenc_pin") || null;
    const e = sessionStorage.getItem("fbenc_enabled");
    if (e !== null) state.enabled = e === "1";
  } catch {}
  function setPin(p) { state.pin = p || null; outCache.clear(); inCache.clear(); try { p ? sessionStorage.setItem("fbenc_pin", p) : sessionStorage.removeItem("fbenc_pin"); } catch {} }
  function setEnabled(v) { state.enabled = v; try { sessionStorage.setItem("fbenc_enabled", v ? "1" : "0"); } catch {} }

  const SHOULD_ENCODE = / *#(.+?)# */;

  // luc gui: bat #...#, ma hoa roi giau (co cache cho do lag)
  function hideOutgoing(text) {
    if (!state.enabled) return text;
    try {
      const m = SHOULD_ENCODE.exec(text);
      if (text.length > 1 && m) {
        const secret = m[1];
        const ck = (state.pin || "") + "|" + secret;
        let enc = outCache.get(ck);
        if (enc === undefined) {
          const payload = state.pin ? encrypt(secret, state.pin) : RAW_MARKER + secret;
          enc = encode(payload);
          if (outCache.size > 200) outCache.clear();
          outCache.set(ck, enc);
        }
        return text.replace(SHOULD_ENCODE, " " + enc);
      }
    } catch (err) { console.log("[mes] loi ma hoa", err); }
    return stripStego(text);
  }

  // luc nhan: thay ky tu an bang "tin nhan an: ..."
  function revealIncoming(text) {
    if (!hasEncoded(text)) return text;
    try {
      const payload = decode(text);
      if (payload === null) return text;
      let body;
      if (payload.startsWith(ENC_MARKER)) {
        if (!state.pin) body = "[tin mã hóa, cần PIN]";
        else {
          const ck = state.pin + "|" + payload;
          body = inCache.get(ck);
          if (body === undefined) {
            const s = decrypt(payload, state.pin);
            body = (s === null) ? "[sai PIN]" : s;
            if (inCache.size > 200) inCache.clear();
            inCache.set(ck, body);
          }
        }
      } else if (payload.startsWith(RAW_MARKER)) {
        body = payload.slice(RAW_MARKER.length);
      } else {
        body = payload;
      }
      const visible = text.replace(encodedPattern, "");
      return visible + "\ntin nhắn ẩn: " + body;
    } catch (err) { console.log("[mes] loi giai ma", err); return text; }
  }

  // moc vao ham xu ly text cua facebook
  function patchModules() {
    window.requireLazy(
      ["MWUnvaultedText", "MAWSecureComposerText", "LexicalText"],
      (MWUnvaultedText, MAWSecureComposerText, LexicalText) => {
        if (LexicalText && LexicalText.$rootTextContent) {
          const orig = LexicalText.$rootTextContent;
          LexicalText.$rootTextContent = function () { return hideOutgoing(orig.apply(this, arguments)); };
        }
        if (MAWSecureComposerText && MAWSecureComposerText.getTextFromEditorState) {
          const orig = MAWSecureComposerText.getTextFromEditorState;
          MAWSecureComposerText.getTextFromEditorState = function () { return hideOutgoing(orig.apply(this, arguments)); };
        }
        if (MWUnvaultedText && MWUnvaultedText.useMWUnvaultedText) {
          const orig = MWUnvaultedText.useMWUnvaultedText;
          MWUnvaultedText.useMWUnvaultedText = function (isSecure, vaulted) { return revealIncoming(orig(isSecure, vaulted)); };
        }
        console.log("[mes] da hook xong");
      }
    );
  }

  // cho requireLazy co san roi moi hook
  function waitRequireLazy(tries) {
    if (window.requireLazy) { try { patchModules(); } catch (e) { console.log("[mes] loi patch", e); } return; }
    if (tries <= 0) { console.log("[mes] khong thay requireLazy"); return; }
    setTimeout(() => waitRequireLazy(tries - 1), 200);
  }
  waitRequireLazy(150);

  // khung nho de nhap pin, bat tat
  function buildUI() {
    if (document.getElementById("fbenc-panel")) return;
    const box = document.createElement("div");
    box.id = "fbenc-panel";
    box.style.cssText = "position:fixed;left:14px;bottom:14px;z-index:2147483647;background:#171a21;color:#e6e8ee;border:1px solid #2b303b;border-radius:10px;font:13px system-ui,sans-serif;box-shadow:0 6px 20px rgba(0,0,0,.4);overflow:hidden";
    box.innerHTML =
        '<div id="fbenc-head" style="display:flex;align-items:center;gap:8px;padding:9px 11px;cursor:pointer;user-select:none">'
      +   '<span>Khoa</span>'
      +   '<span id="fbenc-title" style="font-weight:600;flex:1;white-space:nowrap">mes_encryption_lan</span>'
      +   '<span id="fbenc-toggle" style="color:#9aa3b2;font-size:15px;line-height:1">▾</span>'
      + '</div>'
      + '<div id="fbenc-body" style="padding:0 12px 12px;width:230px">'
      +   '<label style="display:flex;gap:7px;align-items:center;margin-bottom:8px;cursor:pointer"><input id="fbenc-enabled" type="checkbox"> <span>Bật mã hóa/giải mã</span></label>'
      +   '<input id="fbenc-pin" type="password" placeholder="Nhập PIN chung" style="width:100%;box-sizing:border-box;background:#0f1218;border:1px solid #2b303b;border-radius:6px;color:#e6e8ee;padding:7px">'
      +   '<div id="fbenc-status" style="margin-top:7px;color:#9aa3b2;font-size:12px"></div>'
      +   '<div style="margin-top:7px;color:#9aa3b2;font-size:11.5px;line-height:1.4">Gõ tin với phần bí mật trong <b>#...#</b>. Để trống PIN = chỉ giấu, không mã hóa.</div>'
      + '</div>';
    document.body.appendChild(box);

    const head = box.querySelector("#fbenc-head");
    const title = box.querySelector("#fbenc-title");
    const bodyEl = box.querySelector("#fbenc-body");
    const toggle = box.querySelector("#fbenc-toggle");
    const chk = box.querySelector("#fbenc-enabled");
    const pin = box.querySelector("#fbenc-pin");
    const status = box.querySelector("#fbenc-status");

    // thu gon / mo lai
    let collapsed = false;
    try { collapsed = sessionStorage.getItem("fbenc_collapsed") === "1"; } catch {}
    function applyCollapsed() {
      bodyEl.style.display = collapsed ? "none" : "block";
      title.style.display = collapsed ? "none" : "block";
      toggle.textContent = collapsed ? "▸" : "▾";
    }
    applyCollapsed();
    head.addEventListener("click", () => {
      collapsed = !collapsed;
      try { sessionStorage.setItem("fbenc_collapsed", collapsed ? "1" : "0"); } catch {}
      applyCollapsed();
    });
    bodyEl.addEventListener("click", e => e.stopPropagation());

    chk.checked = state.enabled;
    pin.value = state.pin || "";
    const refresh = () => { status.textContent = (state.enabled ? "Đang bật" : "Đang tắt") + " · PIN: " + (state.pin ? "đã đặt" : "trống (chỉ giấu)"); };
    refresh();
    chk.addEventListener("change", () => { setEnabled(chk.checked); refresh(); });
    pin.addEventListener("input", () => { setPin(pin.value.trim()); refresh(); });
  }
  if (document.body) buildUI();
  else document.addEventListener("DOMContentLoaded", buildUI);
})();
