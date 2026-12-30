/* Independent offline verifier for Virtax Twin case bundles (case-bundle-v1).
 *
 * Pure JavaScript, no dependencies, no network: works in the browser from
 * file:// (global `VirtaxVerify`) and in Node (`module.exports`). Mirrors
 * viewer/verify.py: TCJ canonical JSON (docs/ledger.md), pure-JS Ed25519
 * strict verification, Twin Merkle v1 root + RFC 6962 inclusion proofs,
 * ledger/checkpoint rules, and offline RFC 3161 anchor verification
 * (TimeStampResp DER parse, messageImprint == checkpoint_hash, manifest
 * cross-check, CMS SignedData RSA/ECDSA signature + certificate chain to a
 * pinned TSA root).
 *
 * Trust anchors are out-of-band and required: options.pubkey must be the
 * pinned Ed25519 key (64 hex) and options.tsa_root_pem / options.tsa_roots
 * must carry the pinned TSA root PEM(s). Nothing carried inside the bundle is
 * trusted as an anchor; a bundle whose embedded key differs from the pin is
 * invalid/pubkey_pin_mismatch, and embedded roots are only checked for
 * consistency with the caller-supplied pins (never used as a trust store).
 *
 * States: valid | invalid(reason) | incomplete(missing artifact) |
 *         unanchored(no anchor / anchor signature unverified) | unknown.
 */
(function (root) {
  'use strict';

  const SCHEMA = 'virtax-twin.case-bundle/v1';
  const SCHEMA_VERSION = 1;
  const MAX_SAFE_BIG = 9007199254740991n;
  const ZERO_HASH = '0'.repeat(64);

  // -------------------------------------------------------------------------
  // Bytes, hex, base64, UTF-8
  // -------------------------------------------------------------------------
  function utf8(s) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(s);
    const out = [];
    for (let i = 0; i < s.length; i++) {
      let cp = s.codePointAt(i);
      if (cp > 0xffff) i++;
      if (cp < 0x80) out.push(cp);
      else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 63));
      else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
      else out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
    }
    return Uint8Array.from(out);
  }
  function toHex(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
    return s;
  }
  function fromHex(hex) {
    if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new Error('invalid hex');
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }
  function concatBytes(list) {
    let len = 0;
    for (const b of list) len += b.length;
    const out = new Uint8Array(len);
    let off = 0;
    for (const b of list) { out.set(b, off); off += b.length; }
    return out;
  }
  function bytesEqual(a, b) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }
  function cmpBytes(a, b) {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) { if (a[i] !== b[i]) return a[i] - b[i]; }
    return a.length - b.length;
  }
  const B64CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function b64decode(text) {
    const clean = String(text).replace(/\s+/g, '');
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) throw new Error('invalid base64');
    const out = [];
    let buf = 0, bits = 0;
    for (let i = 0; i < clean.length; i++) {
      const ch = clean[i];
      if (ch === '=') break;
      const v = B64CHARS.indexOf(ch);
      if (v < 0) throw new Error('invalid base64');
      buf = (buf << 6) | v;
      bits += 6;
      if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 0xff); buf &= (1 << bits) - 1; }
    }
    return Uint8Array.from(out);
  }

  // -------------------------------------------------------------------------
  // SHA-256 (32-bit) and SHA-512 / SHA-384 (BigInt)
  // -------------------------------------------------------------------------
const K256 = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0xfc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x6ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];
const H256 = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
];
  function rotr32(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }
  function sha256(data) {
    if (typeof data === 'string') data = utf8(data);
    const len = data.length;
    const total = Math.ceil((len + 9) / 64) * 64;
    const padded = new Uint8Array(total);
    padded.set(data);
    padded[len] = 0x80;
    let bl = BigInt(len) * 8n;
    for (let i = 0; i < 8; i++) { padded[total - 1 - i] = Number(bl & 0xffn); bl >>= 8n; }
    const H = H256.slice();
    const w = new Uint32Array(64);
    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i++) {
        w[i] = ((padded[off + 4 * i] << 24) | (padded[off + 4 * i + 1] << 16) | (padded[off + 4 * i + 2] << 8) | padded[off + 4 * i + 3]) >>> 0;
      }
      for (let i = 16; i < 64; i++) {
        const s0 = (rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
        const s1 = (rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (let i = 0; i < 64; i++) {
        const S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
        const ch = ((e & f) ^ (~e & g)) >>> 0;
        const t1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
        const S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
        const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      out[4 * i] = (H[i] >>> 24) & 0xff; out[4 * i + 1] = (H[i] >>> 16) & 0xff;
      out[4 * i + 2] = (H[i] >>> 8) & 0xff; out[4 * i + 3] = H[i] & 0xff;
    }
    return out;
  }
const K512 = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn, 0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n, 0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n, 0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n, 0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0xfc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n, 0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n, 0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n, 0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x6ca6351e003826fn, 0x142929670a0e6e70n, 0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn, 0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn, 0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n, 0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n, 0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n, 0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n, 0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn, 0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn, 0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n, 0x6f067aa72176fban, 0xa637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn, 0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn, 0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n
];
const H512 = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n, 0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n
];
const H384 = [
  0xcbbb9d5dc1059ed8n, 0x629a292a367cd507n, 0x9159015a3070dd17n, 0x152fecd8f70e5939n, 0x67332667ffc00b31n, 0x8eb44a8768581511n, 0xdb0c2e0d64f98fa7n, 0x47b5481dbefa4fa4n
];
  const MASK64 = (1n << 64n) - 1n;
  function rotr64(x, n) { const b = BigInt(n); return ((x >> b) | (x << (64n - b))) & MASK64; }
  function sha512Generic(data, init, outLen) {
    if (typeof data === 'string') data = utf8(data);
    const len = data.length;
    const total = Math.ceil((len + 17) / 128) * 128;
    const padded = new Uint8Array(total);
    padded.set(data);
    padded[len] = 0x80;
    let bl = BigInt(len) * 8n;
    for (let i = 0; i < 16; i++) { padded[total - 1 - i] = Number(bl & 0xffn); bl >>= 8n; }
    const H = init.slice();
    const w = new Array(80);
    for (let off = 0; off < total; off += 128) {
      for (let i = 0; i < 16; i++) {
        let v = 0n;
        for (let j = 0; j < 8; j++) v = (v << 8n) | BigInt(padded[off + 8 * i + j]);
        w[i] = v;
      }
      for (let i = 16; i < 80; i++) {
        const s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7n);
        const s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6n);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
      }
      let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (let i = 0; i < 80; i++) {
        const S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        const ch = (e & f) ^ ((~e & MASK64) & g);
        const t1 = (h + S1 + ch + K512[i] + w[i]) & MASK64;
        const S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) & MASK64;
        h = g; g = f; f = e; e = (d + t1) & MASK64; d = c; c = b; b = a; a = (t1 + t2) & MASK64;
      }
      H[0] = (H[0] + a) & MASK64; H[1] = (H[1] + b) & MASK64; H[2] = (H[2] + c) & MASK64; H[3] = (H[3] + d) & MASK64;
      H[4] = (H[4] + e) & MASK64; H[5] = (H[5] + f) & MASK64; H[6] = (H[6] + g) & MASK64; H[7] = (H[7] + h) & MASK64;
    }
    const full = new Uint8Array(64);
    for (let i = 0; i < 8; i++) {
      let v = H[i];
      for (let j = 7; j >= 0; j--) { full[8 * i + j] = Number(v & 0xffn); v >>= 8n; }
    }
    return full.slice(0, outLen);
  }
  function sha512(data) { return sha512Generic(data, H512, 64); }
  function sha384(data) { return sha512Generic(data, H384, 48); }
  function sha1(data) {
    if (typeof data === 'string') data = utf8(data);
    const len = data.length;
    const total = Math.ceil((len + 9) / 64) * 64;
    const padded = new Uint8Array(total);
    padded.set(data); padded[len] = 0x80;
    let bl = BigInt(len) * 8n;
    for (let i = 0; i < 8; i++) { padded[total - 1 - i] = Number(bl & 0xffn); bl >>= 8n; }
    let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
    const w = new Uint32Array(80);
    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = ((padded[off + 4 * i] << 24) | (padded[off + 4 * i + 1] << 16) | (padded[off + 4 * i + 2] << 8) | padded[off + 4 * i + 3]) >>> 0;
      for (let i = 16; i < 80; i++) w[i] = rotr32((w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]) >>> 0, 31);
      let a = h0, b = h1, c = h2, d = h3, e = h4;
      for (let i = 0; i < 80; i++) {
        let f, k;
        if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
        else { f = b ^ c ^ d; k = 0xca62c1d6; }
        const t = (rotr32(a, 27) + f + e + k + w[i]) >>> 0;
        e = d; d = c; c = rotr32(b, 2); b = a; a = t;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
    }
    const out = new Uint8Array(20);
    [h0, h1, h2, h3, h4].forEach((v, i) => {
      out[4 * i] = (v >>> 24) & 0xff; out[4 * i + 1] = (v >>> 16) & 0xff; out[4 * i + 2] = (v >>> 8) & 0xff; out[4 * i + 3] = v & 0xff;
    });
    return out;
  }
  function sha256Hex(data) { return toHex(sha256(data)); }
  const HASH_FUNCS = { sha256: sha256, sha384: sha384, sha512: sha512, sha1: sha1 };

  // -------------------------------------------------------------------------
  // Twin Canonical JSON (TCJ v1)
  // -------------------------------------------------------------------------
  class CanonicalError extends Error {}
  function hasLoneSurrogate(s) {
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        const d = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
        if (d >= 0xdc00 && d <= 0xdfff) { i++; continue; }
        return true;
      }
      if (c >= 0xdc00 && c <= 0xdfff) return true;
    }
    return false;
  }
  function tcjString(s) {
    if (hasLoneSurrogate(s)) throw new CanonicalError('lone unicode surrogate in string');
    let out = '"';
    for (let i = 0; i < s.length; i++) {
      const ch = s[i], o = s.charCodeAt(i);
      if (ch === '"') out += '\\"';
      else if (ch === '\\') out += '\\\\';
      else if (ch === '\b') out += '\\b';
      else if (ch === '\f') out += '\\f';
      else if (ch === '\n') out += '\\n';
      else if (ch === '\r') out += '\\r';
      else if (ch === '\t') out += '\\t';
      else if (o < 0x20) out += '\\u' + o.toString(16).padStart(4, '0');
      else out += ch;
    }
    return out + '"';
  }
  function tcj(value) {
    if (value === null) return 'null';
    if (value === true) return 'true';
    if (value === false) return 'false';
    if (typeof value === 'number') {
      if (!Number.isSafeInteger(value)) throw new CanonicalError('floating-point numbers are not allowed in TCJ');
      if (Math.abs(value) > 9007199254740991) throw new CanonicalError('integer outside TCJ safe range');
      return String(value === 0 ? 0 : value);
    }
    if (typeof value === 'string') return tcjString(value);
    if (Array.isArray(value)) {
      const parts = [];
      for (const v of value) parts.push(tcj(v));
      return '[' + parts.join(',') + ']';
    }
    if (typeof value === 'object') {
      const keys = Object.keys(value).sort((a, b) => cmpBytes(utf8(a), utf8(b)));
      const parts = [];
      for (const k of keys) parts.push(tcjString(k) + ':' + tcj(value[k]));
      return '{' + parts.join(',') + '}';
    }
    throw new CanonicalError('unsupported JSON type');
  }
  function scanJsonNumbers(text) {
    let i = 0;
    const n = text.length;
    while (i < n) {
      const c = text[i];
      if (c === '"') {
        i++;
        while (i < n) {
          if (text[i] === '\\') { i += 2; continue; }
          if (text[i] === '"') { i++; break; }
          i++;
        }
        continue;
      }
      if (c === '-' || (c >= '0' && c <= '9')) {
        let j = i;
        if (text[j] === '-') j++;
        while (j < n && text[j] >= '0' && text[j] <= '9') j++;
        let isFloat = false;
        if (text[j] === '.') { isFloat = true; j++; while (j < n && text[j] >= '0' && text[j] <= '9') j++; }
        if (text[j] === 'e' || text[j] === 'E') { isFloat = true; j++; if (text[j] === '+' || text[j] === '-') j++; while (j < n && text[j] >= '0' && text[j] <= '9') j++; }
        const tok = text.slice(i, j);
        if (isFloat) throw new CanonicalError('floating-point numbers are not allowed in TCJ');
        let v;
        try { v = BigInt(tok); } catch (e) { throw new CanonicalError('invalid integer token'); }
        if (v > MAX_SAFE_BIG || v < -MAX_SAFE_BIG) throw new CanonicalError('integer outside TCJ safe range');
        i = j;
        continue;
      }
      i++;
    }
  }
  function parseJsonStrict(text) {
    scanJsonNumbers(text);
    return JSON.parse(text);
  }

  // -------------------------------------------------------------------------
  // Pure-JS Ed25519 strict verification (BigInt, extended coordinates)
  // -------------------------------------------------------------------------
  function mod(a, m) { const r = a % m; return r >= 0n ? r : r + m; }
  function modPow(b, e, m) {
    let r = 1n;
    b = mod(b, m);
    while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; }
    return r;
  }
  const ED_P = (1n << 255n) - 19n;
  const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const ED_D = mod(-121665n * modPow(121666n, ED_P - 2n, ED_P), ED_P);
  const ED_I = modPow(2n, (ED_P - 1n) / 4n, ED_P);
  function edXrecover(y) {
    const xx = mod((y * y - 1n) * modPow(mod(ED_D * y * y + 1n, ED_P), ED_P - 2n, ED_P), ED_P);
    let x = modPow(xx, (ED_P + 3n) / 8n, ED_P);
    if (mod(x * x - xx, ED_P) !== 0n) x = (x * ED_I) % ED_P;
    if (x % 2n !== 0n) x = ED_P - x;
    return x;
  }
  const ED_BY = mod(4n * modPow(5n, ED_P - 2n, ED_P), ED_P);
  const ED_BX = edXrecover(ED_BY);
  function edDecodeStrict(bytes) {
    if (bytes.length !== 32) throw new Error('point must be 32 bytes');
    let y = 0n;
    for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(bytes[i]);
    const sign = (y >> 255n) & 1n;
    y &= (1n << 255n) - 1n;
    if (y >= ED_P) throw new Error('non-canonical point encoding');
    let x = edXrecover(y);
    if (x === 0n && sign === 1n) throw new Error('non-canonical zero x');
    if ((x & 1n) !== sign) x = ED_P - x;
    if (mod(-x * x + y * y - 1n - ED_D * x * x * y * y, ED_P) !== 0n) throw new Error('point not on curve');
    return [x, y];
  }
  function edToExt(pt) { return [pt[0], pt[1], 1n, (pt[0] * pt[1]) % ED_P]; }
  function edAdd(p1, p2) {
    const x1 = p1[0], y1 = p1[1], z1 = p1[2], t1 = p1[3];
    const x2 = p2[0], y2 = p2[1], z2 = p2[2], t2 = p2[3];
    const a = mod((y1 - x1) * (y2 - x2), ED_P);
    const b = mod((y1 + x1) * (y2 + x2), ED_P);
    const c = mod(2n * ED_D * t1 * t2, ED_P);
    const d = mod(2n * z1 * z2, ED_P);
    const e = mod(b - a, ED_P);
    const f = mod(d - c, ED_P);
    const g = mod(d + c, ED_P);
    const h = mod(b + a, ED_P);
    return [(e * f) % ED_P, (g * h) % ED_P, (f * g) % ED_P, (e * h) % ED_P];
  }
  function edDouble(p1) {
    const x1 = p1[0], y1 = p1[1], z1 = p1[2];
    const a = (x1 * x1) % ED_P;
    const b = (y1 * y1) % ED_P;
    const c = (2n * z1 * z1) % ED_P;
    const h = mod(a + b, ED_P);
    const e = mod(h - (x1 + y1) * (x1 + y1), ED_P);
    const g = mod(a - b, ED_P);
    const f = mod(c + g, ED_P);
    return [(e * f) % ED_P, (g * h) % ED_P, (f * g) % ED_P, (e * h) % ED_P];
  }
  function edScalarMult(pt, e) {
    let r = [0n, 1n, 1n, 0n];
    let a = edToExt(pt);
    while (e > 0n) {
      if (e & 1n) r = edAdd(r, a);
      a = edDouble(a);
      e >>= 1n;
    }
    return r;
  }
  function edIsIdentity(p) { return mod(p[0], ED_P) === 0n && mod(p[1] - p[2], ED_P) === 0n; }
  function edPointEq(p1, p2) {
    return mod(p1[0] * p2[2] - p2[0] * p1[2], ED_P) === 0n && mod(p1[1] * p2[2] - p2[1] * p1[2], ED_P) === 0n;
  }
  function ed25519VerifyStrict(pubkey, message, signature) {
    if (pubkey.length !== 32 || signature.length !== 64) return false;
    let R, A;
    try { R = edDecodeStrict(signature.slice(0, 32)); A = edDecodeStrict(pubkey); } catch (e) { return false; }
    if (edIsIdentity(edScalarMult(A, 8n)) || edIsIdentity(edScalarMult(R, 8n))) return false;
    let s = 0n;
    for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(signature[i]);
    if (s >= ED_L) return false;
    const hb = sha512(concatBytes([signature.slice(0, 32), pubkey, message]));
    let h = 0n;
    for (let i = hb.length - 1; i >= 0; i--) h = (h << 8n) | BigInt(hb[i]);
    h %= ED_L;
    const lhs = edScalarMult([ED_BX, ED_BY], s);
    const rhs = edAdd(edToExt(R), edScalarMult(A, h));
    return edPointEq(lhs, rhs);
  }

  // -------------------------------------------------------------------------
  // Twin Merkle v1 (RFC 6962-style)
  // -------------------------------------------------------------------------
  function leafHash(entryHash) { return sha256(concatBytes([Uint8Array.of(0x00), entryHash])); }
  function nodeHash(left, right) { return sha256(concatBytes([Uint8Array.of(0x01), left, right])); }
  function merkleRoot(hashes) {
    const n = hashes.length;
    if (n === 0) return sha256(new Uint8Array(0));
    if (n === 1) return leafHash(hashes[0]);
    let k = 1;
    while ((k << 1) < n) k <<= 1;
    return nodeHash(merkleRoot(hashes.slice(0, k)), merkleRoot(hashes.slice(k)));
  }
  function inclusionProof(hashes, index) {
    const n = hashes.length;
    if (n === 0 || index < 0 || index >= n) throw new Error('index outside tree');
    function path(m, leaves) {
      const ln = leaves.length;
      if (ln === 1) return [];
      let k = 1;
      while ((k << 1) < ln) k <<= 1;
      if (m < k) { const p = path(m, leaves.slice(0, k)); p.push(merkleRoot(leaves.slice(k))); return p; }
      const p = path(m - k, leaves.slice(k)); p.push(merkleRoot(leaves.slice(0, k))); return p;
    }
    return path(index, hashes);
  }
  function verifyInclusion(entryHash, index, treeSize, proof, rootHash) {
    if (treeSize === 0 || index < 0 || index >= treeSize) return false;
    let fn = index, sn = treeSize - 1;
    let r = leafHash(entryHash);
    for (const p of proof) {
      if (sn === 0) return false;
      if ((fn & 1) === 1 || fn === sn) {
        r = nodeHash(p, r);
        while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
      } else {
        r = nodeHash(r, p);
      }
      fn >>= 1; sn >>= 1;
    }
    return sn === 0 && bytesEqual(r, rootHash);
  }

  // -------------------------------------------------------------------------
  // Ledger + checkpoint verification (docs/ledger.md)
  // -------------------------------------------------------------------------
  const DOMAIN_PAYLOAD = 'virtax-twin:payload:v1\n';
  const DOMAIN_ENTRY = 'virtax-twin:entry:v1\n';
  const DOMAIN_SIG = 'virtax-twin:sig:v1\n';
  const DOMAIN_CHECKPOINT = 'virtax-twin:checkpoint:v1\n';
  const DOMAIN_CHECKPOINT_SIG = 'virtax-twin:checkpoint-sig:v1\n';
  const DOMAIN_KEY = 'virtax-twin:key:v1\n';
  const ENTRY_KEYS = ['v', 'case', 'seq', 'prev', 'time', 'kind', 'actor', 'payload', 'payload_hash', 'entry_hash', 'key', 'sig'].sort();
  const CHECKPOINT_KEYS = ['v', 'case', 'tree_size', 'head_seq', 'head_hash', 'root', 'time', 'checkpoint_hash', 'sig'].sort();
  const HEX64 = /^[0-9a-f]{64}$/;
  const HEX128 = /^[0-9a-f]{128}$/;
  const TIME_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
  class LedgerFailure extends Error {
    constructor(code, message, line, seq, check) {
      super(message);
      this.code = code; this.line = line === undefined ? null : line;
      this.seq = seq === undefined ? null : seq; this.check = check || 'ledger_chain';
    }
  }
  function validTime(value) {
    if (typeof value !== 'string') return false;
    const m = TIME_RE.exec(value);
    if (!m) return false;
    const mo = Number(m[2]), d = Number(m[3]), h = Number(m[4]), mi = Number(m[5]), s = Number(m[6]);
    return mo >= 1 && mo <= 12 && d >= 1 && d <= 31 && h < 24 && mi < 60 && s < 60;
  }
  function keyFingerprint(pubkeyHex) { return toHex(sha256(concatBytes([utf8(DOMAIN_KEY), fromHex(pubkeyHex)]))).slice(0, 16); }
  function computePayloadHash(payload) { return sha256Hex(concatBytes([utf8(DOMAIN_PAYLOAD), utf8(tcj(payload))])); }
  function computeEntryHash(entry) {
    const body = {
      v: entry.v, case: entry.case, seq: entry.seq, prev: entry.prev, time: entry.time,
      kind: entry.kind, actor: entry.actor, payload_hash: entry.payload_hash,
    };
    return sha256Hex(concatBytes([utf8(DOMAIN_ENTRY), utf8(tcj(body))]));
  }
  function computeCheckpointHash(cp) {
    const body = { v: cp.v, case: cp.case, tree_size: cp.tree_size, head_seq: cp.head_seq, head_hash: cp.head_hash, root: cp.root, time: cp.time };
    return sha256Hex(concatBytes([utf8(DOMAIN_CHECKPOINT), utf8(tcj(body))]));
  }
  function sameKeySet(obj, keys) {
    const got = Object.keys(obj).sort();
    if (got.length !== keys.length) return false;
    for (let i = 0; i < got.length; i++) if (got[i] !== keys[i]) return false;
    return true;
  }
  function verifyLedgerChain(ledgerText, pubkeyHex, checkpoint, expectedCase) {
    if (typeof pubkeyHex !== 'string' || !HEX64.test(pubkeyHex)) {
      throw new LedgerFailure('invalid_pubkey', 'pinned pubkey must be 64 lowercase hex characters', null, null, 'pubkey_present');
    }
    const pubkey = fromHex(pubkeyHex);
    if (!ledgerText) throw new LedgerFailure('empty_ledger', 'ledger has no entries', null, null, 'ledger_present');
    const lines = ledgerText.split('\n');
    if (lines.length && lines[lines.length - 1] === '') lines.pop();
    if (!lines.length) throw new LedgerFailure('empty_ledger', 'ledger has no entries', null, null, 'ledger_present');
    let expectedPrev = ZERO_HASH;
    let ledgerCase = null;
    const entryHashes = [];
    let sigOk = 0;
    const entriesMeta = [];
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      const lineNo = idx + 1;
      if (line === '') throw new LedgerFailure('empty_line', 'empty line at line ' + lineNo, lineNo, null, 'ledger_parse');
      let entry;
      try {
        entry = parseJsonStrict(line);
      } catch (e) {
        if (e instanceof CanonicalError) {
          throw new LedgerFailure('payload_not_canonical', 'line ' + lineNo + ': ' + e.message, lineNo, null, 'payload_canonical');
        }
        throw new LedgerFailure('invalid_json', 'invalid JSON at line ' + lineNo + ': ' + e.message, lineNo, null, 'ledger_parse');
      }
      if (entry === null || typeof entry !== 'object' || Array.isArray(entry) || !sameKeySet(entry, ENTRY_KEYS)) {
        throw new LedgerFailure('invalid_json', 'schema mismatch at line ' + lineNo + ': missing or unknown fields', lineNo, null, 'ledger_parse');
      }
      if (typeof entry.v !== 'number' || entry.v !== 1) {
        throw new LedgerFailure('unsupported_version', 'unsupported entry version ' + JSON.stringify(entry.v), lineNo, null, 'ledger_parse');
      }
      if (typeof entry.seq !== 'number' || !Number.isInteger(entry.seq)) {
        throw new LedgerFailure('invalid_json', 'seq is not an integer at line ' + lineNo, lineNo, null, 'ledger_parse');
      }
      const seq = entry.seq;
      if (seq !== idx) {
        throw new LedgerFailure('seq_mismatch', 'seq mismatch at line ' + lineNo + ': expected seq ' + idx + ', found seq ' + seq + ' (entry reordered, removed, duplicated, or inserted)', lineNo, seq, 'ledger_chain');
      }
      if (entry.prev !== expectedPrev) {
        throw new LedgerFailure('prev_mismatch', 'prev hash mismatch at line ' + lineNo + ' seq ' + seq + ': expected ' + expectedPrev + ', found ' + entry.prev, lineNo, seq, 'ledger_chain');
      }
      let payloadHash;
      try { payloadHash = computePayloadHash(entry.payload); } catch (e) {
        if (e instanceof CanonicalError) throw new LedgerFailure('payload_not_canonical', 'payload cannot be canonicalized: ' + e.message, lineNo, seq, 'payload_canonical');
        throw e;
      }
      if (payloadHash !== entry.payload_hash) {
        throw new LedgerFailure('payload_hash_mismatch', 'payload was modified after sealing (recomputed ' + payloadHash + ' != recorded ' + entry.payload_hash + ')', lineNo, seq, 'payload_hash');
      }
      let entryHash;
      try { entryHash = computeEntryHash(entry); } catch (e) {
        if (e instanceof CanonicalError) throw new LedgerFailure('entry_not_canonical', 'entry body cannot be canonicalized: ' + e.message, lineNo, seq, 'entry_hash');
        throw e;
      }
      if (entryHash !== entry.entry_hash) {
        throw new LedgerFailure('entry_hash_mismatch', 'entry body was modified after sealing (recomputed ' + entryHash + ' != recorded ' + entry.entry_hash + ')', lineNo, seq, 'entry_hash');
      }
      if (entry.key !== pubkeyHex) {
        throw new LedgerFailure('key_mismatch', 'entry is signed with key ' + entry.key + ', pinned key is ' + pubkeyHex, lineNo, seq, 'entry_key');
      }
      if (typeof entry.sig !== 'string' || !HEX128.test(entry.sig)) {
        throw new LedgerFailure('signature_invalid', 'signature encoding invalid', lineNo, seq, 'entry_signature');
      }
      if (typeof entry.entry_hash !== 'string' || !HEX64.test(entry.entry_hash)) {
        throw new LedgerFailure('entry_hash_mismatch', 'entry_hash encoding invalid', lineNo, seq, 'entry_hash');
      }
      const msg = concatBytes([utf8(DOMAIN_SIG), fromHex(entry.entry_hash)]);
      if (!ed25519VerifyStrict(pubkey, msg, fromHex(entry.sig))) {
        throw new LedgerFailure('signature_invalid', 'Ed25519 signature invalid under pinned key', lineNo, seq, 'entry_signature');
      }
      if (!validTime(entry.time)) {
        throw new LedgerFailure('invalid_time', 'invalid timestamp ' + JSON.stringify(entry.time), lineNo, seq, 'ledger_parse');
      }
      for (const field of ['kind', 'actor', 'case']) {
        if (typeof entry[field] !== 'string' || entry[field] === '') {
          throw new LedgerFailure('invalid_field', field + ' must be a non-empty string', lineNo, seq, 'ledger_parse');
        }
      }
      if (ledgerCase === null) {
        ledgerCase = entry.case;
        if (expectedCase !== null && expectedCase !== undefined && ledgerCase !== expectedCase) {
          throw new LedgerFailure('case_mismatch', 'case mismatch: expected ' + JSON.stringify(expectedCase) + ', found ' + JSON.stringify(ledgerCase), lineNo, seq, 'ledger_chain');
        }
      } else if (entry.case !== ledgerCase) {
        throw new LedgerFailure('case_mismatch', 'case changed mid-ledger: expected ' + JSON.stringify(ledgerCase) + ', found ' + JSON.stringify(entry.case), lineNo, seq, 'ledger_chain');
      }
      expectedPrev = entry.entry_hash;
      entryHashes.push(fromHex(entry.entry_hash));
      sigOk += 1;
      entriesMeta.push({ seq: seq, kind: entry.kind, time: entry.time, entry_hash: entry.entry_hash });
    }
    const rootHex = toHex(merkleRoot(entryHashes));
    const result = {
      ok: true, entries: entryHashes.length, case: ledgerCase,
      head_hash: toHex(entryHashes[entryHashes.length - 1]), head_seq: entryHashes.length - 1,
      merkle_root: rootHex, entry_hashes: entryHashes, entries_meta: entriesMeta,
      entry_signatures_ok: sigOk, anchored: checkpoint !== null && checkpoint !== undefined,
      checkpoint: null,
    };
    if (checkpoint !== null && checkpoint !== undefined) {
      if (typeof checkpoint !== 'object' || Array.isArray(checkpoint) || !sameKeySet(checkpoint, CHECKPOINT_KEYS)) {
        throw new LedgerFailure('checkpoint_invalid', 'checkpoint schema mismatch: missing or unknown fields', null, null, 'checkpoint_schema');
      }
      const cp = checkpoint;
      if (typeof cp.v !== 'number' || cp.v !== 1) {
        throw new LedgerFailure('checkpoint_unsupported_version', 'unsupported checkpoint version ' + JSON.stringify(cp.v), null, null, 'checkpoint_schema');
      }
      let expectedCpHash;
      try { expectedCpHash = computeCheckpointHash(cp); } catch (e) {
        throw new LedgerFailure('checkpoint_invalid', 'checkpoint body cannot be canonicalized: ' + e.message, null, null, 'checkpoint_schema');
      }
      if (typeof cp.checkpoint_hash !== 'string' || !HEX64.test(cp.checkpoint_hash)) {
        throw new LedgerFailure('checkpoint_invalid', 'checkpoint hex encoding invalid', null, null, 'checkpoint_schema');
      }
      if (expectedCpHash !== cp.checkpoint_hash) {
        throw new LedgerFailure('checkpoint_hash_mismatch', 'checkpoint body was modified after signing (checkpoint_hash mismatch)', null, null, 'checkpoint_hash');
      }
      if (typeof cp.sig !== 'string' || !HEX128.test(cp.sig)) {
        throw new LedgerFailure('checkpoint_invalid', 'checkpoint hex encoding invalid', null, null, 'checkpoint_schema');
      }
      const cpMsg = concatBytes([utf8(DOMAIN_CHECKPOINT_SIG), fromHex(cp.checkpoint_hash)]);
      if (!ed25519VerifyStrict(pubkey, cpMsg, fromHex(cp.sig))) {
        throw new LedgerFailure('checkpoint_signature_invalid', 'checkpoint signature invalid under pinned key', null, null, 'checkpoint_signature');
      }
      if (typeof cp.tree_size !== 'number' || !Number.isInteger(cp.tree_size) || cp.tree_size === 0) {
        throw new LedgerFailure('checkpoint_invalid', 'checkpoint commits to 0 entries', null, null, 'checkpoint_tree');
      }
      if (typeof cp.head_seq !== 'number' || cp.head_seq !== cp.tree_size - 1) {
        throw new LedgerFailure('checkpoint_invalid', 'checkpoint head_seq != tree_size - 1', null, null, 'checkpoint_tree');
      }
      if (!validTime(cp.time)) {
        throw new LedgerFailure('checkpoint_invalid', 'checkpoint timestamp invalid', null, null, 'checkpoint_tree');
      }
      if (typeof cp.root !== 'string' || !HEX64.test(cp.root) || typeof cp.head_hash !== 'string' || !HEX64.test(cp.head_hash)) {
        throw new LedgerFailure('checkpoint_invalid', 'checkpoint root/head_hash encoding invalid', null, null, 'checkpoint_tree');
      }
      const n = entryHashes.length, t = cp.tree_size;
      if (n < t) {
        const lastSeq = n === 0 ? 'none' : String(n - 1);
        throw new LedgerFailure('tail_truncation', 'tail truncation: ledger has ' + n + ' entries (last seq ' + lastSeq + '), checkpoint commits to ' + t + ' entries (missing seq ' + n + '..' + (t - 1) + ')', null, n, 'tail_truncation');
      }
      if (n > t) {
        throw new LedgerFailure('ledger_longer_than_checkpoint', 'ledger has ' + n + ' entries, checkpoint commits to ' + t + ' entries; entries seq ' + t + '..' + (n - 1) + ' are not covered by the checkpoint', null, t, 'tail_truncation');
      }
      if (cp.case !== ledgerCase) {
        throw new LedgerFailure('checkpoint_case_mismatch', 'checkpoint is for case ' + JSON.stringify(cp.case) + ', ledger is case ' + JSON.stringify(ledgerCase), null, null, 'checkpoint_tree');
      }
      const actualHead = toHex(entryHashes[t - 1]);
      if (cp.head_hash !== actualHead) {
        throw new LedgerFailure('history_rewritten', 'checkpoint head_hash mismatch: checkpoint commits to head ' + cp.head_hash + ' at seq ' + cp.head_seq + ', ledger head is ' + actualHead, null, cp.head_seq, 'checkpoint_tree');
      }
      const recomputedRoot = toHex(merkleRoot(entryHashes.slice(0, t)));
      if (recomputedRoot !== cp.root) {
        throw new LedgerFailure('merkle_root_mismatch', 'checkpoint Merkle root mismatch: recomputed ' + recomputedRoot + ' != checkpoint ' + cp.root, null, cp.head_seq, 'merkle_root');
      }
      const rootBytes = fromHex(cp.root);
      for (let i = 0; i < t; i++) {
        const proof = inclusionProof(entryHashes.slice(0, t), i);
        if (!verifyInclusion(entryHashes[i], i, t, proof, rootBytes)) {
          throw new LedgerFailure('merkle_inclusion_failed', 'RFC 6962 inclusion proof failed for seq ' + i, null, i, 'merkle_inclusion');
        }
      }
      result.checkpoint = { tree_size: t, head_seq: cp.head_seq, head_hash: cp.head_hash, root: cp.root, time: cp.time, checkpoint_hash: cp.checkpoint_hash, case: cp.case };
      result.merkle_root = recomputedRoot;
    }
    return result;
  }

  // -------------------------------------------------------------------------
  // DER / ASN.1, RFC 3161 TimeStampResp + CMS SignedData verification
  // -------------------------------------------------------------------------
  class DerError extends Error {}
  class AnchorFailure extends Error {
    constructor(code, message, check) { super(message); this.code = code; this.check = check || 'anchor_parse'; }
  }
  function derRead(data, off) {
    off = off || 0;
    if (off < 0 || off >= data.length) throw new DerError('truncated DER header');
    const start = off;
    const tag = data[off++];
    if ((tag & 0x1f) === 0x1f) throw new DerError('high-tag-number form unsupported');
    if (off >= data.length) throw new DerError('truncated DER length');
    const first = data[off++];
    let length;
    if (first & 0x80) {
      const nb = first & 0x7f;
      if (nb === 0 || nb > 4) throw new DerError('unsupported DER length');
      if (off + nb > data.length) throw new DerError('truncated DER length bytes');
      length = 0;
      for (let i = 0; i < nb; i++) length = (length << 8) | data[off + i];
      off += nb;
    } else {
      length = first;
    }
    const end = off + length;
    if (end > data.length) throw new DerError('truncated DER value');
    return { tag: tag, value: data.subarray(off, end), next: end, full: data.subarray(start, end) };
  }
  function derChildren(value) {
    const out = [];
    let off = 0;
    while (off < value.length) {
      const item = derRead(value, off);
      out.push(item);
      off = item.next;
    }
    return out;
  }
  function derIntBig(value) {
    if (!value.length) throw new DerError('empty INTEGER');
    let v = 0n;
    for (let i = 0; i < value.length; i++) v = (v << 8n) | BigInt(value[i]);
    if (value[0] & 0x80) v -= (1n << BigInt(8 * value.length));
    return v;
  }
  function derInt(value) { return Number(derIntBig(value)); }
  function derOid(value) {
    if (!value.length) throw new DerError('empty OID');
    const first = value[0];
    let parts;
    if (first < 40) parts = [0, first];
    else if (first < 80) parts = [1, first - 40];
    else parts = [2, first - 80];
    let val = 0, started = false;
    for (let i = 1; i < value.length; i++) {
      const b = value[i];
      val = val * 128 + (b & 0x7f);
      started = true;
      if (!(b & 0x80)) { parts.push(val); val = 0; started = false; }
    }
    if (started) throw new DerError('truncated OID');
    return parts.join('.');
  }
  function derBitString(value) {
    if (!value.length) throw new DerError('empty BIT STRING');
    const unused = value[0];
    if (unused > 7) throw new DerError('invalid BIT STRING unused bits');
    return { unused: unused, bytes: value.subarray(1) };
  }
  function derString(value) {
    let s = '';
    for (let i = 0; i < value.length; i++) s += String.fromCharCode(value[i]);
    try { return decodeURIComponent(escape(s)); } catch (e) { return s; }
  }
  function daysFromCivil(y, m, d) {
    y -= m <= 2 ? 1 : 0;
    const era = Math.floor((y >= 0 ? y : y - 399) / 400);
    const yoe = y - era * 400;
    const mp = (m + 9) % 12;
    const doy = Math.floor((153 * mp + 2) / 5) + d - 1;
    const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
    return era * 146097 + doe - 719468;
  }
  function parseDerTime(tag, value) {
    let s = '';
    for (let i = 0; i < value.length; i++) s += String.fromCharCode(value[i]);
    let year, rest;
    if (tag === 0x17) {
      if (s.length !== 13 || s[s.length - 1] !== 'Z') throw new DerError('unsupported UTCTime');
      const yy = Number(s.slice(0, 2));
      year = yy < 50 ? 2000 + yy : 1900 + yy;
      rest = s.slice(2, -1);
    } else if (tag === 0x18) {
      if (s[s.length - 1] !== 'Z' || s.length < 15) throw new DerError('unsupported GeneralizedTime');
      year = Number(s.slice(0, 4));
      rest = s.slice(4, -1);
      if (rest.indexOf('.') >= 0) rest = rest.split('.')[0];
      if (rest.length !== 10) throw new DerError('unsupported GeneralizedTime');
    } else {
      throw new DerError('not a DER time tag');
    }
    const month = Number(rest.slice(0, 2)), day = Number(rest.slice(2, 4)), hour = Number(rest.slice(4, 6)), minute = Number(rest.slice(6, 8)), second = Number(rest.slice(8, 10));
    if (!(month >= 1 && month <= 12 && day >= 1 && day <= 31 && hour < 24 && minute < 60 && second <= 60)) throw new DerError('invalid time value');
    return daysFromCivil(year, month, day) * 86400 + hour * 3600 + minute * 60 + Math.min(second, 59);
  }
  function parseGeneralizedTime(value) {
    const unix = parseDerTime(0x18, value);
    const d = new Date(unix * 1000);
    const p2 = (n) => String(n).padStart(2, '0');
    const iso = d.getUTCFullYear() + '-' + p2(d.getUTCMonth() + 1) + '-' + p2(d.getUTCDate()) + 'T' + p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes()) + ':' + p2(d.getUTCSeconds()) + 'Z';
    return { iso: iso, unix: unix };
  }
  const HASH_OIDS = { '2.16.840.1.101.3.4.2.1': 'sha256', '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512', '1.3.14.3.2.26': 'sha1' };
  const SIG_ALG_INFO = {
    '1.2.840.113549.1.1.1': ['rsa', null],
    '1.2.840.113549.1.1.5': ['rsa', 'sha1'],
    '1.2.840.113549.1.1.11': ['rsa', 'sha256'],
    '1.2.840.113549.1.1.12': ['rsa', 'sha384'],
    '1.2.840.113549.1.1.13': ['rsa', 'sha512'],
    '1.2.840.10045.4.1': ['ecdsa', 'sha1'],
    '1.2.840.10045.4.3.2': ['ecdsa', 'sha256'],
    '1.2.840.10045.4.3.3': ['ecdsa', 'sha384'],
    '1.2.840.10045.4.3.4': ['ecdsa', 'sha512'],
  };
  const EC_CURVES = {
    '1.2.840.10045.3.1.7': {
      name: 'P-256', size: 32,
      p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
      b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
      n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
      gx: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
      gy: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
    },
    '1.3.132.0.34': {
      name: 'P-384', size: 48,
      p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
      b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
      n: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
      gx: 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n,
      gy: 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn,
    },
  };
  const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
  const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1';
  const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
  const OID_TST_INFO = '1.2.840.113549.1.9.16.1.4';
  const OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
  const OID_CONTENT_TYPE = '1.2.840.113549.1.9.3';
  const OID_EKU = '2.5.29.37';
  const OID_BASIC_CONSTRAINTS = '2.5.29.19';
  const OID_SUBJECT_KEY_ID = '2.5.29.14';
  const OID_CN = '2.5.4.3';
  const OID_KP_TIMESTAMPING = '1.3.6.1.5.5.7.3.8';
  function bytesToBigIntBE(bytes) {
    let v = 0n;
    for (let i = 0; i < bytes.length; i++) v = (v << 8n) | BigInt(bytes[i]);
    return v;
  }
  function parseAlg(value) {
    const kids = derChildren(value);
    if (!kids.length || kids[0].tag !== 0x06) throw new DerError('AlgorithmIdentifier without OID');
    return { oid: derOid(kids[0].value), params: kids.length > 1 ? kids[1].full : null };
  }
  function hashName(oid) {
    const name = HASH_OIDS[oid];
    if (!name) throw new AnchorFailure('anchor_unsupported', 'unsupported hash algorithm OID ' + oid, 'anchor_signature');
    return name;
  }
  function digest(name, data) {
    const fn = HASH_FUNCS[name];
    if (!fn) throw new AnchorFailure('anchor_unsupported', 'unsupported hash ' + name, 'anchor_signature');
    return fn(data);
  }
  function parseNameCn(nameDer) {
    const top = derRead(nameDer, 0);
    if (top.tag !== 0x30) return null;
    for (const rdn of derChildren(top.value)) {
      for (const atv of derChildren(rdn.value)) {
        const kids = derChildren(atv.value);
        if (kids.length >= 2 && kids[0].tag === 0x06 && derOid(kids[0].value) === OID_CN) return derString(kids[1].value);
      }
    }
    return null;
  }
  function parseCertificate(der) {
    const top = derRead(der, 0);
    if (top.tag !== 0x30 || top.next !== der.length) throw new DerError('certificate is not a single SEQUENCE');
    const kids = derChildren(top.value);
    if (kids.length < 3) throw new DerError('certificate too short');
    const tbs = kids[0];
    const outerSigAlg = parseAlg(kids[1].value);
    const sigBits = derBitString(kids[2].value);
    if (sigBits.unused !== 0) throw new DerError('certificate signature BIT STRING has unused bits');
    const tk = derChildren(tbs.value);
    let i = 0, version = 1;
    if (tk.length && tk[0].tag === 0xa0) {
      const inner = derRead(tk[0].value, 0);
      version = derInt(inner.value);
      i = 1;
    }
    if (tk.length < i + 6) throw new DerError('TBSCertificate too short');
    const serial = derIntBig(tk[i].value); i++;
    const tbsSigAlg = parseAlg(tk[i].value); i++;
    const issuerFull = tk[i].full; i++;
    const validityKids = derChildren(tk[i].value); i++;
    const notBefore = parseDerTime(validityKids[0].tag, validityKids[0].value);
    const notAfter = parseDerTime(validityKids[1].tag, validityKids[1].value);
    const subjectFull = tk[i].full; i++;
    const spki = tk[i].value; i++;
    const exts = {};
    for (let j = i; j < tk.length; j++) {
      if (tk[j].tag === 0xa3) {
        const seq = derRead(tk[j].value, 0);
        for (const ext of derChildren(seq.value)) {
          const ek = derChildren(ext.value);
          if (ek.length < 2 || ek[0].tag !== 0x06) throw new DerError('bad Extension');
          const oid = derOid(ek[0].value);
          let critical = false, vidx = 1;
          if (ek[1].tag === 0x01) { critical = !bytesEqual(ek[1].value, Uint8Array.of(0)); vidx = 2; }
          if (ek.length <= vidx || ek[vidx].tag !== 0x04) throw new DerError('bad Extension value');
          exts[oid] = { critical: critical, value: ek[vidx].value };
        }
      }
    }
    const sk = derChildren(spki);
    if (sk.length < 2 || sk[0].tag !== 0x30 || sk[1].tag !== 0x03) throw new DerError('bad SubjectPublicKeyInfo');
    const spkiAlg = parseAlg(sk[0].value);
    const pubBits = derBitString(sk[1].value).bytes;
    let spkiParamsOid = null;
    if (spkiAlg.params) {
      try {
        const p = derRead(spkiAlg.params, 0);
        if (p.tag === 0x06 && p.next === spkiAlg.params.length) spkiParamsOid = derOid(p.value);
      } catch (e) { spkiParamsOid = null; }
    }
    let rsa = null;
    if (spkiAlg.oid === OID_RSA_ENCRYPTION) {
      const r = derRead(pubBits, 0);
      if (r.tag !== 0x30) throw new DerError('RSAPublicKey is not a SEQUENCE');
      const rk = derChildren(r.value);
      rsa = [derIntBig(rk[0].value), derIntBig(rk[1].value)];
    }
    const ec = (spkiAlg.oid === OID_EC_PUBLIC_KEY && spkiParamsOid) ? [spkiParamsOid, pubBits] : null;
    return {
      der: der, tbs_full: tbs.full, issuer_full: issuerFull, subject_full: subjectFull,
      serial: serial, version: version, sig_alg_oid: outerSigAlg.oid, signature: sigBits.bytes,
      not_before: notBefore, not_after: notAfter, spki_alg_oid: spkiAlg.oid, spki_params_oid: spkiParamsOid,
      spki_bits: pubBits, rsa: rsa, ec: ec, exts: exts, subject_cn: parseNameCn(subjectFull),
      sha256: toHex(sha256(der)),
    };
  }
  function rsaPkcs1v15Verify(n, e, signature, digestName, digestBytes) {
    if (n <= 0n || e <= 0n) return false;
    const k = Math.ceil(n.toString(2).length / 8);
    if (signature.length !== k) return false;
    const s = bytesToBigIntBE(signature);
    if (s >= n) return false;
    const m = modPow(s, e, n);
    let hex = m.toString(16);
    if (hex.length % 2) hex = '0' + hex;
    const em = fromHex(hex);
    if (em.length < k) { /* leading zero bytes lost in hex; pad */ }
    const full = new Uint8Array(k);
    full.set(em, k - em.length);
    if (full.length < 11 || full[0] !== 0 || full[1] !== 1) return false;
    let sep = 2;
    while (sep < full.length && full[sep] === 0xff) sep++;
    if (sep < 10 || full[sep] !== 0) return false;
    try {
      const top = derRead(full, sep + 1);
      if (top.tag !== 0x30 || top.next !== full.length) return false;
      const kids = derChildren(top.value);
      if (kids.length !== 2 || kids[0].tag !== 0x30 || kids[1].tag !== 0x04) return false;
      const alg = parseAlg(kids[0].value);
      if (HASH_OIDS[alg.oid] !== digestName) return false;
      return bytesEqual(kids[1].value, digestBytes);
    } catch (e) {
      return false;
    }
  }
  function ecdsaVerify(curveOid, pubBits, hashNameArg, digestBytes, sigDer) {
    const curve = EC_CURVES[curveOid];
    if (!curve) throw new AnchorFailure('anchor_unsupported', 'unsupported EC curve ' + curveOid, 'anchor_signature');
    const p = curve.p, a = p - 3n, b = curve.b, n = curve.n, size = curve.size;
    if (pubBits.length !== 1 + 2 * size || pubBits[0] !== 4) return false;
    const qx = bytesToBigIntBE(pubBits.subarray(1, 1 + size));
    const qy = bytesToBigIntBE(pubBits.subarray(1 + size));
    if (mod(qy * qy - (qx * qx * qx + a * qx + b), p) !== 0n) return false;
    let r, sg;
    try {
      const top = derRead(sigDer, 0);
      if (top.tag !== 0x30) return false;
      const kids = derChildren(top.value);
      if (kids.length !== 2) return false;
      r = derIntBig(kids[0].value);
      sg = derIntBig(kids[1].value);
    } catch (e) { return false; }
    if (!(r >= 1n && r < n && sg >= 1n && sg < n)) return false;
    function add(p1, p2) {
      if (p1 === null) return p2;
      if (p2 === null) return p1;
      const x1 = p1[0], y1 = p1[1], x2 = p2[0], y2 = p2[1];
      if (x1 === x2 && mod(y1 + y2, p) === 0n) return null;
      let lam;
      if (x1 === x2 && y1 === y2) lam = mod((3n * x1 * x1 + a) * modPow(mod(2n * y1, p), p - 2n, p), p);
      else lam = mod((y2 - y1) * modPow(mod(x2 - x1, p), p - 2n, p), p);
      const x3 = mod(lam * lam - x1 - x2, p);
      const y3 = mod(lam * (x1 - x3) - y1, p);
      return [x3, y3];
    }
    function mul(pt, e) {
      let res = null, addend = pt;
      while (e > 0n) { if (e & 1n) res = add(res, addend); addend = add(addend, addend); e >>= 1n; }
      return res;
    }
    let z = 0n;
    for (let i = 0; i < Math.min(size, digestBytes.length); i++) z = (z << 8n) | BigInt(digestBytes[i]);
    const w = modPow(sg, n - 2n, n);
    const u1 = mod(z * w, n), u2 = mod(r * w, n);
    const pt = add(mul([curve.gx, curve.gy], u1), mul([qx, qy], u2));
    if (pt === null) return false;
    return mod(pt[0], n) === r;
  }
  function verifySignatureWithKey(keyCert, sigAlgOid, signature, fallbackHash, digestFn) {
    const info = SIG_ALG_INFO[sigAlgOid];
    if (!info) throw new AnchorFailure('anchor_unsupported', 'unsupported signature algorithm ' + sigAlgOid, 'anchor_signature');
    const kind = info[0];
    let hname = info[1];
    if (hname === null) hname = fallbackHash;
    if (!hname || !HASH_FUNCS[hname]) throw new AnchorFailure('anchor_unsupported', 'unsupported signature hash for ' + sigAlgOid, 'anchor_signature');
    const dg = digestFn(hname);
    if (kind === 'rsa') {
      if (!keyCert.rsa) return false;
      return rsaPkcs1v15Verify(keyCert.rsa[0], keyCert.rsa[1], signature, hname, dg);
    }
    if (kind === 'ecdsa') {
      if (!keyCert.ec) return false;
      return ecdsaVerify(keyCert.ec[0], keyCert.ec[1], hname, dg, signature);
    }
    return false;
  }
  function verifyCertSignature(cert, issuer) {
    if (!bytesEqual(cert.issuer_full, issuer.subject_full)) return false;
    let sigOid = cert.sig_alg_oid;
    if (sigOid === OID_RSA_ENCRYPTION || !SIG_ALG_INFO[sigOid]) {
      const tbsKids = derChildren(derRead(cert.tbs_full, 0).value);
      const idx = (tbsKids.length && tbsKids[0].tag === 0xa0) ? 1 : 0;
      const tbsSig = parseAlg(tbsKids[idx + 1].value);
      sigOid = tbsSig.oid;
    }
    return verifySignatureWithKey(issuer, sigOid, cert.signature, null, (h) => digest(h, cert.tbs_full));
  }
  function certHasEkuTimestamping(cert) {
    const ext = cert.exts[OID_EKU];
    if (!ext) return false;
    try {
      const seq = derRead(ext.value, 0);
      if (seq.tag !== 0x30) return false;
      for (const oidTlv of derChildren(seq.value)) {
        if (oidTlv.tag === 0x06 && derOid(oidTlv.value) === OID_KP_TIMESTAMPING) return true;
      }
    } catch (e) { return false; }
    return false;
  }
  function certIsCa(cert) {
    const ext = cert.exts[OID_BASIC_CONSTRAINTS];
    if (!ext) return false;
    try {
      const seq = derRead(ext.value, 0);
      if (seq.tag !== 0x30) return false;
      const kids = derChildren(seq.value);
      if (!kids.length) return false;
      if (kids[0].tag === 0x01) return !bytesEqual(kids[0].value, Uint8Array.of(0));
      return false;
    } catch (e) { return false; }
  }
  function certSki(cert) {
    const ext = cert.exts[OID_SUBJECT_KEY_ID];
    if (!ext) return null;
    try {
      const t = derRead(ext.value, 0);
      return t.tag === 0x04 ? t.value : null;
    } catch (e) { return null; }
  }
  function parseTsr(tsr) {
    if (!tsr || tsr.length < 16) throw new AnchorFailure('anchor_invalid', 'timestamp response is empty or too short', 'anchor_parse');
    try {
      const top = derRead(tsr, 0);
      if (top.tag !== 0x30 || top.next !== tsr.length) throw new AnchorFailure('anchor_invalid', 'TimeStampResp is not a single DER SEQUENCE', 'anchor_parse');
      const kids = derChildren(top.value);
      if (kids.length < 1 || kids[0].tag !== 0x30) throw new AnchorFailure('anchor_invalid', 'TimeStampResp has no PKIStatusInfo', 'anchor_parse');
      const statusKids = derChildren(kids[0].value);
      if (!statusKids.length || statusKids[0].tag !== 0x02) throw new AnchorFailure('anchor_invalid', 'PKIStatusInfo has no status', 'anchor_parse');
      const status = derInt(statusKids[0].value);
      if (status !== 0 && status !== 1) throw new AnchorFailure('anchor_invalid', 'TSA response status is ' + status + ' (not Granted)', 'anchor_parse');
      if (kids.length < 2 || kids[1].tag !== 0x30) throw new AnchorFailure('anchor_invalid', 'TSA response has no timeStampToken', 'anchor_parse');
      const ciKids = derChildren(kids[1].value);
      if (ciKids.length < 2 || derOid(ciKids[0].value) !== OID_SIGNED_DATA) throw new AnchorFailure('anchor_invalid', 'timeStampToken is not CMS SignedData', 'anchor_parse');
      const sd = derRead(ciKids[1].value, 0);
      if (sd.tag !== 0x30) throw new AnchorFailure('anchor_invalid', 'SignedData is not a SEQUENCE', 'anchor_parse');
      const sdKids = derChildren(sd.value);
      if (sdKids.length < 4) throw new AnchorFailure('anchor_invalid', 'SignedData too short', 'anchor_parse');
      const encapKids = derChildren(sdKids[2].value);
      if (encapKids.length < 2 || derOid(encapKids[0].value) !== OID_TST_INFO) throw new AnchorFailure('anchor_invalid', 'SignedData eContentType is not id-ct-TSTInfo', 'anchor_parse');
      const ec = derRead(encapKids[1].value, 0);
      if (ec.tag !== 0x04) throw new AnchorFailure('anchor_invalid', 'TSTInfo eContent is not an OCTET STRING', 'anchor_parse');
      const tstInfoBytes = ec.value;
      const ti = derRead(tstInfoBytes, 0);
      if (ti.tag !== 0x30) throw new AnchorFailure('anchor_invalid', 'TSTInfo is not a SEQUENCE', 'anchor_parse');
      const tk = derChildren(ti.value);
      if (tk.length < 5) throw new AnchorFailure('anchor_invalid', 'TSTInfo too short', 'anchor_parse');
      const tstVersion = derInt(tk[0].value);
      const policyOid = derOid(tk[1].value);
      const miKids = derChildren(tk[2].value);
      if (miKids.length < 2) throw new AnchorFailure('anchor_invalid', 'TSTInfo messageImprint malformed', 'anchor_parse');
      const imprintAlgOid = parseAlg(miKids[0].value).oid;
      const imprintAlg = HASH_OIDS[imprintAlgOid] || imprintAlgOid;
      const imprintHex = toHex(miKids[1].value);
      const serial = derIntBig(tk[3].value);
      const gen = parseGeneralizedTime(tk[4].value);
      const certs = [];
      let signerInfos = null;
      for (let j = 3; j < sdKids.length; j++) {
        const item = sdKids[j];
        if (item.tag === 0xa0) {
          let off = 0;
          while (off < item.value.length) {
            const c = derRead(item.value, off);
            if (c.tag !== 0x30) throw new AnchorFailure('anchor_invalid', 'non-SEQUENCE certificate in SignedData', 'anchor_parse');
            certs.push(parseCertificate(c.full));
            off = c.next;
          }
        } else if (item.tag === 0x31) {
          signerInfos = item;
        }
      }
      if (!signerInfos) throw new AnchorFailure('anchor_invalid', 'SignedData has no signerInfos', 'anchor_parse');
      const siList = derChildren(signerInfos.value);
      if (!siList.length) throw new AnchorFailure('anchor_invalid', 'SignedData signerInfos is empty', 'anchor_parse');
      const si = derChildren(siList[0].value);
      if (si.length < 5) throw new AnchorFailure('anchor_invalid', 'SignerInfo too short', 'anchor_parse');
      const siVersion = derInt(si[0].value);
      const sidTlv = si[1];
      let sid;
      if (sidTlv.tag === 0x30) {
        const sk = derChildren(sidTlv.value);
        if (sk.length < 2) throw new AnchorFailure('anchor_invalid', 'IssuerAndSerialNumber malformed', 'anchor_parse');
        sid = { type: 'issuer_serial', issuer_full: sk[0].full, serial: derIntBig(sk[1].value) };
      } else if (sidTlv.tag === 0x80) {
        sid = { type: 'ski', ski: sidTlv.value };
      } else {
        throw new AnchorFailure('anchor_invalid', 'unsupported SignerIdentifier', 'anchor_parse');
      }
      let idx = 2;
      const digestAlgOid = parseAlg(si[idx].value).oid; idx++;
      let signedAttrs = null;
      if (idx < si.length && si[idx].tag === 0xa0) { signedAttrs = si[idx]; idx++; }
      if (idx + 1 >= si.length) throw new AnchorFailure('anchor_invalid', 'SignerInfo missing signature fields', 'anchor_parse');
      const sigAlgOid = parseAlg(si[idx].value).oid; idx++;
      if (si[idx].tag !== 0x04) throw new AnchorFailure('anchor_invalid', 'SignerInfo signature is not an OCTET STRING', 'anchor_parse');
      const signature = si[idx].value;
      return {
        status: status, tst_version: tstVersion, policy_oid: policyOid, imprint_alg_oid: imprintAlgOid,
        imprint_alg: imprintAlg, imprint_hex: imprintHex, serial: serial, gen_time: gen.iso, gen_time_unix: gen.unix,
        tst_info_bytes: tstInfoBytes, certs: certs,
        signer_info: { version: siVersion, sid: sid, digest_alg_oid: digestAlgOid, signed_attrs: signedAttrs, sig_alg_oid: sigAlgOid, signature: signature },
        token_sha256: toHex(sha256(tsr)), token_bytes: tsr.length,
      };
    } catch (e) {
      if (e instanceof AnchorFailure) throw e;
      if (e instanceof DerError) throw new AnchorFailure('anchor_invalid', 'cannot parse RFC 3161 token (' + e.message + ')', 'anchor_parse');
      throw e;
    }
  }
  function verifyTsaSignature(parsed, pinnedRoots) {
    const si = parsed.signer_info;
    const certs = parsed.certs;
    const genUnix = parsed.gen_time_unix;
    const digestAlg = HASH_OIDS[si.digest_alg_oid];
    if (!digestAlg) throw new AnchorFailure('anchor_unsupported', 'unsupported CMS digest algorithm ' + si.digest_alg_oid, 'anchor_signature');
    let signer = null;
    for (const c of certs) {
      const sid = si.sid;
      if (sid.type === 'issuer_serial') {
        if (bytesEqual(c.issuer_full, sid.issuer_full) && c.serial === sid.serial) { signer = c; break; }
      } else {
        const ski = certSki(c);
        if (ski && bytesEqual(ski, sid.ski)) { signer = c; break; }
      }
    }
    if (!signer) throw new AnchorFailure('anchor_chain_untrusted', 'TSA signer certificate not found in token', 'anchor_signature');
    if (!si.signed_attrs) throw new AnchorFailure('anchor_signature_invalid', 'SignerInfo has no signedAttrs (RFC 3161 requires them)', 'anchor_signature');
    const saFull = si.signed_attrs.full;
    const saVal = si.signed_attrs.value;
    let msgDigestAttr = null, contentTypeAttr = null;
    for (const attr of derChildren(saVal)) {
      const ak = derChildren(attr.value);
      if (ak.length < 2 || ak[0].tag !== 0x06) throw new AnchorFailure('anchor_signature_invalid', 'malformed signed attribute', 'anchor_signature');
      const oid = derOid(ak[0].value);
      const vals = derChildren(ak[1].value);
      if (!vals.length) continue;
      if (oid === OID_MESSAGE_DIGEST && vals[0].tag === 0x04) msgDigestAttr = vals[0].value;
      else if (oid === OID_CONTENT_TYPE && vals[0].tag === 0x06) contentTypeAttr = derOid(vals[0].value);
    }
    if (contentTypeAttr !== OID_TST_INFO) throw new AnchorFailure('anchor_signature_invalid', 'signedAttrs contentType is not id-ct-TSTInfo', 'anchor_signature');
    const expectedMd = digest(digestAlg, parsed.tst_info_bytes);
    if (!msgDigestAttr || !bytesEqual(msgDigestAttr, expectedMd)) throw new AnchorFailure('anchor_signature_invalid', 'signedAttrs messageDigest does not match TSTInfo', 'anchor_signature');
    if (saFull[0] !== 0xa0) throw new AnchorFailure('anchor_signature_invalid', 'signedAttrs tag is not [0] IMPLICIT', 'anchor_signature');
    const signedAttrsSet = concatBytes([Uint8Array.of(0x31), saFull.subarray(1)]);
    let sigOk;
    try {
      sigOk = verifySignatureWithKey(signer, si.sig_alg_oid, si.signature, digestAlg, (h) => digest(h, signedAttrsSet));
    } catch (e) {
      if (e instanceof AnchorFailure) throw new AnchorFailure(e.code, e.message, 'anchor_signature');
      throw e;
    }
    if (!sigOk) throw new AnchorFailure('anchor_signature_invalid', 'CMS signature over signedAttrs is invalid', 'anchor_signature');
    if (!(signer.not_before <= genUnix && genUnix <= signer.not_after)) throw new AnchorFailure('anchor_time_invalid', 'TSA signer certificate is not valid at genTime', 'anchor_time');
    if (!certHasEkuTimestamping(signer)) throw new AnchorFailure('anchor_chain_untrusted', 'TSA signer certificate lacks the timeStamping extended key usage', 'anchor_signature');
    const pinnedBySha = {};
    for (const r of pinnedRoots) pinnedBySha[r.sha256] = r;
    const candidates = pinnedRoots.filter(r => r.cert).map(r => r.cert).concat(certs);
    const unsupported = [];
    function findRoot(current, visited) {
      if (pinnedBySha[current.sha256]) {
        if (!bytesEqual(current.issuer_full, current.subject_full)) return null;
        try { if (!verifyCertSignature(current, current)) return null; } catch (e) { return null; }
        if (!(current.not_before <= genUnix && genUnix <= current.not_after)) throw new AnchorFailure('anchor_time_invalid', 'pinned TSA root is not valid at genTime', 'anchor_time');
        return current;
      }
      if (current !== signer && !certIsCa(current)) return null;
      for (const cand of candidates) {
        if (visited.has(cand.sha256)) continue;
        if (!bytesEqual(cand.subject_full, current.issuer_full)) continue;
        if (!certIsCa(cand)) continue;
        let ok;
        try { ok = verifyCertSignature(current, cand); } catch (e) {
          if (e instanceof AnchorFailure) { unsupported.push(e.message); continue; }
          throw e;
        }
        if (!ok) continue;
        if (!(cand.not_before <= genUnix && genUnix <= cand.not_after)) throw new AnchorFailure('anchor_time_invalid', 'TSA issuer certificate is not valid at genTime', 'anchor_time');
        const nextVisited = new Set(visited);
        nextVisited.add(cand.sha256);
        const res = findRoot(cand, nextVisited);
        if (res) return res;
      }
      return null;
    }
    const matchedRoot = findRoot(signer, new Set([signer.sha256]));
    if (!matchedRoot) {
      if (unsupported.length) throw new AnchorFailure('anchor_unsupported', unsupported[0], 'anchor_signature');
      throw new AnchorFailure('anchor_chain_untrusted', 'TSA token chain does not chain to a pinned TSA root', 'anchor_signature');
    }
    return { root_sha256: matchedRoot.sha256, tsa_subject_cn: signer.subject_cn, signer_sha256: signer.sha256, signer_subject: signer.subject_cn };
  }
  function parsePemCertificates(pem) {
    const out = [];
    const begin = '-----BEGIN CERTIFICATE-----';
    const end = '-----END CERTIFICATE-----';
    let rest = pem;
    for (;;) {
      const start = rest.indexOf(begin);
      if (start < 0) break;
      const after = rest.slice(start + begin.length);
      const e = after.indexOf(end);
      if (e < 0) throw new AnchorFailure('anchor_invalid', 'unterminated PEM certificate', 'anchor_pinned_root');
      const body = after.slice(0, e).split(/\s+/).join('');
      try { out.push(b64decode(body)); } catch (err) { throw new AnchorFailure('anchor_invalid', 'invalid base64 in pinned root', 'anchor_pinned_root'); }
      rest = after.slice(e + end.length);
    }
    return out;
  }
  function loadPinnedRoots(pems) {
    const roots = [];
    for (let idx = 0; idx < pems.length; idx++) {
      const pem = pems[idx];
      if (typeof pem !== 'string' || !pem.trim()) continue;
      let ders;
      try { ders = parsePemCertificates(pem); } catch (e) { if (e instanceof AnchorFailure) throw e; throw new AnchorFailure('anchor_invalid', 'cannot parse pinned root certificate: ' + e.message, 'anchor_pinned_root'); }
      if (!ders.length) throw new AnchorFailure('anchor_invalid', 'pinned TSA root #' + (idx + 1) + ': no PEM certificate found', 'anchor_pinned_root');
      for (const der of ders) {
        const fp = toHex(sha256(der));
        let cert;
        try { cert = parseCertificate(der); } catch (e) { throw new AnchorFailure('anchor_invalid', 'cannot parse pinned root certificate: ' + e.message, 'anchor_pinned_root'); }
        roots.push({ name: 'pin-' + (idx + 1), sha256: fp, cert: cert });
      }
    }
    const seen = new Set();
    return roots.filter(r => { if (seen.has(r.sha256)) return false; seen.add(r.sha256); return true; });
  }
  function embeddedRootFps(entry, idx) {
    const declared = entry.sha256;
    const pem = entry.pem;
    const fps = new Set();
    if (typeof pem === 'string') {
      let ders;
      try { ders = parsePemCertificates(pem); } catch (e) {
        if (e instanceof AnchorFailure) throw new AnchorFailure('anchor_chain_untrusted', 'bundle-embedded pinned root #' + (idx + 1) + ' is not parseable: ' + e.message, 'anchor_pinned_root');
        throw e;
      }
      for (const der of ders) fps.add(toHex(sha256(der)));
      if (!fps.size) throw new AnchorFailure('anchor_chain_untrusted', 'bundle-embedded pinned root #' + (idx + 1) + ' contains no certificate', 'anchor_pinned_root');
      if (typeof declared === 'string' && !fps.has(declared)) {
        throw new AnchorFailure('anchor_chain_untrusted', 'bundle-embedded pinned root #' + (idx + 1) + ' sha256 ' + declared + ' does not match its PEM (' + Array.from(fps).sort().join(', ') + ')', 'anchor_pinned_root');
      }
    } else if (typeof declared === 'string') {
      fps.add(declared);
    }
    return fps;
  }
  function validateEmbeddedRootClaims(anchor, manifest, allowedFps) {
    const declared = new Set();
    const roots = Array.isArray(anchor.pinned_roots) ? anchor.pinned_roots : [];
    for (let i = 0; i < roots.length; i++) {
      if (roots[i] && typeof roots[i] === 'object') {
        for (const fp of embeddedRootFps(roots[i], i)) declared.add(fp);
      }
    }
    if (typeof anchor.pinned_root_pem === 'string') {
      for (const fp of embeddedRootFps({ pem: anchor.pinned_root_pem, sha256: anchor.pinned_root_sha256 }, roots.length)) declared.add(fp);
    } else if (typeof anchor.pinned_root_sha256 === 'string') {
      declared.add(anchor.pinned_root_sha256);
    }
    const pinList = Array.from(allowedFps).sort().map(x => x.slice(0, 16) + '…').join(', ');
    if (declared.size) {
      let any = false;
      for (const x of declared) if (allowedFps.has(x)) any = true;
      if (!any) {
        const decList = Array.from(declared).sort().map(x => x.slice(0, 16) + '…').join(', ');
        throw new AnchorFailure('anchor_chain_untrusted', 'bundle-embedded TSA root(s) ' + decList + ' do not match any out-of-band pinned root (' + pinList + ')', 'anchor_pinned_root');
      }
    }
    if (manifest && typeof manifest.tsa_root_sha256 === 'string') {
      const mroot = manifest.tsa_root_sha256;
      if (!allowedFps.has(mroot)) {
        throw new AnchorFailure('anchor_chain_untrusted', 'manifest tsa_root_sha256 ' + mroot.slice(0, 16) + '… is not an out-of-band pinned TSA root (' + pinList + ')', 'anchor_pinned_root');
      }
    }
  }

  // -------------------------------------------------------------------------
  // Bundle verification
  // -------------------------------------------------------------------------
  const CHECK_LABELS = {
    bundle_schema: 'Bundle schema',
    artifact_hashes: 'Embedded artifact hashes',
    ledger_present: 'Ledger present',
    pubkey_present: 'Pinned public key present',
    pubkey_pin: 'Out-of-band public key pin',
    ledger_parse: 'Ledger JSON / schema',
    payload_canonical: 'TCJ payload canonical',
    payload_hash: 'Payload hashes',
    entry_hash: 'Entry body hashes',
    entry_key: 'Entries signed by pinned key',
    entry_signature: 'Ed25519 entry signatures',
    ledger_chain: 'Hash chain (seq / prev / case)',
    checkpoint_present: 'Checkpoint present',
    checkpoint_schema: 'Checkpoint schema',
    checkpoint_hash: 'Checkpoint hash',
    checkpoint_signature: 'Checkpoint Ed25519 signature',
    checkpoint_tree: 'Checkpoint tree size / head',
    tail_truncation: 'Tail coverage / truncation',
    merkle_root: 'Merkle root',
    merkle_inclusion: 'Merkle inclusion proofs',
    anchor_present: 'RFC 3161 external anchor',
    anchor_parse: 'RFC 3161 token parse',
    anchor_imprint: 'messageImprint == checkpoint_hash (RFC 3161 digest)',
    anchor_manifest: 'Anchor manifest cross-check',
    anchor_time: 'TSA genTime / validity',
    anchor_pinned_root: 'Pinned TSA root',
    anchor_signature: 'TSA CMS signature',
    anchor_binding: 'Anchor binding complete',
  };
  const STATE_LABEL = { valid: 'VALID', invalid: 'INVALID', incomplete: 'INCOMPLETE', unanchored: 'UNANCHORED', unknown: 'UNKNOWN' };
  function opensslCommand(checkpointHash, genTimeUnix) {
    const att = genTimeUnix ? ' -attime ' + genTimeUnix : '';
    return 'openssl ts -verify -in checkpoint.tsr -digest ' + checkpointHash + ' -CAfile <pinned-tsa-root.pem>' + att + '   # then compare: openssl ts -reply -in checkpoint.tsr -text';
  }
  function verifyBundle(bundle, options) {
    options = options || {};
    const checks = [];
    const result = {
      verifier: 'viewer/verify.js', verifier_version: 1, schema: SCHEMA,
      state: 'unknown', reason_code: 'malformed_bundle', reason: '', checks: checks,
      ledger: { present: false }, checkpoint: { present: false }, pubkey: { present: false },
      anchor: { present: false, state: 'absent' },
      pins: { pubkey: null, pubkey_fingerprint: null, tsa_roots: [] },
      openssl_command: null,
      entries: 0, case: null, head_hash: null, merkle_root: null, tsa_signature_verified: false,
    };
    const pinPubkey = typeof options.pubkey === 'string' ? options.pubkey.trim().toLowerCase() : null;
    const pinPems = [];
    if (typeof options.tsa_root_pem === 'string' && options.tsa_root_pem.trim()) pinPems.push(options.tsa_root_pem);
    if (Array.isArray(options.tsa_roots)) {
      for (const p of options.tsa_roots) if (typeof p === 'string' && p.trim()) pinPems.push(p);
    }
    function addCheck(cid, status, detail, code) {
      const c = { id: cid, label: CHECK_LABELS[cid] || cid, status: status };
      if (detail) c.detail = detail;
      if (code) c.code = code;
      checks.push(c);
    }
    function finish(state, code, reason, checkId, checkStatus) {
      result.state = state; result.reason_code = code; result.reason = reason;
      if (checkId) addCheck(checkId, checkStatus || 'fail', reason, code);
      return result;
    }
    if (bundle === null || typeof bundle !== 'object' || Array.isArray(bundle)) {
      return finish('unknown', 'malformed_bundle', 'bundle is not a JSON object', 'bundle_schema');
    }
    if (bundle.schema !== SCHEMA || bundle.schema_version !== SCHEMA_VERSION) {
      return finish('unknown', 'unsupported_schema', 'unsupported bundle schema ' + JSON.stringify(bundle.schema) + ' v' + JSON.stringify(bundle.schema_version) + '; expected ' + SCHEMA + ' v' + SCHEMA_VERSION, 'bundle_schema');
    }
    addCheck('bundle_schema', 'pass', SCHEMA + ' v' + SCHEMA_VERSION);
    if (!pinPubkey || !/^[0-9a-f]{64}$/.test(pinPubkey)) {
      if (!pinPubkey) {
        return finish('unknown', 'missing_pubkey_pin', 'out-of-band public-key pin is required (options.pubkey, e.g. case.pub); the bundle-embedded key is never trusted as a pin', 'pubkey_pin');
      }
      return finish('unknown', 'invalid_pubkey_pin', 'out-of-band public-key pin must be 64 lowercase hex characters (options.pubkey)', 'pubkey_pin');
    }
    result.pins.pubkey = pinPubkey;
    result.pins.pubkey_fingerprint = keyFingerprint(pinPubkey);
    const ver = bundle.verification;
    if (!ver || typeof ver !== 'object' || Array.isArray(ver)) {
      return finish('unknown', 'malformed_bundle', 'bundle has no verification block', 'bundle_schema');
    }
    const ledBlk = (ver.ledger && typeof ver.ledger === 'object') ? ver.ledger : {};
    const cpBlk = (ver.checkpoint && typeof ver.checkpoint === 'object') ? ver.checkpoint : {};
    const pkBlk = (ver.pubkey && typeof ver.pubkey === 'object') ? ver.pubkey : {};
    const anBlk = (ver.anchor && typeof ver.anchor === 'object') ? ver.anchor : {};
    result.ledger = { present: !!ledBlk.present, path: ledBlk.path || null, sha256: ledBlk.sha256 || null };
    result.checkpoint = { present: !!cpBlk.present, path: cpBlk.path || null, sha256: cpBlk.sha256 || null };
    result.pubkey = { present: !!pkBlk.present, path: pkBlk.path || null, sha256: pkBlk.sha256 || null, pinned: pkBlk.pinned || null };
    result.anchor = { present: !!anBlk.present, state: 'absent', kind: anBlk.kind || null, tsr_path: anBlk.tsr_path || null, tsr_sha256: anBlk.tsr_sha256 || null, manifest_path: anBlk.manifest_path || null };
    const ledgerText = typeof ledBlk.content === 'string' ? ledBlk.content : null;
    const checkpoint = (cpBlk.content && typeof cpBlk.content === 'object' && !Array.isArray(cpBlk.content)) ? cpBlk.content : null;
    const bundlePubkey = typeof pkBlk.pinned === 'string' ? pkBlk.pinned : null;
    const tsrB64 = typeof anBlk.tsr_base64 === 'string' ? anBlk.tsr_base64 : null;
    const manifest = (anBlk.manifest && typeof anBlk.manifest === 'object' && !Array.isArray(anBlk.manifest)) ? anBlk.manifest : null;

    const missing = [];
    if (ledgerText === null || ledgerText === '') missing.push('ledger');
    if (!bundlePubkey) missing.push('pubkey');
    if (cpBlk.present && checkpoint === null) missing.push('checkpoint');
    if (anBlk.present && !tsrB64) missing.push('anchor_token');
    if (anBlk.present && checkpoint === null && missing.indexOf('checkpoint') < 0) missing.push('checkpoint');
    if (missing.length) {
      const idMap = { ledger: 'ledger_present', pubkey: 'pubkey_present', checkpoint: 'checkpoint_present', anchor_token: 'anchor_present' };
      for (const m of missing) addCheck(idMap[m], 'missing', 'required artifact missing from bundle: ' + m, 'missing_' + m);
      result.missing = missing;
      return finish('incomplete', 'missing_' + missing[0], 'required artifact missing from bundle: ' + missing.join(', '));
    }
    addCheck('ledger_present', 'pass', ledgerText.replace(/\n$/, '').split(/\r?\n/).length + ' lines');
    addCheck('pubkey_present', 'pass', bundlePubkey);
    if (checkpoint !== null) addCheck('checkpoint_present', 'pass', cpBlk.path || 'checkpoint.json');
    else addCheck('checkpoint_present', 'absent', 'no checkpoint supplied; tail truncation is not detectable', 'no_checkpoint');

    // out-of-band public key pin
    if (bundlePubkey !== pinPubkey) {
      addCheck('pubkey_pin', 'fail', 'bundle public key ' + bundlePubkey + ' does not match out-of-band pin ' + pinPubkey, 'pubkey_pin_mismatch');
      return finish('invalid', 'pubkey_pin_mismatch', 'bundle public key ' + bundlePubkey + ' does not match the out-of-band pinned key ' + pinPubkey);
    }
    addCheck('pubkey_pin', 'pass', 'bundle key ' + pinPubkey.slice(0, 16) + '… matches out-of-band pin');
    const pinnedPubkey = pinPubkey;

    // artifact hashes
    const hashProblems = [];
    let tsrBytes = null;
    if (typeof ledBlk.sha256 === 'string') {
      const actual = sha256Hex(utf8(ledgerText));
      if (actual !== ledBlk.sha256) hashProblems.push('ledger sha256 ' + actual + ' != declared ' + ledBlk.sha256);
    }
    if (checkpoint !== null && typeof cpBlk.content_sha256 === 'string') {
      let actual;
      try { actual = sha256Hex(utf8(tcj(checkpoint))); } catch (e) {
        return finish('invalid', 'checkpoint_invalid', 'checkpoint content is not TCJ-canonical: ' + e.message, 'artifact_hashes');
      }
      if (actual !== cpBlk.content_sha256) hashProblems.push('checkpoint content sha256 ' + actual + ' != declared ' + cpBlk.content_sha256);
    }
    if (typeof anBlk.tsr_sha256 === 'string' && tsrB64) {
      try { tsrBytes = b64decode(tsrB64); } catch (e) { return finish('invalid', 'anchor_invalid', 'invalid base64 in anchor token', 'anchor_parse'); }
      const actual = sha256Hex(tsrBytes);
      if (actual !== anBlk.tsr_sha256) hashProblems.push('anchor token sha256 ' + actual + ' != declared ' + anBlk.tsr_sha256);
    }
    if (hashProblems.length) return finish('invalid', 'artifact_sha256_mismatch', hashProblems.join('; '), 'artifact_hashes');
    addCheck('artifact_hashes', 'pass', 'embedded ledger/anchor hashes match declared hashes');

    let expectedCase = null;
    if (bundle.case && typeof bundle.case === 'object' && typeof bundle.case.id === 'string') expectedCase = bundle.case.id;
    let rep;
    try {
      rep = verifyLedgerChain(ledgerText, pinnedPubkey, checkpoint, expectedCase);
    } catch (f) {
      if (!(f instanceof LedgerFailure)) throw f;
      const failedId = f.check;
      const ledgerChecks = ['ledger_parse', 'payload_canonical', 'payload_hash', 'entry_hash', 'entry_key', 'entry_signature', 'ledger_chain'];
      const order = Object.keys(CHECK_LABELS);
      const failedOrder = order.indexOf(failedId);
      for (const cid of ledgerChecks) {
        if (cid === failedId) continue;
        const idx = order.indexOf(cid);
        if (failedOrder >= 0 && idx >= 0 && idx < failedOrder && !checks.some(c => c.id === cid)) {
          addCheck(cid, 'pass', 'checked before first failure');
        }
      }
      let loc = '';
      if (f.line !== null) loc += 'line ' + f.line + ' ';
      if (f.seq !== null) loc += 'seq ' + f.seq + ' ';
      return finish('invalid', f.code, (loc ? loc + '— ' : '') + f.message, failedId);
    }
    addCheck('ledger_parse', 'pass', rep.entries + ' entries parsed; strict schema');
    addCheck('payload_canonical', 'pass', 'all payloads are TCJ v1 (no floats)');
    addCheck('payload_hash', 'pass', 'all payload hashes match');
    addCheck('entry_hash', 'pass', 'all entry body hashes match');
    addCheck('entry_key', 'pass', 'all entries carry pinned key ' + pinnedPubkey.slice(0, 16) + '…');
    addCheck('entry_signature', 'pass', rep.entry_signatures_ok + '/' + rep.entries + ' Ed25519 signatures valid');
    addCheck('ledger_chain', 'pass', 'seq 0..' + rep.head_seq + ' contiguous; prev chain intact; case ' + rep.case);
    result.entries = rep.entries; result.case = rep.case; result.head_hash = rep.head_hash; result.head_seq = rep.head_seq; result.merkle_root = rep.merkle_root;
    result.pubkey.fingerprint = keyFingerprint(pinnedPubkey);
    result.pubkey.pinned = pinnedPubkey;

    if (checkpoint !== null) {
      const cm = rep.checkpoint;
      addCheck('checkpoint_schema', 'pass', 'v=1, strict schema');
      addCheck('checkpoint_hash', 'pass', 'checkpoint_hash ' + cm.checkpoint_hash.slice(0, 16) + '… recomputed');
      addCheck('checkpoint_signature', 'pass', 'Ed25519 signature valid under pinned key');
      addCheck('checkpoint_tree', 'pass', 'tree_size ' + cm.tree_size + ' == entries; head_seq ' + cm.head_seq + '; head_hash matches; case matches');
      addCheck('tail_truncation', 'pass', 'all ' + cm.tree_size + ' entries covered by checkpoint (no missing/extra tail)');
      addCheck('merkle_root', 'pass', 'root ' + cm.root.slice(0, 16) + '… recomputed from ' + cm.tree_size + ' leaves');
      addCheck('merkle_inclusion', 'pass', 'RFC 6962 inclusion proofs verified for seq 0..' + (cm.tree_size - 1));
      result.checkpoint = { present: true, path: cpBlk.path || null, sha256: cpBlk.sha256 || null, tree_size: cm.tree_size, head_seq: cm.head_seq, head_hash: cm.head_hash, root: cm.root, time: cm.time, checkpoint_hash: cm.checkpoint_hash, case: cm.case };
    } else {
      result.checkpoint = { present: false, path: cpBlk.path || null };
    }

    if (!anBlk.present || !tsrB64) {
      addCheck('anchor_present', 'absent', 'no RFC 3161 anchor in bundle', 'anchor_absent');
      addCheck('anchor_signature', 'absent', 'no external anchor', 'anchor_absent');
      result.anchor.state = 'absent'; result.anchor.reason_code = 'anchor_absent';
      if (checkpoint === null) {
        return finish('unanchored', 'no_checkpoint', 'ledger chain verifies, but no signed checkpoint and no external anchor are present: tail truncation and external time are unanchored');
      }
      return finish('unanchored', 'anchor_absent', 'ledger chain, checkpoint signature and Merkle root verify, but no RFC 3161 external anchor is present (checkpoint is signed but not externally timestamped)');
    }
    let parsed;
    try {
      if (!tsrBytes) tsrBytes = b64decode(tsrB64);
      parsed = parseTsr(tsrBytes);
    } catch (e) {
      addCheck('anchor_present', 'pass', anBlk.tsr_path || 'checkpoint.tsr');
      if (e instanceof AnchorFailure) {
        result.anchor.state = 'invalid'; result.anchor.reason_code = e.code;
        return finish('invalid', e.code, e.message, e.check);
      }
      result.anchor.state = 'invalid'; result.anchor.reason_code = 'anchor_invalid';
      return finish('invalid', 'anchor_invalid', 'cannot parse RFC 3161 token (' + e.message + ')', 'anchor_parse');
    }
    addCheck('anchor_present', 'pass', parsed.token_bytes + ' B token, sha256 ' + parsed.token_sha256.slice(0, 16) + '…');
    addCheck('anchor_parse', 'pass', 'RFC 3161 Granted; policy ' + parsed.policy_oid + '; genTime ' + parsed.gen_time);
    result.anchor.gen_time = parsed.gen_time; result.anchor.gen_time_unix = parsed.gen_time_unix;
    result.anchor.policy_oid = parsed.policy_oid; result.anchor.imprint_alg = parsed.imprint_alg;
    result.anchor.imprint_hex = parsed.imprint_hex; result.anchor.token_bytes = parsed.token_bytes;
    result.anchor.token_sha256 = parsed.token_sha256; result.anchor.tsr_sha256 = parsed.token_sha256;
    result.anchor.state = 'present';
    const cpHash = rep.checkpoint ? rep.checkpoint.checkpoint_hash : null;
    if (parsed.imprint_alg !== 'sha256') {
      result.anchor.state = 'invalid'; result.anchor.reason_code = 'anchor_message_imprint_mismatch';
      return finish('invalid', 'anchor_message_imprint_mismatch', 'token messageImprint hash algorithm is ' + parsed.imprint_alg + ', expected sha256', 'anchor_imprint');
    }
    const expectedImprint = cpHash ? cpHash.toLowerCase() : null;
    if (expectedImprint === null || parsed.imprint_hex !== expectedImprint) {
      result.anchor.state = 'invalid'; result.anchor.reason_code = 'anchor_message_imprint_mismatch';
      return finish('invalid', 'anchor_message_imprint_mismatch', 'token messageImprint ' + parsed.imprint_hex + ' != checkpoint_hash ' + expectedImprint, 'anchor_imprint');
    }
    addCheck('anchor_imprint', 'pass', 'messageImprint == checkpoint_hash bytes == ' + expectedImprint.slice(0, 16) + '…');
    let manifestChecked = false;
    if (manifest !== null) {
      const diffs = [];
      if (manifest.v !== 1) diffs.push('v=' + JSON.stringify(manifest.v) + ' (expected 1)');
      if (manifest.kind !== 'rfc3161') diffs.push('kind=' + JSON.stringify(manifest.kind));
      if (manifest.checkpoint_hash !== cpHash) diffs.push('checkpoint_hash');
      if (manifest.token_sha256 !== parsed.token_sha256) diffs.push('token_sha256');
      if (manifest.token_bytes !== parsed.token_bytes) diffs.push('token_bytes');
      if (manifest.gen_time !== parsed.gen_time) diffs.push('gen_time');
      if (manifest.gen_time_unix !== parsed.gen_time_unix) diffs.push('gen_time_unix');
      if (manifest.policy_oid !== parsed.policy_oid) diffs.push('policy_oid');
      if (manifest.hash_alg !== parsed.imprint_alg) diffs.push('hash_alg');
      if (diffs.length) {
        addCheck('anchor_manifest', 'fail', 'manifest disagrees with token on ' + diffs.join(', '), 'anchor_manifest_mismatch');
        result.anchor.state = 'invalid'; result.anchor.reason_code = 'anchor_manifest_mismatch';
        return finish('invalid', 'anchor_manifest_mismatch', 'anchor manifest disagrees with token on ' + diffs.join(', '));
      }
      manifestChecked = true;
      addCheck('anchor_manifest', 'pass', 'manifest fields match token (checkpoint_hash, token hash/bytes, genTime, policy, hash alg)');
    } else {
      addCheck('anchor_manifest', 'absent', 'no anchor manifest in bundle (token fields verified directly)');
    }
    // Out-of-band pinned TSA roots: only caller-supplied PEMs are trusted.
    // Bundle-embedded roots are untrusted provenance and never a trust store.
    let pinnedRoots;
    try {
      pinnedRoots = loadPinnedRoots(pinPems);
    } catch (e) {
      if (e instanceof AnchorFailure) {
        addCheck('anchor_pinned_root', 'fail', e.message, e.code);
        result.anchor.state = 'invalid'; result.anchor.reason_code = e.code;
        return finish('invalid', e.code, e.message);
      }
      throw e;
    }
    if (!pinnedRoots.length) {
      addCheck('anchor_pinned_root', 'unverified', 'no out-of-band pinned TSA root supplied (--tsa-root); CMS signature cannot be verified offline', 'anchor_signature_unverified');
      addCheck('anchor_signature', 'unverified', 'TSA CMS signature NOT verified by this offline verifier; run: ' + opensslCommand(cpHash || '', parsed.gen_time_unix), 'anchor_signature_unverified');
      result.openssl_command = opensslCommand(cpHash || '', parsed.gen_time_unix);
      result.anchor.state = 'unanchored'; result.anchor.reason_code = 'anchor_signature_unverified';
      result.anchor.signature_verified = false; result.anchor.manifest_checked = manifestChecked;
      result.anchor.openssl_command = result.openssl_command;
      return finish('unanchored', 'anchor_signature_unverified', 'token messageImprint matches checkpoint_hash, but the TSA CMS signature was not verified (no out-of-band pinned TSA root supplied via --tsa-root): run ' + result.openssl_command);
    }
    const allowedFps = new Set(pinnedRoots.map(r => r.sha256));
    result.pins.tsa_roots = Array.from(allowedFps).sort();
    try {
      validateEmbeddedRootClaims(anBlk, manifest, allowedFps);
    } catch (e) {
      if (e instanceof AnchorFailure) {
        addCheck('anchor_pinned_root', 'fail', e.message, e.code);
        result.anchor.state = 'invalid'; result.anchor.reason_code = e.code;
        return finish('invalid', e.code, e.message);
      }
      throw e;
    }
    addCheck('anchor_pinned_root', 'pass', pinnedRoots.length + ' out-of-band pinned root(s): ' + pinnedRoots.map(r => r.sha256.slice(0, 12) + '…').join(', '));
    let sigInfo;
    try {
      sigInfo = verifyTsaSignature(parsed, pinnedRoots);
    } catch (e) {
      if (e instanceof AnchorFailure) {
        addCheck(e.check, 'fail', e.message, e.code);
        result.anchor.state = 'invalid'; result.anchor.reason_code = e.code; result.anchor.signature_verified = false;
        return finish('invalid', e.code, e.message);
      }
      throw e;
    }
    if (manifest !== null && manifest.tsa_root_sha256 !== sigInfo.root_sha256) {
      addCheck('anchor_manifest', 'fail', 'manifest tsa_root_sha256 ' + JSON.stringify(manifest.tsa_root_sha256) + ' != matched root ' + sigInfo.root_sha256, 'anchor_manifest_mismatch');
      result.anchor.state = 'invalid'; result.anchor.reason_code = 'anchor_manifest_mismatch';
      return finish('invalid', 'anchor_manifest_mismatch', 'manifest tsa_root_sha256 does not match the root that validated the token (' + sigInfo.root_sha256 + ')');
    }
    if (manifest !== null && typeof manifest.tsa_subject === 'string' && sigInfo.tsa_subject_cn) {
      if (manifest.tsa_subject.indexOf(sigInfo.tsa_subject_cn) < 0) {
        addCheck('anchor_manifest', 'fail', 'manifest tsa_subject does not name the token signer CN', 'anchor_manifest_mismatch');
        result.anchor.state = 'invalid'; result.anchor.reason_code = 'anchor_manifest_mismatch';
        return finish('invalid', 'anchor_manifest_mismatch', 'manifest tsa_subject does not match the token signer certificate CN');
      }
    }
    addCheck('anchor_time', 'pass', 'genTime ' + parsed.gen_time + ' within TSA signer/intermediate/root validity');
    addCheck('anchor_signature', 'pass', 'CMS signature + chain verified to pinned root ' + sigInfo.root_sha256.slice(0, 16) + '… (signer CN ' + sigInfo.tsa_subject_cn + ')');
    addCheck('anchor_binding', 'pass', 'RFC 3161 token binds checkpoint_hash; TSA signature verified offline against pinned root');
    result.openssl_command = opensslCommand(cpHash || '', parsed.gen_time_unix);
    result.tsa_signature_verified = true;
    result.anchor.state = 'valid'; result.anchor.reason_code = 'ok';
    result.anchor.signature_verified = true; result.anchor.manifest_checked = manifestChecked;
    result.anchor.tsa_root_sha256 = sigInfo.root_sha256; result.anchor.tsa_signer_cn = sigInfo.tsa_subject_cn;
    result.anchor.tsa_signer_sha256 = sigInfo.signer_sha256; result.anchor.openssl_command = result.openssl_command;
    return finish('valid', 'ok', 'ledger chain, checkpoint signature, Merkle root/inclusion and RFC 3161 anchor all verify offline', null);
  }
  function stateExit(state) { const m = { valid: 0, invalid: 1, unanchored: 3, incomplete: 4, unknown: 5 }; return (state in m) ? m[state] : 5; }

  const api = {
    SCHEMA: SCHEMA, SCHEMA_VERSION: SCHEMA_VERSION,
    verifyBundle: verifyBundle, verifyLedgerChain: verifyLedgerChain, stateExit: stateExit,
    STATE_LABEL: STATE_LABEL, CHECK_LABELS: CHECK_LABELS,
    // exported for unit tests
    _internals: {
      utf8: utf8, toHex: toHex, fromHex: fromHex, sha256: sha256, sha256Hex: sha256Hex, sha384: sha384, sha512: sha512, sha1: sha1,
      tcj: tcj, tcjString: tcjString, parseJsonStrict: parseJsonStrict, CanonicalError: CanonicalError,
      ed25519VerifyStrict: ed25519VerifyStrict,
      merkleRoot: merkleRoot, inclusionProof: inclusionProof, verifyInclusion: verifyInclusion,
      parseTsr: parseTsr, verifyTsaSignature: verifyTsaSignature, loadPinnedRoots: loadPinnedRoots,
      b64decode: b64decode, AnchorFailure: AnchorFailure, LedgerFailure: LedgerFailure,
    },
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.VirtaxVerify = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
