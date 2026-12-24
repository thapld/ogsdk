/**
 * Pure-TypeScript RFC 8032 Ed25519 signature verifier + SHA-256 / SHA-512.
 * Zero external runtime dependencies and zero WebCrypto Ed25519 dependency,
 * ensuring full compatibility with Android WebView Chrome 83+ and Node.js.
 */

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const D =
  37095705934669439343138083508754565189542113879843219016388785533085940283555n;
const D2 = (2n * D) % P;
const SQRT_M1 =
  19681161376707505956807079304988542015446066515923890162744021073123829784752n;
const P_MINUS_5_DIV_8 = (P - 5n) >> 3n;

const BX =
  15112221349535400772501151409588531511454012693041857206046113283949847762202n;
const BY =
  46316835694926478169428394003475163141307993866256225615783033603165251855960n;

interface ExtPoint {
  readonly x: bigint;
  readonly y: bigint;
  readonly z: bigint;
  readonly t: bigint;
}

const IDENTITY_POINT: ExtPoint = { x: 0n, y: 1n, z: 1n, t: 0n };
const BASE_POINT: ExtPoint = { x: BX, y: BY, z: 1n, t: (BX * BY) % P };

const BASE64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64_ALPHABET.length; i++) {
  BASE64_LOOKUP[BASE64_ALPHABET.charCodeAt(i)] = i;
}

export function utf8Encode(input: string): Uint8Array {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(input);
  }
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i++) {
    let code = input.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < input.length) {
      const low = input.charCodeAt(++i);
      code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
    }
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code < 0x10000) {
      bytes.push(
        0xe0 | (code >> 12),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f),
      );
    } else {
      bytes.push(
        0xf0 | (code >> 18),
        0x80 | ((code >> 12) & 0x3f),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f),
      );
    }
  }
  return new Uint8Array(bytes);
}

/**
 * Strict UTF-8 decoder (rejects invalid UTF-8 byte sequences), Chrome 83 compatible.
 */
export function utf8Decode(bytes: Uint8Array): string {
  if (typeof TextDecoder !== "undefined") {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  }
  let out = "";
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i++];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
    } else if ((b0 & 0xe0) === 0xc0) {
      if (i >= bytes.length) throw new Error("Invalid UTF-8 sequence.");
      const b1 = bytes[i++];
      if ((b1 & 0xc0) !== 0x80) throw new Error("Invalid UTF-8 continuation.");
      const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
      if (cp < 0x80) throw new Error("Overlong UTF-8 sequence.");
      out += String.fromCharCode(cp);
    } else if ((b0 & 0xf0) === 0xe0) {
      if (i + 1 >= bytes.length) throw new Error("Invalid UTF-8 sequence.");
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) {
        throw new Error("Invalid UTF-8 continuation.");
      }
      const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
      if (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff)) {
        throw new Error("Invalid UTF-8 code point.");
      }
      out += String.fromCharCode(cp);
    } else if ((b0 & 0xf8) === 0xf0) {
      if (i + 2 >= bytes.length) throw new Error("Invalid UTF-8 sequence.");
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      const b3 = bytes[i++];
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) {
        throw new Error("Invalid UTF-8 continuation.");
      }
      const cp =
        ((b0 & 0x07) << 18) |
        ((b1 & 0x3f) << 12) |
        ((b2 & 0x3f) << 6) |
        (b3 & 0x3f);
      if (cp < 0x10000 || cp > 0x10ffff) {
        throw new Error("Invalid UTF-8 code point.");
      }
      const adj = cp - 0x10000;
      out += String.fromCharCode(0xd800 + (adj >> 10), 0xdc00 + (adj & 0x3ff));
    } else {
      throw new Error("Invalid UTF-8 leading byte.");
    }
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const h = bytes[i].toString(16);
    out += h.length === 1 ? `0${h}` : h;
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function base64Decode(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  if (clean.length === 0) {
    return new Uint8Array(0);
  }
  if (clean.length % 4 !== 0) {
    throw new Error("Invalid base64 length.");
  }
  let pad = 0;
  if (clean.endsWith("==")) {
    pad = 2;
  } else if (clean.endsWith("=")) {
    pad = 1;
  }
  const outLen = (clean.length / 4) * 3 - pad;
  const out = new Uint8Array(outLen);
  let outIdx = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const c0 = charToBase64Val(clean, i, false);
    const c1 = charToBase64Val(clean, i + 1, false);
    const c2 = charToBase64Val(clean, i + 2, i + 4 === clean.length);
    const c3 = charToBase64Val(clean, i + 3, i + 4 === clean.length);

    if (c2 === -2 && c3 !== -2) {
      throw new Error("Invalid base64 padding.");
    }
    const n = (c0 << 18) | (c1 << 12) | ((c2 < 0 ? 0 : c2) << 6) | (c3 < 0 ? 0 : c3);
    out[outIdx++] = (n >>> 16) & 0xff;
    if (c2 >= 0 && outIdx < outLen) {
      out[outIdx++] = (n >>> 8) & 0xff;
    }
    if (c3 >= 0 && outIdx < outLen) {
      out[outIdx++] = n & 0xff;
    }
  }
  return out;
}

function charToBase64Val(str: string, index: number, allowPad: boolean): number {
  const code = str.charCodeAt(index);
  if (code === 61 && allowPad) {
    return -2;
  }
  if (code >= 128) {
    throw new Error("Invalid base64 character.");
  }
  const val = BASE64_LOOKUP[code];
  if (val < 0) {
    throw new Error("Invalid base64 character.");
  }
  return val;
}

export function base64Encode(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    const n = (b0 << 16) | (b1 << 8) | b2;
    out += BASE64_ALPHABET[(n >>> 18) & 0x3f];
    out += BASE64_ALPHABET[(n >>> 12) & 0x3f];
    out += has1 ? BASE64_ALPHABET[(n >>> 6) & 0x3f] : "=";
    out += has2 ? BASE64_ALPHABET[n & 0x3f] : "=";
  }
  return out;
}

// --- Pure-TS SHA-256 (FIPS 180-4) ---

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

export function sha256(input: Uint8Array | string): Uint8Array {
  const data = typeof input === "string" ? utf8Encode(input) : input;
  const bitLenHi = Math.floor((data.length * 8) / 0x100000000);
  const bitLenLo = (data.length * 8) >>> 0;

  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(data);
  buf[data.length] = 0x80;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(input: Uint8Array | string): string {
  return bytesToHex(sha256(input));
}

/**
 * Asynchronous SHA-256 preferring hardware-accelerated WebCrypto subtle.digest("SHA-256")
 * when available, with deterministic pure-TS fallback for HTTP origins / Chrome 83 WebViews.
 */
export async function sha256Async(input: Uint8Array | string): Promise<Uint8Array> {
  const data = typeof input === "string" ? utf8Encode(input) : input;
  const subtle =
    typeof globalThis !== "undefined" &&
    globalThis.crypto &&
    typeof globalThis.crypto.subtle !== "undefined"
      ? globalThis.crypto.subtle
      : undefined;
  if (subtle && typeof subtle.digest === "function") {
    try {
      const buf =
        data.byteOffset === 0 &&
        data.byteLength === data.buffer.byteLength &&
        data.buffer instanceof ArrayBuffer
          ? data.buffer
          : data.slice().buffer;
      const digestBuf = await subtle.digest("SHA-256", buf);
      return new Uint8Array(digestBuf);
    } catch {
      // Fall back to pure-TS SHA-256 when SubtleCrypto is unavailable or restricted
    }
  }
  return sha256(data);
}

export async function sha256HexAsync(input: Uint8Array | string): Promise<string> {
  return bytesToHex(await sha256Async(input));
}

// --- Pure-TS SHA-512 (FIPS 180-4, BigInt 64-bit) ---

const MASK64 = 0xffffffffffffffffn;

const SHA512_K: readonly bigint[] = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];

function rotr64(x: bigint, n: bigint): bigint {
  return ((x >> n) | (x << (64n - n))) & MASK64;
}

export function sha512(input: Uint8Array | string): Uint8Array {
  const data = typeof input === "string" ? utf8Encode(input) : input;
  const bitLen = BigInt(data.length) * 8n;
  const paddedLen = Math.ceil((data.length + 17) / 128) * 128;
  const buf = new Uint8Array(paddedLen);
  buf.set(data);
  buf[data.length] = 0x80;

  let lenTmp = bitLen;
  for (let i = 0; i < 16; i++) {
    buf[paddedLen - 1 - i] = Number(lenTmp & 0xffn);
    lenTmp >>= 8n;
  }

  let h0 = 0x6a09e667f3bcc908n;
  let h1 = 0xbb67ae8584caa73bn;
  let h2 = 0x3c6ef372fe94f82bn;
  let h3 = 0xa54ff53a5f1d36f1n;
  let h4 = 0x510e527fade682d1n;
  let h5 = 0x9b05688c2b3e6c1fn;
  let h6 = 0x1f83d9abfb41bd6bn;
  let h7 = 0x5be0cd19137e2179n;

  const w = new Array<bigint>(80);

  for (let offset = 0; offset < paddedLen; offset += 128) {
    for (let i = 0; i < 16; i++) {
      let val = 0n;
      const base = offset + i * 8;
      for (let j = 0; j < 8; j++) {
        val = (val << 8n) | BigInt(buf[base + j]);
      }
      w[i] = val;
    }
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(w[i - 15], 1n) ^ rotr64(w[i - 15], 8n) ^ (w[i - 15] >> 7n);
      const s1 = rotr64(w[i - 2], 19n) ^ rotr64(w[i - 2], 61n) ^ (w[i - 2] >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ ((~e & MASK64) & g);
      const temp1 = (h + S1 + ch + SHA512_K[i] + w[i]) & MASK64;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) & MASK64;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) & MASK64;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & MASK64;
    }

    h0 = (h0 + a) & MASK64;
    h1 = (h1 + b) & MASK64;
    h2 = (h2 + c) & MASK64;
    h3 = (h3 + d) & MASK64;
    h4 = (h4 + e) & MASK64;
    h5 = (h5 + f) & MASK64;
    h6 = (h6 + g) & MASK64;
    h7 = (h7 + h) & MASK64;
  }

  const out = new Uint8Array(64);
  const words = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) {
    let word = words[i];
    for (let j = 7; j >= 0; j--) {
      out[i * 8 + j] = Number(word & 0xffn);
      word >>= 8n;
    }
  }
  return out;
}

// --- RFC 8032 Ed25519 Verification ---

function modP(a: bigint): bigint {
  const r = a % P;
  return r >= 0n ? r : r + P;
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % mod;
    }
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function leBytesToBigInt(bytes: Uint8Array): bigint {
  let out = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    out = (out << 8n) | BigInt(bytes[i]);
  }
  return out;
}

function decodePoint(bytes: Uint8Array): ExtPoint | null {
  if (bytes.length !== 32) {
    return null;
  }
  const sign = (bytes[31] & 0x80) !== 0;
  const copy = new Uint8Array(bytes);
  copy[31] &= 0x7f;
  const y = leBytesToBigInt(copy);
  if (y >= P) {
    return null;
  }

  const y2 = (y * y) % P;
  const u = modP(y2 - 1n);
  const v = modP(D * y2 + 1n);

  const v3 = (v * v % P) * v % P;
  const v7 = (v3 * v3 % P) * v % P;
  const uv7 = (u * v7) % P;
  let x = (u * v3 % P) * modPow(uv7, P_MINUS_5_DIV_8, P) % P;

  const vx2 = (v * ((x * x) % P)) % P;
  if (vx2 !== u) {
    if (vx2 === modP(-u)) {
      x = (x * SQRT_M1) % P;
    } else {
      return null;
    }
  }

  if (x === 0n && sign) {
    return null;
  }
  if ((x & 1n) !== (sign ? 1n : 0n)) {
    x = modP(-x);
  }

  return { x, y, z: 1n, t: (x * y) % P };
}

function pointAdd(p1: ExtPoint, p2: ExtPoint): ExtPoint {
  const a = modP((p1.y - p1.x) * (p2.y - p2.x));
  const b = modP((p1.y + p1.x) * (p2.y + p2.x));
  const c = modP(D2 * p1.t * p2.t);
  const d = modP(2n * p1.z * p2.z);
  const e = modP(b - a);
  const f = modP(d - c);
  const g = modP(d + c);
  const h = modP(b + a);
  return {
    x: (e * f) % P,
    y: (g * h) % P,
    z: (f * g) % P,
    t: (e * h) % P,
  };
}

function scalarMul(point: ExtPoint, scalar: bigint): ExtPoint {
  let result = IDENTITY_POINT;
  let addend = point;
  let k = scalar;
  while (k > 0n) {
    if ((k & 1n) === 1n) {
      result = pointAdd(result, addend);
    }
    addend = pointAdd(addend, addend);
    k >>= 1n;
  }
  return result;
}

function pointEquals(p1: ExtPoint, p2: ExtPoint): boolean {
  return (
    modP(p1.x * p2.z - p2.x * p1.z) === 0n &&
    modP(p1.y * p2.z - p2.y * p1.z) === 0n
  );
}

/**
 * Returns true if point lies in the small-order torsion subgroup E[8] (order 1, 2, 4, or 8),
 * computed via 3 doublings (8 * P == IDENTITY_POINT).
 */
function isSmallOrderPoint(point: ExtPoint): boolean {
  const p2 = pointAdd(point, point);
  const p4 = pointAdd(p2, p2);
  const p8 = pointAdd(p4, p4);
  return pointEquals(p8, IDENTITY_POINT);
}

/**
 * Strictly verifies an RFC 8032 Ed25519 signature (non-malleable: S < L, canonical R and A,
 * and rejects small-order torsion public keys and R points where 8 * P == IDENTITY_POINT).
 */
export function verifyEd25519(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  if (publicKey.length !== 32 || signature.length !== 64) {
    return false;
  }

  const pointA = decodePoint(publicKey);
  if (!pointA || isSmallOrderPoint(pointA)) {
    return false;
  }

  const rBytes = signature.subarray(0, 32);
  const sBytes = signature.subarray(32, 64);

  const pointR = decodePoint(rBytes);
  if (!pointR || isSmallOrderPoint(pointR)) {
    return false;
  }

  const s = leBytesToBigInt(sBytes);
  if (s >= L) {
    return false;
  }

  const hashInput = new Uint8Array(64 + message.length);
  hashInput.set(rBytes, 0);
  hashInput.set(publicKey, 32);
  hashInput.set(message, 64);

  const h = leBytesToBigInt(sha512(hashInput)) % L;

  const left = scalarMul(BASE_POINT, s);
  const right = pointAdd(pointR, scalarMul(pointA, h));
  return pointEquals(left, right);
}

/**
 * Verifies a base64-encoded 64-byte Ed25519 signature against a base64-encoded 32-byte public key.
 */
export function verifyEd25519Base64(
  publicKeyB64: string,
  message: string | Uint8Array,
  signatureB64: string,
): boolean {
  try {
    const pubKey = base64Decode(publicKeyB64);
    const sig = base64Decode(signatureB64);
    const msgBytes = typeof message === "string" ? utf8Encode(message) : message;
    return verifyEd25519(pubKey, msgBytes, sig);
  } catch {
    return false;
  }
}

/**
 * Optional native bridge (e.g. Capacitor Kotlin/Swift plugin) to offload Ed25519/SHA-256 verification.
 * Pure-TS verification is always available as zero-dependency default for Chrome 83 WebViews.
 */
export interface OtaNativeCryptoBridge {
  verifyEd25519Base64(
    publicKeyB64: string,
    canonicalString: string,
    signatureB64: string,
  ): Promise<boolean> | boolean;
  sha256Hex?(data: Uint8Array): Promise<string> | string;
}
