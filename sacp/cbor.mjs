// SPDX-License-Identifier: Apache-2.0
// Sovereign Agent Capsule Protocol (SACP) — Deterministic RFC 8949 Canonical CBOR
// Hardened against prototype pollution, pre-allocation DoS, duplicate keys, and non-shortest floats.

import { createHash } from "node:crypto";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export function compareBytesLexicographic(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function encodeTypeAndLength(major, lengthBigOrNum) {
  const majorBits = (major & 0x07) << 5;
  const n = typeof lengthBigOrNum === "bigint" ? lengthBigOrNum : BigInt(lengthBigOrNum);
  if (n < 24n) {
    return new Uint8Array([majorBits | Number(n)]);
  }
  if (n <= 0xffn) {
    return new Uint8Array([majorBits | 24, Number(n)]);
  }
  if (n <= 0xffffn) {
    const out = new Uint8Array(3);
    out[0] = majorBits | 25;
    new DataView(out.buffer).setUint16(1, Number(n), false);
    return out;
  }
  if (n <= 0xffffffffn) {
    const out = new Uint8Array(5);
    out[0] = majorBits | 26;
    new DataView(out.buffer).setUint32(1, Number(n), false);
    return out;
  }
  if (n <= 0xffffffffffffffffn) {
    const out = new Uint8Array(9);
    out[0] = majorBits | 27;
    new DataView(out.buffer).setBigUint64(1, n, false);
    return out;
  }
  throw new RangeError(`CBOR integer overflow: ${n.toString()}`);
}

function decodeFloat16(uint16) {
  const sign = (uint16 & 0x8000) ? -1 : 1;
  const exp = (uint16 >> 10) & 0x1f;
  const frac = uint16 & 0x03ff;
  if (exp === 0) {
    return frac === 0 ? (sign < 0 ? -0 : 0) : sign * Math.pow(2, -14) * (frac / 1024);
  }
  if (exp === 0x1f) {
    return frac === 0 ? sign * Infinity : NaN;
  }
  return sign * Math.pow(2, exp - 15) * (1 + frac / 1024);
}

function numberToFloat16IfLossless(val) {
  if (val === 0) return Object.is(val, -0) ? 0x8000 : 0x0000;
  const f32Buf = new ArrayBuffer(4);
  const dv = new DataView(f32Buf);
  dv.setFloat32(0, val, false);
  const bits = dv.getUint32(0, false);
  const sign = (bits >>> 16) & 0x8000;
  const exp32 = ((bits >>> 23) & 0xff) - 127;
  const mant32 = bits & 0x7fffff;

  let f16 = null;
  if (exp32 >= -14 && exp32 <= 15) {
    if ((mant32 & 0x1fff) === 0) {
      f16 = sign | ((exp32 + 15) << 10) | (mant32 >>> 13);
    }
  } else if (exp32 >= -24 && exp32 < -14) {
    const shift = -14 - exp32;
    const subMant = (0x800000 | mant32) >>> (13 + shift);
    const candidate = sign | subMant;
    if (Object.is(decodeFloat16(candidate), val)) {
      f16 = candidate;
    }
  }
  if (f16 !== null && Object.is(decodeFloat16(f16), val)) {
    return f16;
  }
  return null;
}

export function float64ToCanonicalFloatBytes(val) {
  if (Number.isNaN(val)) {
    // RFC 8949 §4.2.1 canonical NaN = 0xf97e00
    return new Uint8Array([0xf9, 0x7e, 0x00]);
  }
  if (val === Infinity) {
    return new Uint8Array([0xf9, 0x7c, 0x00]);
  }
  if (val === -Infinity) {
    return new Uint8Array([0xf9, 0xfc, 0x00]);
  }
  if (Object.is(val, -0)) {
    return new Uint8Array([0xf9, 0x80, 0x00]);
  }

  const f32 = Math.fround(val);
  if (Object.is(f32, val)) {
    const f16 = numberToFloat16IfLossless(f32);
    if (f16 !== null) {
      return new Uint8Array([0xf9, (f16 >> 8) & 0xff, f16 & 0xff]);
    }
    const out32 = new Uint8Array(5);
    out32[0] = 0xfa;
    new DataView(out32.buffer).setFloat32(1, f32, false);
    return out32;
  }

  const out64 = new Uint8Array(9);
  out64[0] = 0xfb;
  new DataView(out64.buffer).setFloat64(1, val, false);
  return out64;
}

function concatChunks(chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function encodeItem(value, chunks) {
  if (value === null) {
    chunks.push(new Uint8Array([0xf6]));
    return;
  }
  if (value === undefined) {
    chunks.push(new Uint8Array([0xf7]));
    return;
  }
  if (typeof value === "boolean") {
    chunks.push(new Uint8Array([value ? 0xf5 : 0xf4]));
    return;
  }
  if (typeof value === "bigint") {
    if (value >= 0n) {
      chunks.push(encodeTypeAndLength(0, value));
    } else {
      chunks.push(encodeTypeAndLength(1, -1n - value));
    }
    return;
  }
  if (typeof value === "number") {
    if (Number.isSafeInteger(value) && !Object.is(value, -0)) {
      if (value >= 0) {
        chunks.push(encodeTypeAndLength(0, value));
      } else {
        chunks.push(encodeTypeAndLength(1, -1 - value));
      }
    } else {
      chunks.push(float64ToCanonicalFloatBytes(value));
    }
    return;
  }
  if (typeof value === "string") {
    const utf8 = textEncoder.encode(value);
    chunks.push(encodeTypeAndLength(3, utf8.length));
    chunks.push(utf8);
    return;
  }
  if (value instanceof Uint8Array || ArrayBuffer.isView(value)) {
    const raw = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    chunks.push(encodeTypeAndLength(2, raw.length));
    chunks.push(raw);
    return;
  }
  if (Array.isArray(value)) {
    chunks.push(encodeTypeAndLength(4, value.length));
    for (let i = 0; i < value.length; i++) {
      encodeItem(value[i] === undefined ? null : value[i], chunks);
    }
    return;
  }
  if (value instanceof Map) {
    const encodedEntries = [];
    for (const [k, v] of value.entries()) {
      if (v === undefined) continue;
      const keyBytes = encodeCanonicalCbor(k);
      const valBytes = encodeCanonicalCbor(v);
      encodedEntries.push({ keyBytes, valBytes });
    }
    encodedEntries.sort((a, b) => compareBytesLexicographic(a.keyBytes, b.keyBytes));
    for (let i = 1; i < encodedEntries.length; i++) {
      if (compareBytesLexicographic(encodedEntries[i - 1].keyBytes, encodedEntries[i].keyBytes) === 0) {
        throw new Error("Duplicate canonical CBOR map key");
      }
    }
    chunks.push(encodeTypeAndLength(5, encodedEntries.length));
    for (const entry of encodedEntries) {
      chunks.push(entry.keyBytes);
      chunks.push(entry.valBytes);
    }
    return;
  }
  if (typeof value === "object") {
    const keys = Object.keys(value);
    const encodedEntries = [];
    for (const k of keys) {
      const v = value[k];
      if (v === undefined) continue;
      const keyBytes = encodeCanonicalCbor(k);
      const valBytes = encodeCanonicalCbor(v);
      encodedEntries.push({ keyBytes, valBytes });
    }
    encodedEntries.sort((a, b) => compareBytesLexicographic(a.keyBytes, b.keyBytes));
    chunks.push(encodeTypeAndLength(5, encodedEntries.length));
    for (const entry of encodedEntries) {
      chunks.push(entry.keyBytes);
      chunks.push(entry.valBytes);
    }
    return;
  }
  throw new TypeError(`Unsupported CBOR type: ${typeof value}`);
}

export function encodeCanonicalCbor(value) {
  const chunks = [];
  encodeItem(value, chunks);
  return concatChunks(chunks);
}

export function decodeCbor(inputBytes, options = {}) {
  // Default strictCanonical = true to fail closed against malleability
  const strictCanonical = options.strictCanonical ?? true;
  const preserveNumericKeysAsMap = options.preserveNumericKeysAsMap ?? false;
  const bytes = inputBytes instanceof Uint8Array
    ? new Uint8Array(inputBytes.buffer, inputBytes.byteOffset, inputBytes.byteLength)
    : new Uint8Array(inputBytes);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 0;

  function ensureAvailable(n) {
    if (n < 0 || offset + n > bytes.length) {
      throw new Error(`Truncated CBOR input at offset ${offset} (needed ${n} bytes)`);
    }
  }

  function readArgument(ai) {
    if (ai < 24) return BigInt(ai);
    if (ai === 24) {
      ensureAvailable(1);
      const v = bytes[offset++];
      if (strictCanonical && v < 24) throw new Error("Non-canonical 1-byte CBOR length");
      return BigInt(v);
    }
    if (ai === 25) {
      ensureAvailable(2);
      const v = dv.getUint16(offset, false);
      offset += 2;
      if (strictCanonical && v <= 0xff) throw new Error("Non-canonical 2-byte CBOR length");
      return BigInt(v);
    }
    if (ai === 26) {
      ensureAvailable(4);
      const v = dv.getUint32(offset, false);
      offset += 4;
      if (strictCanonical && v <= 0xffff) throw new Error("Non-canonical 4-byte CBOR length");
      return BigInt(v);
    }
    if (ai === 27) {
      ensureAvailable(8);
      const v = dv.getBigUint64(offset, false);
      offset += 8;
      if (strictCanonical && v <= 0xffffffffn) throw new Error("Non-canonical 8-byte CBOR length");
      return v;
    }
    if (ai === 31) {
      throw new Error("Indefinite-length CBOR forbidden in RFC 8949 deterministic profile");
    }
    throw new Error(`Invalid CBOR additional info ${ai}`);
  }

  function decodeNext() {
    ensureAvailable(1);
    const itemStart = offset;
    const initial = bytes[offset++];
    const major = initial >>> 5;
    const ai = initial & 0x1f;

    if (major === 0) {
      const u = readArgument(ai);
      return u <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(u) : u;
    }
    if (major === 1) {
      const u = readArgument(ai);
      const neg = -1n - u;
      return neg >= BigInt(Number.MIN_SAFE_INTEGER) ? Number(neg) : neg;
    }
    if (major === 2) {
      const lenBig = readArgument(ai);
      if (lenBig > BigInt(bytes.length - offset)) {
        throw new RangeError("CBOR byte string length exceeds remaining input buffer");
      }
      const len = Number(lenBig);
      const slice = bytes.slice(offset, offset + len);
      offset += len;
      return slice;
    }
    if (major === 3) {
      const lenBig = readArgument(ai);
      if (lenBig > BigInt(bytes.length - offset)) {
        throw new RangeError("CBOR text string length exceeds remaining input buffer");
      }
      const len = Number(lenBig);
      const slice = bytes.subarray(offset, offset + len);
      offset += len;
      return textDecoder.decode(slice);
    }
    if (major === 4) {
      const countBig = readArgument(ai);
      // Every CBOR element consumes at least 1 byte; bound BEFORE allocating Array!
      if (countBig > BigInt(bytes.length - offset)) {
        throw new RangeError(`CBOR array count ${countBig} exceeds remaining ${bytes.length - offset} byte(s)`);
      }
      const count = Number(countBig);
      const arr = new Array(count);
      for (let i = 0; i < count; i++) {
        arr[i] = decodeNext();
      }
      return arr;
    }
    if (major === 5) {
      const countBig = readArgument(ai);
      // Every map entry requires at least 2 bytes (1 key + 1 value)
      if (countBig > BigInt(Math.floor((bytes.length - offset) / 2))) {
        throw new RangeError(`CBOR map count ${countBig} exceeds remaining ${bytes.length - offset} byte(s)`);
      }
      const count = Number(countBig);
      const entries = [];
      let prevKeySlice = null;
      let hasNonStringKey = false;
      for (let i = 0; i < count; i++) {
        const keyStart = offset;
        const k = decodeNext();
        const keyEnd = offset;
        const keySlice = bytes.subarray(keyStart, keyEnd);
        if (strictCanonical && prevKeySlice !== null) {
          if (compareBytesLexicographic(prevKeySlice, keySlice) >= 0) {
            throw new Error("Non-canonical or duplicate CBOR map key ordering");
          }
        }
        prevKeySlice = keySlice;
        if (typeof k !== "string") hasNonStringKey = true;
        const v = decodeNext();
        entries.push([k, v]);
      }
      if (hasNonStringKey && preserveNumericKeysAsMap) {
        return new Map(entries);
      }
      const obj = {};
      for (const [k, v] of entries) {
        const keyStr = String(k);
        if (strictCanonical && Object.hasOwn(obj, keyStr)) {
          throw new Error(`Duplicate stringified CBOR map key '${keyStr}'`);
        }
        // Safe property definition prevents `__proto__` prototype mutation!
        Object.defineProperty(obj, keyStr, {
          value: v,
          enumerable: true,
          writable: true,
          configurable: true
        });
      }
      return obj;
    }
    if (major === 6) {
      const tagBig = readArgument(ai);
      const inner = decodeNext();
      return { $cborTag: Number(tagBig), value: inner };
    }
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
      if (ai === 23) return undefined;
      if (ai === 25 || ai === 26 || ai === 27) {
        let val;
        if (ai === 25) {
          ensureAvailable(2);
          val = decodeFloat16(dv.getUint16(offset, false));
          offset += 2;
        } else if (ai === 26) {
          ensureAvailable(4);
          val = dv.getFloat32(offset, false);
          offset += 4;
        } else {
          ensureAvailable(8);
          val = dv.getFloat64(offset, false);
          offset += 8;
        }
        if (strictCanonical) {
          const actualRaw = bytes.subarray(itemStart, offset);
          const expectedCanonical = float64ToCanonicalFloatBytes(val);
          if (compareBytesLexicographic(actualRaw, expectedCanonical) !== 0) {
            throw new Error("Non-canonical CBOR float representation (non-shortest width or non-canonical NaN)");
          }
        }
        return val;
      }
      throw new Error(`Unsupported CBOR simple/float additional info ${ai}`);
    }
    throw new Error(`Invalid CBOR major type ${major}`);
  }

  const value = decodeNext();
  if (offset !== bytes.length) {
    throw new Error(`Trailing ${bytes.length - offset} byte(s) after root CBOR item`);
  }
  return value;
}

export function cborSha256Hex(value) {
  const encoded = encodeCanonicalCbor(value);
  return createHash("sha256").update(encoded).digest("hex");
}
