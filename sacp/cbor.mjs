// SPDX-License-Identifier: Apache-2.0
// Sovereign Agent Capsule Protocol (SACP) - Dual Deterministic CBOR Codec Module
// 1. SACP/COSE Profile: RFC 8949 Section 4.2.1 Core Deterministic CBOR (shortest-width floats,
//    bytewise lexicographic encoded-key sorting across major types, COSE integer map labels).
// 2. IPLD Profile: Strict IPLD DAG-CBOR (64-bit float64 only, string-only map keys sorted by
//    UTF-8 byte length ascending then bytewise lexicographic, binary CID tag 42 with 0x00 prefix,
//    and strict TypeError rejection of NaN, Infinity, undefined, non-string keys, and tags != 42).

import { createHash } from "node:crypto";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export const DAG_CBOR_CID_TAG = 42;

function assertWellFormedUtf16String(str, context = "CBOR text string") {
  if (typeof str !== "string" || !str.isWellFormed()) {
    throw new TypeError(`${context} contains ill-formed UTF-16 lone surrogate code units`);
  }
}

function readMinimalUnsignedVarint(u8, startOffset) {
  if (startOffset >= u8.length) {
    throw new TypeError("Truncated unsigned varint in binary CID");
  }
  let value = 0n;
  let shift = 0n;
  let idx = startOffset;
  while (true) {
    if (idx >= u8.length) {
      throw new TypeError("Unterminated unsigned varint in binary CID");
    }
    if (shift >= 63n) {
      throw new TypeError("Unsigned varint overflow in binary CID");
    }
    const b = u8[idx++];
    if (b < 0x80) {
      if (b === 0 && shift > 0n) {
        throw new TypeError("Non-minimal unsigned varint in binary CID");
      }
      value |= BigInt(b) << shift;
      return { value, nextOffset: idx };
    }
    value |= BigInt(b & 0x7f) << shift;
    shift += 7n;
  }
}

function validateBinaryCidBytes(cidBytes) {
  // CIDv0: bare multihash sha2-256 (0x12), 32-byte length (0x20), followed by 32 digest bytes = 34 bytes total
  if (cidBytes.byteLength === 34 && cidBytes[0] === 0x12 && cidBytes[1] === 0x20) {
    return;
  }
  if (cidBytes[0] === 0x12) {
    throw new TypeError(`Invalid binary CIDv0 byte length ${cidBytes.byteLength} (expected 34 bytes)`);
  }
  // CIDv1: <version=1 varint><multicodec varint><multihash-code varint><multihash-len >= 1 varint><digest bytes>
  const ver = readMinimalUnsignedVarint(cidBytes, 0);
  if (ver.value !== 1n) {
    throw new TypeError(`Unsupported or malformed binary CID version ${ver.value.toString()} in DAG-CBOR tag 42`);
  }
  const codec = readMinimalUnsignedVarint(cidBytes, ver.nextOffset);
  const mhCode = readMinimalUnsignedVarint(cidBytes, codec.nextOffset);
  const mhLen = readMinimalUnsignedVarint(cidBytes, mhCode.nextOffset);
  if (mhLen.value < 1n) {
    throw new TypeError("Binary CIDv1 multihash digest length in DAG-CBOR tag 42 must be >= 1 byte");
  }
  const remaining = cidBytes.byteLength - mhLen.nextOffset;
  if (BigInt(remaining) !== mhLen.value) {
    throw new TypeError(
      `Binary CIDv1 multihash length mismatch: header declared ${mhLen.value.toString()} byte(s), got ${remaining}`
    );
  }
}

export function compareBytesLexicographic(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

/**
 * IPLD DAG-CBOR canonical map key comparator over raw UTF-8 key bytes.
 *
 * Difference vs RFC 8949 Core Deterministic Encoding:
 * - IPLD DAG-CBOR restricts map keys exclusively to UTF-8 text strings (major type 3) and sorts
 *   keys by UTF-8 byte length ascending first, then unsigned bytewise lexicographic order
 *   (e.g., "b" [len 1] sorts before "aa" [len 2], unlike raw UTF-8 string comparison).
 * - RFC 8949 Section 4.2.1 permits arbitrary CBOR key types (such as RFC 9052 COSE integer header
 *   labels 1, 3, 4) and sorts by the bytewise lexicographic order of the complete CBOR-encoded key
 *   bytes (major/length header + payload). Note that for major-3 strings alone, CBOR definite
 *   length headers are monotonic in byte length, so both orderings agree on string-only maps.
 */
export function compareDagCborMapKeys(utf8A, utf8B) {
  if (utf8A.length !== utf8B.length) {
    return utf8A.length - utf8B.length;
  }
  return compareBytesLexicographic(utf8A, utf8B);
}

/**
 * Binary IPLD CID wrapper for strict DAG-CBOR Tag 42 encoding and decoding.
 * Holds raw binary CID bytes (e.g., CIDv1 `[0x01, codec, multihash...]`) without the wire `0x00`
 * historical binary multibase prefix; `encodeDagCbor` prepends `0x00` on the wire and
 * `decodeDagCbor` validates and strips it.
 */
export class DagCborCid {
  constructor(cidBytes) {
    if (!(cidBytes instanceof Uint8Array)) {
      throw new TypeError("DagCborCid requires a Uint8Array of binary CID bytes");
    }
    if (cidBytes.byteLength === 0) {
      throw new TypeError("DagCborCid bytes must not be empty");
    }
    if (cidBytes[0] === 0x00) {
      throw new TypeError("DagCborCid expects raw binary CID bytes without leading 0x00 multibase prefix");
    }
    validateBinaryCidBytes(cidBytes);
    this.bytes = new Uint8Array(cidBytes);
    Object.freeze(this);
  }

  toHex() {
    return Buffer.from(this.bytes).toString("hex");
  }

  equals(other) {
    return (
      other instanceof DagCborCid &&
      this.bytes.byteLength === other.bytes.byteLength &&
      compareBytesLexicographic(this.bytes, other.bytes) === 0
    );
  }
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
    // RFC 8949 Section 4.2.1 canonical NaN = 0xf97e00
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

// ============================================================================
// Profile 1: RFC 8949 Core Deterministic CBOR (SACP / COSE_Sign1)
// ============================================================================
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
    assertWellFormedUtf16String(value, "Canonical CBOR text string");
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
      if (preserveNumericKeysAsMap) {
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

// ============================================================================
// Profile 2: Strict IPLD DAG-CBOR Codec (Tag 42 CIDs, Float64 Only, Strict Reject)
// ============================================================================
function encodeDagFloat64Bytes(val) {
  const out64 = new Uint8Array(9);
  out64[0] = 0xfb;
  new DataView(out64.buffer).setFloat64(1, val, false);
  return out64;
}

function encodeDagItem(value, chunks) {
  if (value === null) {
    chunks.push(new Uint8Array([0xf6]));
    return;
  }
  if (value === undefined) {
    throw new TypeError("DAG-CBOR forbids undefined");
  }
  if (typeof value === "boolean") {
    chunks.push(new Uint8Array([value ? 0xf5 : 0xf4]));
    return;
  }
  if (typeof value === "bigint") {
    if (value >= 0n) {
      if (value > 0xffffffffffffffffn) {
        throw new TypeError(`DAG-CBOR unsigned integer overflow: ${value.toString()}`);
      }
      chunks.push(encodeTypeAndLength(0, value));
    } else {
      const negArg = -1n - value;
      if (negArg > 0xffffffffffffffffn) {
        throw new TypeError(`DAG-CBOR negative integer overflow: ${value.toString()}`);
      }
      chunks.push(encodeTypeAndLength(1, negArg));
    }
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError(`DAG-CBOR forbids non-finite number: ${String(value)}`);
    }
    if (Object.is(value, -0)) {
      throw new TypeError("DAG-CBOR forbids negative zero (-0); normalize to 0");
    }
    if (Number.isSafeInteger(value)) {
      if (value >= 0) {
        chunks.push(encodeTypeAndLength(0, value));
      } else {
        chunks.push(encodeTypeAndLength(1, -1 - value));
      }
    } else {
      // IPLD DAG-CBOR mandates 64-bit IEEE 754 float64 (0xfb) for all floating-point numbers.
      chunks.push(encodeDagFloat64Bytes(value));
    }
    return;
  }
  if (typeof value === "string") {
    assertWellFormedUtf16String(value, "Canonical CBOR text string");
    const utf8 = textEncoder.encode(value);
    chunks.push(encodeTypeAndLength(3, utf8.length));
    chunks.push(utf8);
    return;
  }
  if (value instanceof DagCborCid) {
    const cidWireLen = 1 + value.bytes.byteLength;
    chunks.push(new Uint8Array([0xd8, DAG_CBOR_CID_TAG])); // Tag 42
    chunks.push(encodeTypeAndLength(2, cidWireLen));
    chunks.push(new Uint8Array([0x00])); // IPLD binary multibase prefix
    chunks.push(value.bytes);
    return;
  }
  if (value instanceof Uint8Array) {
    const raw = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    chunks.push(encodeTypeAndLength(2, raw.length));
    chunks.push(raw);
    return;
  }
  if (Array.isArray(value)) {
    chunks.push(encodeTypeAndLength(4, value.length));
    for (let i = 0; i < value.length; i++) {
      if (!(i in value) || value[i] === undefined) {
        throw new TypeError(`DAG-CBOR forbids undefined or sparse array element at index ${i}`);
      }
      encodeDagItem(value[i], chunks);
    }
    return;
  }
  if (value instanceof Map) {
    const entries = [];
    for (const [k, v] of value.entries()) {
      if (typeof k !== "string") {
        throw new TypeError(`DAG-CBOR map keys must be strings (got ${typeof k})`);
      }
      assertWellFormedUtf16String(k, "DAG-CBOR map key");
      if (v === undefined) {
        throw new TypeError(`DAG-CBOR forbids undefined value for map key '${k}'`);
      }
      const keyUtf8 = textEncoder.encode(k);
      const valBytes = encodeDagCbor(v);
      entries.push({ keyUtf8, valBytes });
    }
    entries.sort((a, b) => compareDagCborMapKeys(a.keyUtf8, b.keyUtf8));
    for (let i = 1; i < entries.length; i++) {
      if (compareDagCborMapKeys(entries[i - 1].keyUtf8, entries[i].keyUtf8) === 0) {
        throw new TypeError("Duplicate DAG-CBOR map key");
      }
    }
    chunks.push(encodeTypeAndLength(5, entries.length));
    for (const entry of entries) {
      chunks.push(encodeTypeAndLength(3, entry.keyUtf8.length));
      chunks.push(entry.keyUtf8);
      chunks.push(entry.valBytes);
    }
    return;
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      if ("$cborTag" in value) {
        throw new TypeError(`DAG-CBOR forbids arbitrary CBOR tags (${String(value.$cborTag)}); use DagCborCid for tag 42`);
      }
      throw new TypeError(`Unsupported non-plain object in DAG-CBOR: ${proto?.constructor?.name || "Object"}`);
    }
    if (Object.hasOwn(value, "$cborTag")) {
      throw new TypeError(`DAG-CBOR forbids arbitrary CBOR tags (${String(value.$cborTag)}); use DagCborCid for tag 42`);
    }
    if (Object.getOwnPropertySymbols(value).length > 0) {
      throw new TypeError("DAG-CBOR forbids Symbol object keys");
    }
    const keys = Object.keys(value);
    const entries = [];
    for (const k of keys) {
      assertWellFormedUtf16String(k, "DAG-CBOR object key");
      const v = value[k];
      if (v === undefined) {
        throw new TypeError(`DAG-CBOR forbids undefined value for object key '${k}'`);
      }
      const keyUtf8 = textEncoder.encode(k);
      const valBytes = encodeDagCbor(v);
      entries.push({ keyUtf8, valBytes });
    }
    entries.sort((a, b) => compareDagCborMapKeys(a.keyUtf8, b.keyUtf8));
    chunks.push(encodeTypeAndLength(5, entries.length));
    for (const entry of entries) {
      chunks.push(encodeTypeAndLength(3, entry.keyUtf8.length));
      chunks.push(entry.keyUtf8);
      chunks.push(entry.valBytes);
    }
    return;
  }
  throw new TypeError(`Unsupported DAG-CBOR type: ${typeof value}`);
}

export function encodeDagCbor(value) {
  const chunks = [];
  encodeDagItem(value, chunks);
  return concatChunks(chunks);
}

export function decodeDagCbor(inputBytes) {
  if (!(inputBytes instanceof Uint8Array) && !ArrayBuffer.isView(inputBytes)) {
    throw new TypeError("decodeDagCbor requires a Uint8Array or ArrayBufferView");
  }
  const bytes = new Uint8Array(inputBytes.buffer, inputBytes.byteOffset, inputBytes.byteLength);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 0;

  function ensureAvailable(n) {
    if (n < 0 || offset + n > bytes.length) {
      throw new TypeError(`Truncated DAG-CBOR input at offset ${offset} (needed ${n} bytes)`);
    }
  }

  function readArgument(ai) {
    if (ai < 24) return BigInt(ai);
    if (ai === 24) {
      ensureAvailable(1);
      const v = bytes[offset++];
      if (v < 24) throw new TypeError("Non-canonical 1-byte integer/length in DAG-CBOR");
      return BigInt(v);
    }
    if (ai === 25) {
      ensureAvailable(2);
      const v = dv.getUint16(offset, false);
      offset += 2;
      if (v <= 0xff) throw new TypeError("Non-canonical 2-byte integer/length in DAG-CBOR");
      return BigInt(v);
    }
    if (ai === 26) {
      ensureAvailable(4);
      const v = dv.getUint32(offset, false);
      offset += 4;
      if (v <= 0xffff) throw new TypeError("Non-canonical 4-byte integer/length in DAG-CBOR");
      return BigInt(v);
    }
    if (ai === 27) {
      ensureAvailable(8);
      const v = dv.getBigUint64(offset, false);
      offset += 8;
      if (v <= 0xffffffffn) throw new TypeError("Non-canonical 8-byte integer/length in DAG-CBOR");
      return v;
    }
    if (ai === 31) {
      throw new TypeError("Indefinite-length items are forbidden in strict IPLD DAG-CBOR");
    }
    throw new TypeError(`Invalid CBOR additional info ${ai} in DAG-CBOR`);
  }

  function decodeNext() {
    ensureAvailable(1);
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
        throw new TypeError("DAG-CBOR byte string length exceeds remaining input buffer");
      }
      const len = Number(lenBig);
      const slice = bytes.slice(offset, offset + len);
      offset += len;
      return slice;
    }
    if (major === 3) {
      const lenBig = readArgument(ai);
      if (lenBig > BigInt(bytes.length - offset)) {
        throw new TypeError("DAG-CBOR text string length exceeds remaining input buffer");
      }
      const len = Number(lenBig);
      const slice = bytes.subarray(offset, offset + len);
      offset += len;
      try {
        return textDecoder.decode(slice);
      } catch {
        throw new TypeError("Invalid UTF-8 sequence in DAG-CBOR text string");
      }
    }
    if (major === 4) {
      const countBig = readArgument(ai);
      if (countBig > BigInt(bytes.length - offset)) {
        throw new TypeError(`DAG-CBOR array count ${countBig} exceeds remaining ${bytes.length - offset} byte(s)`);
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
      if (countBig > BigInt(Math.floor((bytes.length - offset) / 2))) {
        throw new TypeError(`DAG-CBOR map count ${countBig} exceeds remaining ${bytes.length - offset} byte(s)`);
      }
      const count = Number(countBig);
      const obj = {};
      let prevKeyUtf8 = null;
      for (let i = 0; i < count; i++) {
        ensureAvailable(1);
        const keyInitial = bytes[offset];
        const keyMajor = keyInitial >>> 5;
        if (keyMajor !== 3) {
          throw new TypeError(`DAG-CBOR map keys must be UTF-8 strings (got major type ${keyMajor})`);
        }
        offset++; // consume keyInitial
        const keyLenBig = readArgument(keyInitial & 0x1f);
        if (keyLenBig > BigInt(bytes.length - offset)) {
          throw new TypeError("DAG-CBOR map key length exceeds remaining buffer");
        }
        const keyLen = Number(keyLenBig);
        const keyUtf8 = bytes.subarray(offset, offset + keyLen);
        offset += keyLen;
        if (prevKeyUtf8 !== null && compareDagCborMapKeys(prevKeyUtf8, keyUtf8) >= 0) {
          throw new TypeError("Non-canonical or duplicate DAG-CBOR map key order");
        }
        prevKeyUtf8 = keyUtf8;

        let keyStr;
        try {
          keyStr = textDecoder.decode(keyUtf8);
        } catch {
          throw new TypeError("Invalid UTF-8 in DAG-CBOR map key");
        }
        const v = decodeNext();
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
      if (tagBig !== BigInt(DAG_CBOR_CID_TAG)) {
        throw new TypeError(`DAG-CBOR forbids CBOR tag ${tagBig.toString()}; only CID tag 42 is permitted`);
      }
      ensureAvailable(1);
      const cidInitial = bytes[offset++];
      const cidMajor = cidInitial >>> 5;
      if (cidMajor !== 2) {
        throw new TypeError("DAG-CBOR tag 42 must wrap a definite-length byte string");
      }
      const cidLenBig = readArgument(cidInitial & 0x1f);
      if (cidLenBig > BigInt(bytes.length - offset)) {
        throw new TypeError("DAG-CBOR tag 42 byte string exceeds remaining input buffer");
      }
      const cidLen = Number(cidLenBig);
      const cidWire = bytes.subarray(offset, offset + cidLen);
      offset += cidLen;
      if (cidWire.length < 2 || cidWire[0] !== 0x00 || cidWire[1] === 0x00) {
        throw new TypeError("DAG-CBOR tag 42 requires leading 0x00 binary multibase prefix and non-empty CID bytes");
      }
      return new DagCborCid(cidWire.slice(1));
    }
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
      if (ai === 23) {
        throw new TypeError("DAG-CBOR forbids undefined simple value (0xf7)");
      }
      if (ai === 25 || ai === 26) {
        throw new TypeError("DAG-CBOR forbids float16 and float32; floats must be 64-bit IEEE 754 float64 (0xfb)");
      }
      if (ai === 27) {
        ensureAvailable(8);
        const val = dv.getFloat64(offset, false);
        offset += 8;
        if (!Number.isFinite(val)) {
          throw new TypeError("DAG-CBOR forbids NaN and Infinity in float64");
        }
        if (Object.is(val, -0)) {
          throw new TypeError("DAG-CBOR forbids negative zero float64 (0xfb8000000000000000)");
        }
        return val;
      }
      throw new TypeError(`Unsupported simple/float additional info ${ai} in DAG-CBOR`);
    }
    throw new TypeError(`Invalid CBOR major type ${major}`);
  }

  const value = decodeNext();
  if (offset !== bytes.length) {
    throw new TypeError(`Trailing ${bytes.length - offset} byte(s) after root DAG-CBOR item`);
  }
  return value;
}

export function dagCborSha256Hex(value) {
  return createHash("sha256").update(encodeDagCbor(value)).digest("hex");
}
