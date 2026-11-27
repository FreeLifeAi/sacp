// SPDX-License-Identifier: Apache-2.0
// Capability-Delegation & Execution Receipt Prototype Adapter over SACP (`ucan_jwt_prototype_v0`)
// Implements W3C `did:key:z6Mk...` delegated capability DAGs (`prf` recursive verification with cycle guard),
// single-schema Ethereum EIP-712 `AgentInvocation` digests (Keccak-256 verified against FIPS/EIP-712 vectors),
// executor Ed25519 receipt signatures binding WebAuthn assertion digests, software-synthesized P-256 WebAuthn
// assertions with ASN.1 DER <-> IEEE P1363 conversion and low-S canonical enforcement, explicit asset schemas
// (`attoFIL` vs `USDFC`), and stateful `ExecutionBudgetLedger` replay/cumulative-spend enforcement.
// Note: Custom JWT-shaped capability prototype (`ucan_jwt_prototype_v0`); upstream UCAN 1.0 DAG-CBOR `varsig`
// envelopes, EVM `secp256k1` wallet signing, and hardware FIDO2 attestation are separate roadmap items.

import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify
} from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { cborSha256Hex, encodeCanonicalCbor } from "../cbor.mjs";
import {
  decodeDidKeyEd25519,
  generateDeterministicEd25519Identity,
  importEd25519PublicKeyFromX,
  packSacpJumbf,
  sha256Hex,
  verifySacpJumbf
} from "../jumbf.mjs";

const textEncoder = new TextEncoder();
const MAX_UINT256 = (1n << 256n) - 1n;

export const UCAN_PROTOTYPE_TOKEN_FORMAT = "ucan_jwt_prototype_v0";

export const SUPPORTED_SPEND_ASSETS = Object.freeze({
  attoFIL: Object.freeze({ asset: "attoFIL", kind: "native", chainId: 314, decimals: 18 }),
  USDFC: Object.freeze({ asset: "USDFC", kind: "erc20", chainId: 314, decimals: 18 })
});

// ============================================================================
// NIST P-256 Curve Constants, ASN.1 DER <-> IEEE P1363, Low-S & RFC 6979
// ============================================================================
const P256_FIELD_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_CURVE_A = P256_FIELD_P - 3n;
const P256_GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
const P256_GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;
export const P256_CURVE_ORDER_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
export const P256_HALF_ORDER_N = P256_CURVE_ORDER_N >> 1n;

function modPos(a, m) {
  return ((a % m) + m) % m;
}

function modInv(a, m) {
  let [oldR, r] = [modPos(a, m), m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) {
    throw new Error("Modular inverse does not exist");
  }
  return modPos(oldS, m);
}

function p256PointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2) {
    if (modPos(y1 + y2, P256_FIELD_P) === 0n) return null;
    const lam = modPos((3n * x1 * x1 + P256_CURVE_A) * modInv(2n * y1, P256_FIELD_P), P256_FIELD_P);
    const x3 = modPos(lam * lam - 2n * x1, P256_FIELD_P);
    const y3 = modPos(lam * (x1 - x3) - y1, P256_FIELD_P);
    return [x3, y3];
  }
  const lam = modPos((y2 - y1) * modInv(x2 - x1, P256_FIELD_P), P256_FIELD_P);
  const x3 = modPos(lam * lam - x1 - x2, P256_FIELD_P);
  const y3 = modPos(lam * (x1 - x3) - y1, P256_FIELD_P);
  return [x3, y3];
}

function p256ScalarMultBase(kScalar) {
  let result = null;
  let addend = [P256_GX, P256_GY];
  let n = kScalar;
  while (n > 0n) {
    if (n & 1n) result = p256PointAdd(result, addend);
    addend = p256PointAdd(addend, addend);
    n >>= 1n;
  }
  return result;
}

function bigIntTo32Bytes(n) {
  return new Uint8Array(Buffer.from(n.toString(16).padStart(64, "0"), "hex"));
}

function bytesToBigInt(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (u8.byteLength === 0) return 0n;
  return BigInt("0x" + Buffer.from(u8).toString("hex"));
}

/**
 * Checks whether a 64-byte IEEE P1363 P-256 signature `(r || s)` satisfies
 * `1 <= r < N` and canonical low-S `1 <= s <= N / 2`.
 */
export function isCanonicalLowSP256P1363(sigP1363Bytes) {
  const u8 = sigP1363Bytes instanceof Uint8Array ? sigP1363Bytes : new Uint8Array(sigP1363Bytes);
  if (u8.byteLength !== 64) return false;
  const r = bytesToBigInt(u8.subarray(0, 32));
  const s = bytesToBigInt(u8.subarray(32, 64));
  return r >= 1n && r < P256_CURVE_ORDER_N && s >= 1n && s <= P256_HALF_ORDER_N;
}

/**
 * Normalizes a valid 64-byte IEEE P1363 P-256 signature `(r || s)` into canonical low-S form (`s <= N / 2`).
 */
export function normalizeP256P1363LowS(sigP1363Bytes) {
  const u8 = sigP1363Bytes instanceof Uint8Array ? sigP1363Bytes : new Uint8Array(sigP1363Bytes);
  if (u8.byteLength !== 64) {
    throw new Error(`Invalid P-256 P1363 signature length ${u8.byteLength}`);
  }
  const r = bytesToBigInt(u8.subarray(0, 32));
  let s = bytesToBigInt(u8.subarray(32, 64));
  if (r < 1n || r >= P256_CURVE_ORDER_N || s < 1n || s >= P256_CURVE_ORDER_N) {
    throw new Error("P-256 signature scalar r or s out of range [1, N-1]");
  }
  if (s > P256_HALF_ORDER_N) {
    s = P256_CURVE_ORDER_N - s;
  }
  const out = new Uint8Array(64);
  out.set(bigIntTo32Bytes(r), 0);
  out.set(bigIntTo32Bytes(s), 32);
  return out;
}

function encodeDerUnsignedInteger(raw32Bytes) {
  let start = 0;
  while (start < raw32Bytes.length - 1 && raw32Bytes[start] === 0x00) {
    start++;
  }
  const trimmed = raw32Bytes.subarray(start);
  const needsZeroPad = (trimmed[0] & 0x80) !== 0;
  const bodyLen = trimmed.length + (needsZeroPad ? 1 : 0);
  const out = new Uint8Array(2 + bodyLen);
  out[0] = 0x02;
  out[1] = bodyLen;
  if (needsZeroPad) {
    out[2] = 0x00;
    out.set(trimmed, 3);
  } else {
    out.set(trimmed, 2);
  }
  return out;
}

function decodeDerUnsignedInteger32(derBytes, offset) {
  if (offset + 2 > derBytes.length || derBytes[offset] !== 0x02) {
    throw new Error("Malformed ASN.1 DER ECDSA INTEGER tag");
  }
  const len = derBytes[offset + 1];
  if (len === 0 || len > 33 || offset + 2 + len > derBytes.length) {
    throw new Error("Invalid ASN.1 DER ECDSA INTEGER length");
  }
  const body = derBytes.subarray(offset + 2, offset + 2 + len);
  if ((body[0] & 0x80) !== 0) {
    throw new Error("Negative ASN.1 DER ECDSA INTEGER forbidden");
  }
  if (body.length > 1 && body[0] === 0x00 && (body[1] & 0x80) === 0) {
    throw new Error("Non-minimal leading zero in ASN.1 DER ECDSA INTEGER");
  }
  const raw = body[0] === 0x00 ? body.subarray(1) : body;
  if (raw.length > 32) {
    throw new Error("ASN.1 DER ECDSA INTEGER exceeds 32 bytes");
  }
  const out32 = new Uint8Array(32);
  out32.set(raw, 32 - raw.length);
  const val = bytesToBigInt(out32);
  if (val < 1n || val >= P256_CURVE_ORDER_N) {
    throw new Error("ASN.1 DER ECDSA scalar out of curve bounds [1, N-1]");
  }
  return { bytes32: out32, nextOffset: offset + 2 + len };
}

/**
 * Converts a 64-byte IEEE P1363 `(r || s)` P-256 signature to strict minimal ASN.1 DER `SEQUENCE { r, s }`.
 */
export function p256P1363ToDer(sigP1363Bytes) {
  const u8 = sigP1363Bytes instanceof Uint8Array ? sigP1363Bytes : new Uint8Array(sigP1363Bytes);
  if (u8.byteLength !== 64) {
    throw new Error(`Expected 64-byte P1363 signature, got ${u8.byteLength}`);
  }
  const rVal = bytesToBigInt(u8.subarray(0, 32));
  const sVal = bytesToBigInt(u8.subarray(32, 64));
  if (rVal < 1n || rVal >= P256_CURVE_ORDER_N || sVal < 1n || sVal >= P256_CURVE_ORDER_N) {
    throw new Error("P-256 signature scalar out of range [1, N-1]");
  }
  const rDer = encodeDerUnsignedInteger(u8.subarray(0, 32));
  const sDer = encodeDerUnsignedInteger(u8.subarray(32, 64));
  const seqLen = rDer.length + sDer.length;
  const out = new Uint8Array(2 + seqLen);
  out[0] = 0x30;
  out[1] = seqLen;
  out.set(rDer, 2);
  out.set(sDer, 2 + rDer.length);
  return out;
}

/**
 * Converts a strict minimal ASN.1 DER P-256 ECDSA signature (as emitted by WebAuthn authenticators)
 * into a 64-byte IEEE P1363 `(r || s)` byte array.
 */
export function p256DerToP1363(derSigBytes) {
  const u8 = derSigBytes instanceof Uint8Array ? derSigBytes : new Uint8Array(derSigBytes);
  if (u8.byteLength < 8 || u8.byteLength > 72 || u8[0] !== 0x30) {
    throw new Error("Malformed ASN.1 DER ECDSA SEQUENCE header");
  }
  const seqLen = u8[1];
  if (seqLen + 2 !== u8.byteLength) {
    throw new Error("ASN.1 DER ECDSA SEQUENCE length mismatch or trailing bytes");
  }
  const rDecoded = decodeDerUnsignedInteger32(u8, 2);
  const sDecoded = decodeDerUnsignedInteger32(u8, rDecoded.nextOffset);
  if (sDecoded.nextOffset !== u8.byteLength) {
    throw new Error("Trailing bytes inside ASN.1 DER ECDSA SEQUENCE");
  }
  const out = new Uint8Array(64);
  out.set(rDecoded.bytes32, 0);
  out.set(sDecoded.bytes32, 32);
  return out;
}

function rfc6979SignLowSP256(privateScalarD, messageBytes) {
  const h1 = createHash("sha256").update(messageBytes).digest();
  const xBytes = Buffer.from(bigIntTo32Bytes(privateScalarD));
  const h1ModBytes = Buffer.from(bigIntTo32Bytes(bytesToBigInt(h1) % P256_CURVE_ORDER_N));
  let v = Buffer.alloc(32, 0x01);
  let kHmac = Buffer.alloc(32, 0x00);
  const hmacSha256 = (key, data) => createHmac("sha256", key).update(data).digest();

  kHmac = hmacSha256(kHmac, Buffer.concat([v, Buffer.from([0x00]), xBytes, h1ModBytes]));
  v = hmacSha256(kHmac, v);
  kHmac = hmacSha256(kHmac, Buffer.concat([v, Buffer.from([0x01]), xBytes, h1ModBytes]));
  v = hmacSha256(kHmac, v);

  while (true) {
    v = hmacSha256(kHmac, v);
    const kCandidate = bytesToBigInt(v);
    if (kCandidate >= 1n && kCandidate < P256_CURVE_ORDER_N) {
      const pt = p256ScalarMultBase(kCandidate);
      const r = pt[0] % P256_CURVE_ORDER_N;
      if (r !== 0n) {
        const z = bytesToBigInt(h1);
        let s = modPos(modInv(kCandidate, P256_CURVE_ORDER_N) * (z + r * privateScalarD), P256_CURVE_ORDER_N);
        if (s !== 0n) {
          if (s > P256_HALF_ORDER_N) {
            s = P256_CURVE_ORDER_N - s;
          }
          const out = new Uint8Array(64);
          out.set(bigIntTo32Bytes(r), 0);
          out.set(bigIntTo32Bytes(s), 32);
          return out;
        }
      }
    }
    kHmac = hmacSha256(kHmac, Buffer.concat([v, Buffer.from([0x00])]));
    v = hmacSha256(kHmac, v);
  }
}

// ============================================================================
// Pure-JS Keccak-256 (Ethereum pre-NIST 0x01 padding, verified vs official vectors)
// ============================================================================
const KECCAK_ROUNDS = 24;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
];
const KECCAK_ROTC = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
];
const KECCAK_PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
];
const MASK_64 = 0xffffffffffffffffn;

function rotl64(x, n) {
  const s = BigInt(n);
  return ((x << s) | ((x & MASK_64) >> (64n - s))) & MASK_64;
}

function keccakF1600(state) {
  const bc = new Array(5);
  for (let r = 0; r < KECCAK_ROUNDS; r++) {
    for (let i = 0; i < 5; i++) {
      bc[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
    }
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (let j = 0; j < 25; j += 5) {
        state[j + i] = (state[j + i] ^ t) & MASK_64;
      }
    }
    let t = state[1];
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i];
      const tmp = state[j];
      state[j] = rotl64(t, KECCAK_ROTC[i]);
      t = tmp;
    }
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) bc[i] = state[j + i];
      for (let i = 0; i < 5; i++) {
        state[j + i] = (state[j + i] ^ ((~bc[(i + 1) % 5] & MASK_64) & bc[(i + 2) % 5])) & MASK_64;
      }
    }
    state[0] = (state[0] ^ KECCAK_RC[r]) & MASK_64;
  }
}

export function keccak256Bytes(input) {
  const raw = typeof input === "string"
    ? textEncoder.encode(input)
    : new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  const rate = 136;
  const state = new Array(25).fill(0n);

  const paddedLen = Math.ceil((raw.length + 1) / rate) * rate;
  const buf = new Uint8Array(paddedLen);
  buf.set(raw, 0);
  buf[raw.length] ^= 0x01;
  buf[paddedLen - 1] ^= 0x80;

  const dv = new DataView(buf.buffer);
  for (let offset = 0; offset < paddedLen; offset += rate) {
    for (let i = 0; i < 17; i++) {
      state[i] = (state[i] ^ dv.getBigUint64(offset + i * 8, true)) & MASK_64;
    }
    keccakF1600(state);
  }

  const out = new Uint8Array(32);
  const outDv = new DataView(out.buffer);
  for (let i = 0; i < 4; i++) {
    outDv.setBigUint64(i * 8, state[i], true);
  }
  return out;
}

export function keccak256Hex(input) {
  return "0x" + Buffer.from(keccak256Bytes(input)).toString("hex");
}

export function encodeUint256Word(nBigOrNum) {
  let v;
  if (typeof nBigOrNum === "bigint") {
    v = nBigOrNum;
  } else if (typeof nBigOrNum === "number") {
    if (!Number.isSafeInteger(nBigOrNum) || Object.is(nBigOrNum, -0)) {
      throw new TypeError(
        `EIP-712 uint256 number must be a safe integer (got ${String(nBigOrNum)}); pass BigInt or decimal string`
      );
    }
    v = BigInt(nBigOrNum);
  } else if (typeof nBigOrNum === "string") {
    if (!/^[0-9]+$/.test(nBigOrNum)) {
      throw new TypeError(`EIP-712 uint256 string must be a base-10 unsigned integer (got '${nBigOrNum}')`);
    }
    v = BigInt(nBigOrNum);
  } else {
    throw new TypeError(`EIP-712 uint256 requires bigint, safe integer, or decimal string (got ${typeof nBigOrNum})`);
  }
  if (v < 0n || v > MAX_UINT256) {
    throw new RangeError(`EIP-712 uint256 value out of bounds [0, 2^256-1]: ${v.toString()}`);
  }
  const out = new Uint8Array(32);
  let rem = v;
  for (let i = 31; i >= 0 && rem > 0n; i--) {
    out[i] = Number(rem & 0xffn);
    rem >>= 8n;
  }
  return out;
}

function concatBytes(arrays) {
  let len = 0;
  for (const a of arrays) len += a.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

/**
 * Verifies the local Keccak-256 and EIP-712 encoder against the canonical `Mail` typed-data
 * reference vector from the official Ethereum EIP-712 specification.
 */
export function verifyOfficialEip712MailVector() {
  const addrWord = (hexAddr) => {
    const w = new Uint8Array(32);
    w.set(Buffer.from(hexAddr.replace(/^0x/i, ""), "hex"), 12);
    return w;
  };
  const domainType = keccak256Bytes(
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
  );
  const domainSep = keccak256Bytes(concatBytes([
    domainType,
    keccak256Bytes("Ether Mail"),
    keccak256Bytes("1"),
    encodeUint256Word(1),
    addrWord("0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC")
  ]));
  const personType = keccak256Bytes("Person(string name,address wallet)");
  const mailType = keccak256Bytes("Mail(Person from,Person to,string contents)Person(string name,address wallet)");
  const fromHash = keccak256Bytes(concatBytes([
    personType,
    keccak256Bytes("Cow"),
    addrWord("0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826")
  ]));
  const toHash = keccak256Bytes(concatBytes([
    personType,
    keccak256Bytes("Bob"),
    addrWord("0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB")
  ]));
  const structHash = keccak256Bytes(concatBytes([
    mailType,
    fromHash,
    toHash,
    keccak256Bytes("Hello, Bob!")
  ]));
  const digest = keccak256Bytes(concatBytes([new Uint8Array([0x19, 0x01]), domainSep, structHash]));

  const domainSeparatorHex = "0x" + Buffer.from(domainSep).toString("hex");
  const structHashHex = "0x" + Buffer.from(structHash).toString("hex");
  const digestHex = "0x" + Buffer.from(digest).toString("hex");

  return {
    passed: (
      keccak256Hex("") === "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470" &&
      keccak256Hex("abc") === "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45" &&
      domainSeparatorHex === "0xf2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f" &&
      structHashHex === "0xc52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e" &&
      digestHex === "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2"
    ),
    domainSeparatorHex,
    structHashHex,
    digestHex
  };
}

/**
 * Single-schema EIP-712 typed-data digest prototype (`AgentInvocation`).
 * Hashes `\x19\x01 || domainSeparator || structHash` binding `tokenDigest`, `resource`, `action`,
 * `toolName`, `spendAsset`, `spendAmount`, `inputSha256`, `outputSha256`, and `expiresAtUnix`.
 * Note: In this v0.1.1 prototype, the resulting digest is signed by the executor's Ed25519 key
 * (and optional WebAuthn P-256 assertion), rather than an EVM `secp256k1` wallet signature.
 */
export function computeEip712InvocationDigest({
  chainId = 314,
  verifyingContract = "0x5ac0000000000000000000000000000000000314",
  tokenDigest,
  ucanCid = undefined,
  nonce = "inv-default",
  resource,
  action,
  toolName,
  spendAsset = "attoFIL",
  spendAmount = undefined,
  spendAttoFil = 0n,
  inputSha256Hex,
  outputSha256Hex,
  expiresAtUnix
}) {
  const effectiveTokenDigest = String(tokenDigest ?? ucanCid ?? "");
  if (!effectiveTokenDigest) {
    throw new Error("computeEip712InvocationDigest requires tokenDigest");
  }
  if (typeof nonce !== "string" || nonce.length === 0) {
    throw new Error("computeEip712InvocationDigest requires a non-empty string nonce");
  }
  if (typeof resource !== "string" || typeof action !== "string" || typeof toolName !== "string") {
    throw new TypeError("computeEip712InvocationDigest requires string resource, action, and toolName");
  }
  if (typeof verifyingContract !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(verifyingContract)) {
    throw new TypeError(
      `EIP-712 verifyingContract must be a 0x-prefixed 20-byte hex address (got '${String(verifyingContract)}')`
    );
  }
  if (typeof inputSha256Hex !== "string" || !/^(?:0x)?[0-9a-fA-F]{64}$/.test(inputSha256Hex)) {
    throw new TypeError("EIP-712 inputSha256 must be an exact 32-byte (64-hex-char) digest");
  }
  if (typeof outputSha256Hex !== "string" || !/^(?:0x)?[0-9a-fA-F]{64}$/.test(outputSha256Hex)) {
    throw new TypeError("EIP-712 outputSha256 must be an exact 32-byte (64-hex-char) digest");
  }
  const effectiveSpendAmount = spendAmount !== undefined ? spendAmount : spendAttoFil;
  if (!Object.hasOwn(SUPPORTED_SPEND_ASSETS, spendAsset)) {
    throw new Error(`Unsupported spendAsset '${String(spendAsset)}'`);
  }

  const domainTypeHash = keccak256Bytes(
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
  );
  const contractWord = new Uint8Array(32);
  contractWord.set(Buffer.from(verifyingContract.slice(2), "hex"), 12);

  const domainSeparator = keccak256Bytes(concatBytes([
    domainTypeHash,
    keccak256Bytes("FreeLife.SACP.UCAN.Bridge"),
    keccak256Bytes("1"),
    encodeUint256Word(chainId),
    contractWord
  ]));

  const invocationTypeHash = keccak256Bytes(
    "AgentInvocation(string tokenDigest,string nonce,string resource,string action,string toolName,string spendAsset,uint256 spendAmount,bytes32 inputSha256,bytes32 outputSha256,uint256 expiresAtUnix)"
  );
  const inputBytes32 = Buffer.from(inputSha256Hex.replace(/^0x/i, ""), "hex");
  const outputBytes32 = Buffer.from(outputSha256Hex.replace(/^0x/i, ""), "hex");

  const structHash = keccak256Bytes(concatBytes([
    invocationTypeHash,
    keccak256Bytes(effectiveTokenDigest),
    keccak256Bytes(nonce),
    keccak256Bytes(resource),
    keccak256Bytes(action),
    keccak256Bytes(toolName),
    keccak256Bytes(spendAsset),
    encodeUint256Word(effectiveSpendAmount),
    new Uint8Array(inputBytes32),
    new Uint8Array(outputBytes32),
    encodeUint256Word(expiresAtUnix)
  ]));

  const digestBytes = keccak256Bytes(concatBytes([
    new Uint8Array([0x19, 0x01]),
    domainSeparator,
    structHash
  ]));

  return {
    schemaScope: "single_schema_eip712_digest_prototype",
    domainSeparatorHex: "0x" + Buffer.from(domainSeparator).toString("hex"),
    structHashHex: "0x" + Buffer.from(structHash).toString("hex"),
    eip712DigestBytes: digestBytes,
    eip712DigestHex: "0x" + Buffer.from(digestBytes).toString("hex")
  };
}

// ============================================================================
// Software-Synthesized WebAuthn P-256 Passkey Assertions, DER/P1363 & Low-S
// ============================================================================
export function computeWebAuthnJwkSha256(jwk) {
  if (!jwk || jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y) {
    throw new Error("Invalid WebAuthn P-256 JWK");
  }
  return cborSha256Hex({ crv: "P-256", kty: "EC", x: String(jwk.x), y: String(jwk.y) });
}

export function computeWebAuthnAssertionSha256(assertion) {
  if (!assertion || typeof assertion !== "object") return "none";
  return cborSha256Hex({
    credentialId: String(assertion.credentialId || ""),
    rpId: String(assertion.rpId || ""),
    origin: String(assertion.origin || ""),
    publicKeyJwkSha256: computeWebAuthnJwkSha256(assertion.publicKeyJwk),
    authenticatorDataB64u: String(assertion.authenticatorDataB64u || ""),
    clientDataJSONB64u: String(assertion.clientDataJSONB64u || ""),
    signatureP1363B64u: String(assertion.signatureP1363B64u || "")
  });
}

/**
 * Generates a software P-256 keypair for WebAuthn assertion testing.
 * Note: Software-synthesized test keypair, not a hardware-attested FIDO2 authenticator.
 */
export function generateWebAuthnP256Identity(credentialId = "synthetic-p256-passkey-01") {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const pubJwk = publicKey.export({ format: "jwk" });
  const privJwk = privateKey.export({ format: "jwk" });
  const publicKeyJwk = { kty: "EC", crv: "P-256", x: pubJwk.x, y: pubJwk.y };
  return {
    credentialId,
    synthesizedSoftwareKey: true,
    kty: "EC",
    crv: "P-256",
    x: pubJwk.x,
    y: pubJwk.y,
    d: privJwk.d,
    publicKeyJwk,
    jwkSha256: computeWebAuthnJwkSha256(publicKeyJwk),
    publicKey,
    privateKey
  };
}

/**
 * Generates a reproducible software P-256 keypair from a deterministic seed label for test fixtures.
 */
export function generateDeterministicWebAuthnP256Identity(
  credentialId = "synthetic-p256-passkey-01",
  seedLabel = credentialId
) {
  const seedHash = createHash("sha256").update(`sacp.deterministic.p256.v1:${String(seedLabel)}`).digest();
  const scalarD = (bytesToBigInt(seedHash) % (P256_CURVE_ORDER_N - 1n)) + 1n;
  const [qx, qy] = p256ScalarMultBase(scalarD);
  const xB64u = Buffer.from(bigIntTo32Bytes(qx)).toString("base64url");
  const yB64u = Buffer.from(bigIntTo32Bytes(qy)).toString("base64url");
  const dB64u = Buffer.from(bigIntTo32Bytes(scalarD)).toString("base64url");
  const publicKeyJwk = { kty: "EC", crv: "P-256", x: xB64u, y: yB64u };
  const publicKey = createPublicKey({ key: publicKeyJwk, format: "jwk" });
  const privateKey = createPrivateKey({ key: { ...publicKeyJwk, d: dB64u }, format: "jwk" });

  return {
    credentialId,
    synthesizedSoftwareKey: true,
    kty: "EC",
    crv: "P-256",
    x: xB64u,
    y: yB64u,
    d: dB64u,
    publicKeyJwk,
    jwkSha256: computeWebAuthnJwkSha256(publicKeyJwk),
    publicKey,
    privateKey
  };
}

/**
 * Produces a deterministic software-synthesized WebAuthn P-256 assertion (RFC 6979 low-S canonical)
 * emitting both IEEE P1363 (`signatureP1363B64u`) and ASN.1 DER (`signatureDerB64u`) encodings.
 */
export function signWebAuthnAssertion({
  p256Signer,
  challengeBytes,
  rpId = "sacp.freelifeai.local",
  origin = "https://sacp.freelifeai.local",
  flags = 0x05,
  signCount = 1
}) {
  const rpIdHash = createHash("sha256").update(rpId).digest();
  const flagsAndCount = Buffer.alloc(5);
  flagsAndCount[0] = flags & 0xff;
  flagsAndCount.writeUInt32BE(signCount >>> 0, 1);
  const authenticatorData = Buffer.concat([rpIdHash, flagsAndCount]);

  const clientDataObj = {
    type: "webauthn.get",
    challenge: Buffer.from(challengeBytes).toString("base64url"),
    origin,
    crossOrigin: false
  };
  const clientDataJSON = Buffer.from(JSON.stringify(clientDataObj), "utf8");
  const clientDataHash = createHash("sha256").update(clientDataJSON).digest();
  const signedPayload = Buffer.concat([authenticatorData, clientDataHash]);

  const dB64u = p256Signer.d || p256Signer.privateKey?.export({ format: "jwk" })?.d;
  if (!dB64u) {
    throw new Error("signWebAuthnAssertion requires P-256 private scalar d");
  }
  const scalarD = bytesToBigInt(Buffer.from(dB64u, "base64url"));
  const sigP1363 = rfc6979SignLowSP256(scalarD, signedPayload);
  const sigDer = p256P1363ToDer(sigP1363);
  const publicKeyJwk = { kty: "EC", crv: "P-256", x: p256Signer.x, y: p256Signer.y };

  return {
    credentialId: p256Signer.credentialId || "synthetic-p256-passkey-01",
    assertionKind: "software_synthesized_webauthn_p256_test_assertion",
    rpId,
    origin,
    publicKeyJwk,
    publicKeyJwkSha256: computeWebAuthnJwkSha256(publicKeyJwk),
    authenticatorDataB64u: authenticatorData.toString("base64url"),
    clientDataJSONB64u: clientDataJSON.toString("base64url"),
    signatureP1363B64u: Buffer.from(sigP1363).toString("base64url"),
    signatureDerB64u: Buffer.from(sigDer).toString("base64url")
  };
}

export function verifyWebAuthnAssertion({
  assertion,
  expectedChallengeBytes,
  expectedRpId = "sacp.freelifeai.local",
  expectedOrigin = "https://sacp.freelifeai.local",
  expectedJwkSha256 = null,
  expectedCredentialId = null,
  requireUserVerification = false
}) {
  try {
    if (!assertion || !assertion.publicKeyJwk) {
      return { valid: false, reason: "missing_webauthn_assertion_or_jwk" };
    }
    if (expectedCredentialId && assertion.credentialId !== expectedCredentialId) {
      return { valid: false, reason: "webauthn_credential_id_mismatch" };
    }
    const actualJwkSha = computeWebAuthnJwkSha256(assertion.publicKeyJwk);
    if (expectedJwkSha256 && actualJwkSha !== expectedJwkSha256) {
      return { valid: false, reason: "untrusted_webauthn_public_key" };
    }

    const authenticatorData = Buffer.from(assertion.authenticatorDataB64u, "base64url");
    const clientDataJSON = Buffer.from(assertion.clientDataJSONB64u, "base64url");

    let signatureP1363;
    if (assertion.signatureP1363B64u) {
      signatureP1363 = new Uint8Array(Buffer.from(assertion.signatureP1363B64u, "base64url"));
      if (assertion.signatureDerB64u) {
        const fromDer = p256DerToP1363(Buffer.from(assertion.signatureDerB64u, "base64url"));
        if (!Buffer.from(signatureP1363).equals(Buffer.from(fromDer))) {
          return { valid: false, reason: "conflicting_der_and_p1363_webauthn_signatures" };
        }
      }
    } else if (assertion.signatureDerB64u) {
      signatureP1363 = p256DerToP1363(Buffer.from(assertion.signatureDerB64u, "base64url"));
    } else {
      return { valid: false, reason: "missing_webauthn_p256_signature" };
    }

    if (authenticatorData.length < 37) {
      return { valid: false, reason: "short_authenticator_data" };
    }
    if (signatureP1363.byteLength !== 64) {
      return { valid: false, reason: "invalid_p256_p1363_sig_length" };
    }
    if (!isCanonicalLowSP256P1363(signatureP1363)) {
      return { valid: false, reason: "non_canonical_high_s_p256_signature" };
    }

    const expectedRpHash = createHash("sha256").update(expectedRpId).digest();
    if (!authenticatorData.subarray(0, 32).equals(expectedRpHash)) {
      return { valid: false, reason: "rp_id_hash_mismatch" };
    }
    if ((authenticatorData[32] & 0x01) === 0) {
      return { valid: false, reason: "user_presence_flag_missing" };
    }
    if (requireUserVerification && (authenticatorData[32] & 0x04) === 0) {
      return { valid: false, reason: "user_verification_flag_missing" };
    }

    const clientData = JSON.parse(clientDataJSON.toString("utf8"));
    const expectedChalB64u = Buffer.from(expectedChallengeBytes).toString("base64url");
    if (clientData.type !== "webauthn.get") {
      return { valid: false, reason: "webauthn_invalid_type" };
    }
    if (clientData.challenge !== expectedChalB64u) {
      return { valid: false, reason: "webauthn_challenge_mismatch" };
    }
    if (clientData.origin !== expectedOrigin) {
      return { valid: false, reason: "webauthn_origin_mismatch" };
    }
    if (clientData.crossOrigin === true) {
      return { valid: false, reason: "webauthn_cross_origin_forbidden" };
    }

    const clientDataHash = createHash("sha256").update(clientDataJSON).digest();
    const signedPayload = Buffer.concat([authenticatorData, clientDataHash]);
    const pubKey = createPublicKey({
      key: assertion.publicKeyJwk,
      format: "jwk"
    });
    const ok = verify("sha256", signedPayload, { key: pubKey, dsaEncoding: "ieee-p1363" }, Buffer.from(signatureP1363));
    return ok
      ? { valid: true, reason: "webauthn_p256_verified", jwkSha256: actualJwkSha }
      : { valid: false, reason: "webauthn_p256_sig_invalid" };
  } catch (err) {
    return { valid: false, reason: `webauthn_error:${err.message}` };
  }
}

// ============================================================================
// Segment-Safe Resource Wildcard, Asset Schema & Capability Attenuation
// ============================================================================
export function hasPathTraversal(uriStr) {
  if (typeof uriStr !== "string" || uriStr.length === 0) return true;
  if (uriStr.includes("..")) return true;
  const decoded = (() => {
    try { return decodeURIComponent(uriStr); } catch { return ".."; }
  })();
  return decoded.includes("..");
}

export function checkResourceScopeMatch(grantedWith, targetWith) {
  if (hasPathTraversal(grantedWith) || hasPathTraversal(targetWith)) {
    return false;
  }
  if (grantedWith === "*") {
    return true;
  }
  if (grantedWith.endsWith("/*")) {
    const base = grantedWith.slice(0, -2);
    return targetWith === base || targetWith === grantedWith || targetWith.startsWith(base + "/");
  }
  return targetWith === grantedWith;
}

function extractCapabilitySpendPolicy(nb = {}) {
  const hasAttoFil = nb.maxSpendAttoFil !== undefined;
  const hasGeneric = nb.maxSpendAmount !== undefined;
  if (!hasAttoFil && !hasGeneric) {
    return { constrained: false, spendAsset: nb.spendAsset || null, maxAmount: null };
  }
  const spendAsset = nb.spendAsset || "attoFIL";
  if (!Object.hasOwn(SUPPORTED_SPEND_ASSETS, spendAsset)) {
    return { invalid: true, reason: "unsupported_capability_spend_asset" };
  }
  if (hasAttoFil && spendAsset !== "attoFIL") {
    return { invalid: true, reason: "conflicting_attofil_cap_and_spend_asset" };
  }
  let maxAmount;
  try {
    maxAmount = BigInt(hasGeneric ? nb.maxSpendAmount : nb.maxSpendAttoFil);
  } catch {
    return { invalid: true, reason: "invalid_capability_max_spend_integer" };
  }
  if (maxAmount < 0n || maxAmount > MAX_UINT256) {
    return { invalid: true, reason: "capability_max_spend_out_of_range" };
  }
  return { constrained: true, spendAsset, maxAmount };
}

export function checkCapabilityAttenuation(parentCap, childCap) {
  if (!parentCap || !childCap) {
    return { ok: false, reason: "missing_capability_entry" };
  }
  if (!checkResourceScopeMatch(parentCap.with, childCap.with)) {
    return { ok: false, reason: "resource_scope_or_traversal_escalation" };
  }
  if (parentCap.can !== "*" && childCap.can !== parentCap.can) {
    return { ok: false, reason: "capability_action_escalation" };
  }
  const pNb = parentCap.nb || {};
  const cNb = childCap.nb || {};
  if (Array.isArray(pNb.allowedTools)) {
    if (!Array.isArray(cNb.allowedTools) || cNb.allowedTools.some(t => !pNb.allowedTools.includes(t))) {
      return { ok: false, reason: "unauthorized_tool_escalation_in_delegation" };
    }
  }
  const pSpend = extractCapabilitySpendPolicy(pNb);
  const cSpend = extractCapabilitySpendPolicy(cNb);
  if (pSpend.invalid) return { ok: false, reason: pSpend.reason };
  if (cSpend.invalid) return { ok: false, reason: cSpend.reason };

  if (pSpend.spendAsset && cSpend.spendAsset && pSpend.spendAsset !== cSpend.spendAsset) {
    return { ok: false, reason: "spend_asset_mismatch_in_delegation" };
  }
  if (pSpend.constrained) {
    if (!cSpend.constrained || cSpend.spendAsset !== pSpend.spendAsset) {
      return { ok: false, reason: "missing_child_spend_cap_attenuation" };
    }
    if (cSpend.maxAmount > pSpend.maxAmount) {
      return { ok: false, reason: "unauthorized_spend_escalation_in_delegation" };
    }
  }
  return { ok: true };
}

export function computePrototypeTokenDigest(token) {
  return `sha256:${sha256Hex(String(token))}`;
}

export function issueUcanToken({
  issuerSigner,
  audienceDid,
  capabilities,
  expiresAtUnix,
  notBeforeUnix = 1767225600,
  nonce = "ucan-nnc-01",
  facts = [],
  proofTokens = []
}) {
  const issDecoded = decodeDidKeyEd25519(issuerSigner.keyId);
  if (issDecoded.publicKeyX !== issuerSigner.publicKeyX) {
    throw new Error("issuerSigner.keyId did:key does not match issuerSigner.publicKeyX");
  }
  decodeDidKeyEd25519(audienceDid);
  if (!Number.isSafeInteger(expiresAtUnix) || !Number.isSafeInteger(notBeforeUnix)) {
    throw new TypeError("issueUcanToken requires integer notBeforeUnix and expiresAtUnix");
  }

  // Bind `require_webauthn: true` into signed root facts whenever `webauthn_jwk_sha256` is configured
  const normalizedFacts = Array.isArray(facts)
    ? facts.map(f => {
        if (f && typeof f === "object" && typeof f.webauthn_jwk_sha256 === "string") {
          return {
            ...f,
            require_webauthn: f.require_webauthn ?? true
          };
        }
        return f;
      })
    : [];

  const header = {
    alg: "EdDSA",
    typ: "JWT",
    ucv: "0.10.0",
    token_format: UCAN_PROTOTYPE_TOKEN_FORMAT
  };
  const payload = {
    iss: issuerSigner.keyId,
    iss_pub_x: issuerSigner.publicKeyX,
    aud: audienceDid,
    att: capabilities,
    fct: normalizedFacts,
    nbf: notBeforeUnix,
    exp: expiresAtUnix,
    nnc: nonce,
    prf: proofTokens
  };
  const hB64 = Buffer.from(JSON.stringify(header)).toString("base64url");
  const pB64 = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signingInput = `${hB64}.${pB64}`;
  const sig = sign(null, Buffer.from(signingInput, "utf8"), issuerSigner.privateKey).toString("base64url");
  const token = `${signingInput}.${sig}`;
  const prototype_token_digest = computePrototypeTokenDigest(token);

  return {
    token,
    token_format: UCAN_PROTOTYPE_TOKEN_FORMAT,
    prototype_token_digest,
    header,
    payload
  };
}

function parseAndVerifySingleUcanJwt(token) {
  const parts = String(token).split(".");
  if (parts.length !== 3) throw new Error("malformed_ucan_jwt");
  const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
  if (header.alg !== "EdDSA" || header.typ !== "JWT") {
    throw new Error(`unsupported_ucan_jwt_header_alg:${header.alg}`);
  }
  const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  const sigBytes = Buffer.from(parts[2], "base64url");

  // Derive Ed25519 public key directly from W3C `did:key:z6Mk...` in `payload.iss` (never trust raw `iss_pub_x`!)
  const issDid = decodeDidKeyEd25519(payload.iss);
  if (payload.iss_pub_x !== undefined && payload.iss_pub_x !== issDid.publicKeyX) {
    throw new Error("iss_did_key_pub_x_mismatch");
  }
  decodeDidKeyEd25519(payload.aud);

  const pubKey = importEd25519PublicKeyFromX(issDid.publicKeyX);
  const ok = verify(null, Buffer.from(`${parts[0]}.${parts[1]}`, "utf8"), pubKey, sigBytes);
  if (!ok) throw new Error("invalid_ucan_ed25519_signature");
  const prototype_token_digest = computePrototypeTokenDigest(token);
  return {
    header,
    payload,
    issPublicKeyX: issDid.publicKeyX,
    prototype_token_digest
  };
}

function buildReceiptEd25519SigningPreimage(eip712DigestHex, webauthnAssertionSha256) {
  return encodeCanonicalCbor([
    "sacp.ucan.receipt.ed25519.v1",
    String(eip712DigestHex),
    String(webauthnAssertionSha256 || "none")
  ]);
}

export function createUcanExecutionReceipt({
  ucanToken,
  invocation,
  executorEd25519Signer,
  delegatorWebAuthnP256Signer = null,
  webauthnFlags = 0x05,
  validFrom = "2026-01-01T00:00:00Z",
  validUntil = "2028-01-01T00:00:00Z"
}) {
  const execDid = decodeDidKeyEd25519(executorEd25519Signer.keyId);
  if (execDid.publicKeyX !== executorEd25519Signer.publicKeyX) {
    throw new Error("executorEd25519Signer did:key mismatch");
  }

  const parsedLeaf = parseAndVerifySingleUcanJwt(ucanToken);
  const inputSha = sha256Hex(encodeCanonicalCbor(invocation.inputPayload ?? {}));
  const outputSha = sha256Hex(encodeCanonicalCbor(invocation.outputPayload ?? {}));

  const spendAsset = invocation.spendAsset || "attoFIL";
  if (!Object.hasOwn(SUPPORTED_SPEND_ASSETS, spendAsset)) {
    throw new Error(`Unsupported invocation spendAsset '${String(spendAsset)}'`);
  }
  const rawAmount = invocation.spendAmount !== undefined
    ? invocation.spendAmount
    : (invocation.spendAttoFil ?? 0);
  const spendBig = BigInt(rawAmount);
  if (spendBig < 0n || spendBig > MAX_UINT256) {
    throw new RangeError("Invocation spend amount must be non-negative uint256");
  }

  const invocationNonce = invocation.nonce
    ? String(invocation.nonce)
    : `inv-${sha256Hex(`${parsedLeaf.prototype_token_digest}:${invocation.resource}:${invocation.action}:${invocation.toolName}:${spendAsset}:${spendBig.toString()}:${inputSha}:${outputSha}`).slice(0, 24)}`;

  const eip712 = computeEip712InvocationDigest({
    tokenDigest: parsedLeaf.prototype_token_digest,
    nonce: invocationNonce,
    resource: invocation.resource,
    action: invocation.action,
    toolName: invocation.toolName,
    spendAsset,
    spendAmount: spendBig,
    inputSha256Hex: inputSha,
    outputSha256Hex: outputSha,
    expiresAtUnix: parsedLeaf.payload.exp
  });

  const webauthnAssertion = delegatorWebAuthnP256Signer
    ? signWebAuthnAssertion({
        p256Signer: delegatorWebAuthnP256Signer,
        challengeBytes: eip712.eip712DigestBytes,
        flags: webauthnFlags
      })
    : null;
  const webauthnAssertionSha256 = computeWebAuthnAssertionSha256(webauthnAssertion);

  // Bind BOTH `eip712.eip712DigestHex` AND `webauthnAssertionSha256` inside the Ed25519 signature preimage!
  const ed25519Preimage = buildReceiptEd25519SigningPreimage(
    eip712.eip712DigestHex,
    webauthnAssertionSha256
  );
  const ed25519ReceiptSig = sign(
    null,
    Buffer.from(ed25519Preimage),
    executorEd25519Signer.privateKey
  ).toString("base64url");

  const assetMeta = SUPPORTED_SPEND_ASSETS[spendAsset];
  const invocationBody = {
    nonce: invocationNonce,
    resource: invocation.resource,
    action: invocation.action,
    tool_name: invocation.toolName,
    spend_asset: spendAsset,
    spend_asset_kind: assetMeta.kind,
    spend_chain_id: assetMeta.chainId,
    spend_decimals: assetMeta.decimals,
    spend_amount: spendBig.toString(),
    ...(spendAsset === "attoFIL" ? { spend_atto_fil: spendBig.toString() } : {}),
    input_sha256: inputSha,
    output_sha256: outputSha
  };

  const receiptBody = {
    schema: "filecoin.propgf.rfp3.ucan_execution_receipt.v2",
    token_format: UCAN_PROTOTYPE_TOKEN_FORMAT,
    ucan_token: ucanToken,
    prototype_token_digest: parsedLeaf.prototype_token_digest,
    invocation: invocationBody,
    eip712: {
      schema_scope: eip712.schemaScope,
      domain_separator: eip712.domainSeparatorHex,
      struct_hash: eip712.structHashHex,
      digest: eip712.eip712DigestHex
    },
    executor_did: executorEd25519Signer.keyId,
    executor_pub_x: executorEd25519Signer.publicKeyX,
    webauthn_assertion_sha256: webauthnAssertionSha256,
    ed25519_eip712_sig_b64u: ed25519ReceiptSig,
    webauthn_p256_assertion: webauthnAssertion
  };

  const jumbf = packSacpJumbf({
    capsule: {
      capsule_id: `ucan-rcpt-${parsedLeaf.prototype_token_digest.slice(-12)}`,
      dag_node_hash: sha256Hex(encodeCanonicalCbor(receiptBody)),
      adapter: "filecoin.propgf.rfp3.v2",
      valid_from: validFrom,
      valid_until: validUntil,
      receipt: receiptBody
    },
    signer: executorEd25519Signer
  });

  return {
    receipt: receiptBody,
    jumbfBytes: jumbf.jumbfBytes,
    jumbfSha256: jumbf.jumbfSha256
  };
}

function doesCapabilityCoverInvocation(cap, { resource, action, toolName, spendAsset }) {
  if (!cap || !checkResourceScopeMatch(cap.with, resource)) {
    return { match: false, reason: "invocation_outside_granted_resource_or_action" };
  }
  if (cap.can !== "*" && cap.can !== action) {
    return { match: false, reason: "invocation_outside_granted_resource_or_action" };
  }
  const allowedTools = cap.nb?.allowedTools;
  if (Array.isArray(allowedTools) && !allowedTools.includes(toolName)) {
    return { match: false, reason: "unauthorized_tool_invocation" };
  }
  const capSpend = extractCapabilitySpendPolicy(cap.nb || {});
  if (capSpend.invalid) {
    return { match: false, reason: capSpend.reason };
  }
  if (capSpend.spendAsset && capSpend.spendAsset !== spendAsset) {
    return { match: false, reason: "spend_asset_mismatch" };
  }
  return { match: true, capSpend };
}

/**
 * Stateful in-process replay-nonce and capability-path-scoped cumulative budget ledger.
 * Tracks spend per `(tokenDigest, capIndex, spendAsset)` along the authorizing leaf-to-root
 * capability attenuation path so narrower tool-specific capabilities (`nb.allowedTools`) cannot
 * borrow a sibling tool's larger cap, while still enforcing shared parent capability ceilings.
 */
export class ExecutionBudgetLedger {
  constructor() {
    this.usedNonces = new Set();
    this.usedDigests = new Set();
    this.cumulativeSpend = new Map();
    this.cumulativeCapSpend = new Map();
  }

  getCumulativeSpend(tokenDigest, spendAsset = "attoFIL") {
    return this.cumulativeSpend.get(`${tokenDigest}:${spendAsset}`) ?? 0n;
  }

  getCumulativeCapabilitySpend(tokenDigest, capIndex, spendAsset = "attoFIL") {
    return this.cumulativeCapSpend.get(`${tokenDigest}:cap:${capIndex}:${spendAsset}`) ?? 0n;
  }

  _checkAndCommitVerifiedInvocation({
    executorDid,
    invocationNonce,
    eip712DigestHex,
    spendAsset,
    spendAmountBig,
    leafNode,
    invocationResource,
    invocationAction,
    invocationToolName
  }) {
    const nonceKey = `${executorDid}:${invocationNonce}`;
    if (!invocationNonce || this.usedNonces.has(nonceKey) || this.usedDigests.has(eip712DigestHex)) {
      return { ok: false, reason: "replay_invocation_nonce_detected" };
    }

    const invSpec = {
      resource: invocationResource,
      action: invocationAction,
      toolName: invocationToolName,
      spendAsset
    };

    const findAuthorizingCapPath = (node, capIdx) => {
      const cap = (node.payload.att || [])[capIdx];
      const cov = doesCapabilityCoverInvocation(cap, invSpec);
      if (!cov.match) {
        return { ok: false, reason: cov.reason };
      }
      const capKey = `${node.prototype_token_digest}:cap:${capIdx}:${spendAsset}`;
      const prevCapSpend = this.cumulativeCapSpend.get(capKey) ?? 0n;
      const nextCapSpend = prevCapSpend + spendAmountBig;
      if (cov.capSpend.constrained && nextCapSpend > cov.capSpend.maxAmount) {
        return {
          ok: false,
          reason: "cumulative_budget_cap_exceeded",
          tokenDigest: node.prototype_token_digest,
          capIndex: capIdx,
          spendAsset,
          attemptedCumulativeSpend: nextCapSpend.toString(),
          maxAllowedSpend: cov.capSpend.maxAmount.toString()
        };
      }

      const selfEntry = {
        tokenDigest: node.prototype_token_digest,
        capIdx,
        capKey,
        nextCapSpend
      };
      const parents = Array.isArray(node.verifiedParents) ? node.verifiedParents : [];
      if (parents.length === 0) {
        return { ok: true, path: [selfEntry] };
      }

      let lastBudgetFail = null;
      for (const parNode of parents) {
        const pAtt = parNode.payload.att || [];
        for (let pIdx = 0; pIdx < pAtt.length; pIdx++) {
          if (!checkCapabilityAttenuation(pAtt[pIdx], cap).ok) continue;
          const sub = findAuthorizingCapPath(parNode, pIdx);
          if (sub.ok) {
            return { ok: true, path: [selfEntry, ...sub.path] };
          }
          if (sub.reason === "cumulative_budget_cap_exceeded") {
            lastBudgetFail = sub;
          }
        }
      }
      return lastBudgetFail || { ok: false, reason: "no_authorizing_parent_capability_path" };
    };

    const leafAtt = leafNode.payload.att || [];
    let chosenPath = null;
    let lastBudgetError = null;
    for (let i = 0; i < leafAtt.length; i++) {
      const cov = doesCapabilityCoverInvocation(leafAtt[i], invSpec);
      if (!cov.match) continue;
      const candidate = findAuthorizingCapPath(leafNode, i);
      if (candidate.ok) {
        chosenPath = candidate.path;
        break;
      }
      if (candidate.reason === "cumulative_budget_cap_exceeded") {
        lastBudgetError = candidate;
      }
    }

    if (!chosenPath) {
      return lastBudgetError || { ok: false, reason: "cumulative_budget_cap_exceeded" };
    }

    this.usedNonces.add(nonceKey);
    this.usedDigests.add(eip712DigestHex);
    const debitedTokens = new Set();
    for (const step of chosenPath) {
      this.cumulativeCapSpend.set(step.capKey, step.nextCapSpend);
      if (!debitedTokens.has(step.tokenDigest)) {
        debitedTokens.add(step.tokenDigest);
        const tokKey = `${step.tokenDigest}:${spendAsset}`;
        this.cumulativeSpend.set(tokKey, (this.cumulativeSpend.get(tokKey) ?? 0n) + spendAmountBig);
      }
    }
    return { ok: true, authorizedPath: chosenPath };
  }

  verifyAndCommit(args) {
    return verifyUcanExecutionReceipt({ ...args, budgetLedger: this });
  }
}

export function verifyUcanExecutionReceipt({
  receipt,
  trustedRootDid,
  trustedRootPubX = null,
  trustedWebAuthnPublicKeyJwk = null,
  expectedRpId = "sacp.freelifeai.local",
  expectedOrigin = "https://sacp.freelifeai.local",
  evalUnixSeconds = Math.floor(Date.now() / 1000),
  requireUserVerification = false,
  budgetLedger = null
}) {
  try {
    if (!receipt || !receipt.invocation || !receipt.eip712) {
      return { valid: false, decision: "DENY", reason: "malformed_receipt" };
    }
    if (typeof requireUserVerification !== "boolean") {
      return { valid: false, decision: "DENY", reason: "invalid_require_user_verification_option" };
    }
    if (receipt.token_format !== undefined && receipt.token_format !== UCAN_PROTOTYPE_TOKEN_FORMAT) {
      return { valid: false, decision: "DENY", reason: "unsupported_or_tampered_token_format" };
    }
    if (!trustedRootDid || typeof trustedRootDid !== "string") {
      return { valid: false, decision: "UNTRUSTED", reason: "missing_trusted_root_did" };
    }
    if (!Number.isSafeInteger(evalUnixSeconds) || evalUnixSeconds < 0) {
      return { valid: false, decision: "DENY", reason: "invalid_eval_unix_seconds" };
    }

    const trustedDidDecoded = decodeDidKeyEd25519(trustedRootDid);
    if (trustedRootPubX && trustedDidDecoded.publicKeyX !== trustedRootPubX) {
      return { valid: false, decision: "DENY", reason: "trusted_root_did_pubkey_mismatch" };
    }

    const leaf = parseAndVerifySingleUcanJwt(receipt.ucan_token);
    if (receipt.prototype_token_digest !== undefined && receipt.prototype_token_digest !== leaf.prototype_token_digest) {
      return { valid: false, decision: "DENY", reason: "prototype_token_digest_mismatch" };
    }

    // 1. Verify executor DID matches leaf UCAN audience and derive executor pubkey from `did:key`
    if (leaf.payload.aud !== receipt.executor_did) {
      return { valid: false, decision: "DENY", reason: "executor_not_ucan_audience" };
    }
    const execDid = decodeDidKeyEd25519(leaf.payload.aud);
    if (receipt.executor_pub_x !== execDid.publicKeyX) {
      return { valid: false, decision: "DENY", reason: "executor_did_key_pub_x_mismatch" };
    }

    // 2. Recursive Proof DAG Verification (`prf` walked in full with cycle guard and depth/node bounds)
    const visitedNodes = [];
    const rootNodes = [];
    let totalProofVisits = 0;

    function walkProofDag(node, ancestorPathSet, depth) {
      totalProofVisits++;
      if (depth > 16) {
        return { ok: false, reason: "ucan_proof_dag_depth_exceeded" };
      }
      if (totalProofVisits > 64) {
        return { ok: false, reason: "ucan_proof_dag_size_exceeded" };
      }
      if (ancestorPathSet.has(node.prototype_token_digest)) {
        return { ok: false, reason: "ucan_proof_dag_cycle_detected" };
      }

      if (!Number.isSafeInteger(node.payload.exp) || evalUnixSeconds >= node.payload.exp) {
        return { ok: false, reason: depth === 0 ? "expired_ucan_capability" : "ucan_expiry_attenuation_violation" };
      }
      if (node.payload.nbf !== undefined && (!Number.isSafeInteger(node.payload.nbf) || evalUnixSeconds < node.payload.nbf)) {
        return { ok: false, reason: depth === 0 ? "premature_ucan_nbf" : "parent_ucan_nbf_violation" };
      }
      if (!Array.isArray(node.payload.att) || node.payload.att.length === 0) {
        return { ok: false, reason: "empty_ucan_capabilities" };
      }

      visitedNodes.push(node);
      const prfList = Array.isArray(node.payload.prf) ? node.payload.prf : [];

      if (prfList.length === 0) {
        if (node.payload.iss !== trustedRootDid || node.issPublicKeyX !== trustedDidDecoded.publicKeyX) {
          return { ok: false, reason: "untrusted_ucan_root_authority" };
        }
        node.verifiedParents = [];
        rootNodes.push(node);
        return { ok: true };
      }

      const nextAncestors = new Set(ancestorPathSet);
      nextAncestors.add(node.prototype_token_digest);

      const verifiedParents = [];
      for (const rawParentToken of prfList) {
        const parent = parseAndVerifySingleUcanJwt(rawParentToken);
        if (parent.payload.aud !== node.payload.iss) {
          return { ok: false, reason: "broken_ucan_delegation_audience_link" };
        }
        if (!Number.isSafeInteger(parent.payload.exp) || node.payload.exp > parent.payload.exp || evalUnixSeconds >= parent.payload.exp) {
          return { ok: false, reason: "ucan_expiry_attenuation_violation" };
        }
        const sub = walkProofDag(parent, nextAncestors, depth + 1);
        if (!sub.ok) return sub;
        verifiedParents.push(parent);
      }
      node.verifiedParents = verifiedParents;

      // Every capability on `node` must be attenuated from at least one verified parent in `prf`
      for (const cCap of node.payload.att) {
        const matched = verifiedParents.some(par =>
          (par.payload.att || []).some(pCap => checkCapabilityAttenuation(pCap, cCap).ok)
        );
        if (!matched) {
          const firstParentCap = verifiedParents[0]?.payload?.att?.[0];
          const diag = firstParentCap
            ? checkCapabilityAttenuation(firstParentCap, cCap).reason
            : "missing_parent_capability";
          return { ok: false, reason: diag };
        }
      }

      return { ok: true };
    }

    const dagRes = walkProofDag(leaf, new Set(), 0);
    if (!dagRes.ok) {
      return { valid: false, decision: "DENY", reason: dagRes.reason };
    }

    // 3. Validate invocation nonce, spend asset, spend bounds, and leaf capability caveats
    const inv = receipt.invocation;
    if (typeof inv.nonce !== "string" || inv.nonce.length === 0) {
      return { valid: false, decision: "DENY", reason: "missing_or_invalid_invocation_nonce" };
    }
    const spendAsset = inv.spend_asset || "attoFIL";
    if (!Object.hasOwn(SUPPORTED_SPEND_ASSETS, spendAsset)) {
      return { valid: false, decision: "DENY", reason: "unsupported_spend_asset" };
    }
    const assetMeta = SUPPORTED_SPEND_ASSETS[spendAsset];
    if (
      (inv.spend_asset_kind !== undefined && inv.spend_asset_kind !== assetMeta.kind) ||
      (inv.spend_chain_id !== undefined && inv.spend_chain_id !== assetMeta.chainId) ||
      (inv.spend_decimals !== undefined && inv.spend_decimals !== assetMeta.decimals) ||
      (spendAsset !== "attoFIL" && inv.spend_atto_fil !== undefined)
    ) {
      return { valid: false, decision: "DENY", reason: "inconsistent_invocation_spend_metadata" };
    }
    if (
      spendAsset === "attoFIL" &&
      inv.spend_amount !== undefined &&
      inv.spend_atto_fil !== undefined &&
      String(inv.spend_amount) !== String(inv.spend_atto_fil)
    ) {
      return { valid: false, decision: "DENY", reason: "conflicting_spend_amount_fields" };
    }

    const rawSpendStr = inv.spend_amount !== undefined ? inv.spend_amount : inv.spend_atto_fil;
    let spendBig;
    try {
      if (rawSpendStr === undefined || rawSpendStr === null || typeof rawSpendStr === "boolean") {
        return { valid: false, decision: "DENY", reason: "invalid_spend_integer" };
      }
      if (typeof rawSpendStr === "number" && (!Number.isSafeInteger(rawSpendStr) || Object.is(rawSpendStr, -0))) {
        return { valid: false, decision: "DENY", reason: "invalid_spend_integer" };
      }
      const rawDecimalStr = String(rawSpendStr);
      if (!/^[0-9]+$/.test(rawDecimalStr)) {
        return { valid: false, decision: "DENY", reason: "invalid_spend_integer" };
      }
      spendBig = BigInt(rawDecimalStr);
      if (rawDecimalStr !== spendBig.toString()) {
        return { valid: false, decision: "DENY", reason: "invalid_spend_integer" };
      }
    } catch {
      return { valid: false, decision: "DENY", reason: "invalid_spend_integer" };
    }
    if (spendBig < 0n || spendBig > MAX_UINT256) {
      return { valid: false, decision: "DENY", reason: "negative_or_overflow_spend_forbidden" };
    }

    const matchingCaps = (leaf.payload.att || []).filter(a =>
      checkResourceScopeMatch(a.with, inv.resource) &&
      (a.can === "*" || a.can === inv.action)
    );
    if (matchingCaps.length === 0) {
      return { valid: false, decision: "DENY", reason: "invocation_outside_granted_resource_or_action" };
    }

    let caveatFailureReason = "capability_caveat_rejected";
    const satisfiedCap = matchingCaps.find(cap => {
      const allowedTools = cap.nb?.allowedTools;
      if (Array.isArray(allowedTools) && !allowedTools.includes(inv.tool_name)) {
        caveatFailureReason = "unauthorized_tool_invocation";
        return false;
      }
      const capSpend = extractCapabilitySpendPolicy(cap.nb || {});
      if (capSpend.invalid) {
        caveatFailureReason = capSpend.reason;
        return false;
      }
      if (capSpend.spendAsset && capSpend.spendAsset !== spendAsset) {
        caveatFailureReason = "spend_asset_mismatch";
        return false;
      }
      if (capSpend.constrained && spendBig > capSpend.maxAmount) {
        caveatFailureReason = "unauthorized_spend_escalation";
        return false;
      }
      return true;
    });

    if (!satisfiedCap) {
      return { valid: false, decision: "DENY", reason: caveatFailureReason };
    }

    // 4. Recompute EIP-712 digest (binding prototype_token_digest, nonce, spend_asset, spend_amount, input & output)
    const recomputedEip712 = computeEip712InvocationDigest({
      tokenDigest: leaf.prototype_token_digest,
      nonce: inv.nonce,
      resource: inv.resource,
      action: inv.action,
      toolName: inv.tool_name,
      spendAsset,
      spendAmount: spendBig,
      inputSha256Hex: inv.input_sha256,
      outputSha256Hex: inv.output_sha256,
      expiresAtUnix: leaf.payload.exp
    });

    if (recomputedEip712.eip712DigestHex !== receipt.eip712.digest) {
      return { valid: false, decision: "DENY", reason: "tampered_receipt_eip712_digest_mismatch" };
    }
    if (
      (receipt.eip712.domain_separator !== undefined && receipt.eip712.domain_separator !== recomputedEip712.domainSeparatorHex) ||
      (receipt.eip712.struct_hash !== undefined && receipt.eip712.struct_hash !== recomputedEip712.structHashHex) ||
      (receipt.eip712.schema_scope !== undefined && receipt.eip712.schema_scope !== recomputedEip712.schemaScope)
    ) {
      return { valid: false, decision: "DENY", reason: "tampered_eip712_domain_or_struct_metadata" };
    }

    // 5. Extract root-signed WebAuthn policy across all roots in the proof DAG BEFORE allowing stripped passkeys!
    const rootWebAuthnShas = new Set();
    let rootRequiresWebAuthn = false;
    let rootRequiresUv = false;
    for (const rNode of rootNodes) {
      if (Array.isArray(rNode.payload.fct)) {
        for (const f of rNode.payload.fct) {
          if (f && typeof f === "object") {
            if (typeof f.webauthn_jwk_sha256 === "string" && f.webauthn_jwk_sha256.length > 0) {
              rootWebAuthnShas.add(f.webauthn_jwk_sha256);
              if (f.require_webauthn !== false) rootRequiresWebAuthn = true;
            }
            if (f.require_webauthn === true) {
              rootRequiresWebAuthn = true;
            }
            if (f.require_uv === true || f.require_user_verification === true) {
              rootRequiresUv = true;
              rootRequiresWebAuthn = true;
            }
          }
        }
      }
    }
    if (rootWebAuthnShas.size > 1) {
      return { valid: false, decision: "DENY", reason: "conflicting_pinned_webauthn_keys" };
    }
    const rootPinnedWebAuthnSha = rootWebAuthnShas.size === 1 ? [...rootWebAuthnShas][0] : null;
    const callerPinnedWebAuthnSha = trustedWebAuthnPublicKeyJwk
      ? computeWebAuthnJwkSha256(trustedWebAuthnPublicKeyJwk)
      : null;
    if (rootPinnedWebAuthnSha && callerPinnedWebAuthnSha && rootPinnedWebAuthnSha !== callerPinnedWebAuthnSha) {
      return { valid: false, decision: "DENY", reason: "conflicting_pinned_webauthn_keys" };
    }
    const expectedWebAuthnSha = callerPinnedWebAuthnSha || rootPinnedWebAuthnSha;
    const effectiveRequireUv = Boolean(requireUserVerification || rootRequiresUv);
    const webauthnRequired = Boolean(expectedWebAuthnSha || rootRequiresWebAuthn || effectiveRequireUv);

    if (webauthnRequired && !receipt.webauthn_p256_assertion) {
      return { valid: false, decision: "DENY", reason: "missing_required_webauthn_assertion" };
    }

    // 6. Verify executor Ed25519 signature over canonical preimage binding `webauthn_assertion_sha256`
    const actualWebAuthnAssertionSha = computeWebAuthnAssertionSha256(receipt.webauthn_p256_assertion);
    if (
      receipt.webauthn_assertion_sha256 !== undefined &&
      receipt.webauthn_assertion_sha256 !== actualWebAuthnAssertionSha
    ) {
      return { valid: false, decision: "DENY", reason: "tampered_webauthn_assertion_digest_binding" };
    }

    const edPreimage = buildReceiptEd25519SigningPreimage(
      recomputedEip712.eip712DigestHex,
      actualWebAuthnAssertionSha
    );
    const execPubKey = importEd25519PublicKeyFromX(execDid.publicKeyX);
    const edOk = verify(
      null,
      Buffer.from(edPreimage),
      execPubKey,
      Buffer.from(receipt.ed25519_eip712_sig_b64u, "base64url")
    );
    if (!edOk) {
      return { valid: false, decision: "DENY", reason: "tampered_receipt_ed25519_sig_invalid" };
    }

    // 7. Verify WebAuthn P-256 assertion when present (mandatory if `webauthnRequired`)
    let webauthnVerified = false;
    if (receipt.webauthn_p256_assertion) {
      if (!expectedWebAuthnSha) {
        return { valid: false, decision: "DENY", reason: "unpinned_webauthn_assertion_rejected" };
      }
      const wa = verifyWebAuthnAssertion({
        assertion: receipt.webauthn_p256_assertion,
        expectedChallengeBytes: recomputedEip712.eip712DigestBytes,
        expectedRpId,
        expectedOrigin,
        expectedJwkSha256: expectedWebAuthnSha,
        requireUserVerification: effectiveRequireUv
      });
      if (!wa.valid) {
        return { valid: false, decision: "DENY", reason: `tampered_webauthn_assertion:${wa.reason}` };
      }
      webauthnVerified = true;
    }

    // 8. Enforce stateful replay-nonce & capability-path cumulative budget ledger when supplied
    if (budgetLedger) {
      const ledgerRes = budgetLedger._checkAndCommitVerifiedInvocation({
        executorDid: receipt.executor_did,
        invocationNonce: inv.nonce,
        eip712DigestHex: recomputedEip712.eip712DigestHex,
        spendAsset,
        spendAmountBig: spendBig,
        leafNode: leaf,
        invocationResource: inv.resource,
        invocationAction: inv.action,
        invocationToolName: inv.tool_name
      });
      if (!ledgerRes.ok) {
        return { valid: false, decision: "DENY", reason: ledgerRes.reason };
      }
    }

    return {
      valid: true,
      decision: "ALLOW",
      reason: webauthnVerified ? "ucan_eip712_and_webauthn_verified" : "ucan_eip712_verified_no_webauthn",
      tokenFormat: UCAN_PROTOTYPE_TOKEN_FORMAT,
      prototypeTokenDigest: leaf.prototype_token_digest,
      spendAsset,
      spendAmount: spendBig.toString(),
      eip712Digest: recomputedEip712.eip712DigestHex,
      webauthnVerified
    };
  } catch (err) {
    return { valid: false, decision: "DENY", reason: `ucan_verification_failed:${err.message}` };
  }
}

/**
 * Generates a 100% deterministic, byte-reproducible 5-vector demo suite using seeded Ed25519/P-256
 * test identities, RFC 6979 low-S P-256 signatures, and fixed timestamps (`issuedAtUnix = 1795720000`,
 * `replayEvalUnixSeconds = 1795723200`).
 */
export function generateAndWriteUcanTestVectors(outputPath = null) {
  const rootOwner = generateDeterministicEd25519Identity("filecoin-rfp3-root-owner-v1", "Root Filecoin Operator");
  const orchestrator = generateDeterministicEd25519Identity("filecoin-rfp3-orchestrator-v1", "Orchestrator Agent");
  const workerAgent = generateDeterministicEd25519Identity("filecoin-rfp3-worker-v1", "Edge Worker Agent");
  const passkeySigner = generateDeterministicWebAuthnP256Identity(
    "synthetic-p256-passkey-01",
    "filecoin-rfp3-synthetic-p256-passkey-v1"
  );

  const issuedAtUnix = 1795720000;
  const replayEvalUnixSeconds = 1795723200;

  // Root capability token cryptographically binds `webauthn_jwk_sha256` and `require_webauthn: true` inside signed `fct`
  const rootUcan = issueUcanToken({
    issuerSigner: rootOwner,
    audienceDid: orchestrator.keyId,
    capabilities: [{
      with: "sacp://enclave/storage/*",
      can: "agent/invoke",
      nb: {
        allowedTools: ["ipfs_pin", "car_verify"],
        spendAsset: "attoFIL",
        maxSpendAttoFil: "500000000000000000"
      }
    }],
    facts: [{
      webauthn_jwk_sha256: passkeySigner.jwkSha256,
      require_webauthn: true
    }],
    notBeforeUnix: issuedAtUnix,
    expiresAtUnix: replayEvalUnixSeconds + 86400,
    nonce: "ucan-root-nnc-01"
  });

  const validChildUcan = issueUcanToken({
    issuerSigner: orchestrator,
    audienceDid: workerAgent.keyId,
    capabilities: [{
      with: "sacp://enclave/storage/shard-01",
      can: "agent/invoke",
      nb: {
        allowedTools: ["ipfs_pin"],
        spendAsset: "attoFIL",
        maxSpendAttoFil: "100000000000000000"
      }
    }],
    notBeforeUnix: issuedAtUnix,
    expiresAtUnix: replayEvalUnixSeconds + 3600,
    nonce: "ucan-child-nnc-01",
    proofTokens: [rootUcan.token]
  });

  const v1Bundle = createUcanExecutionReceipt({
    ucanToken: validChildUcan.token,
    invocation: {
      nonce: "inv-demo-01",
      resource: "sacp://enclave/storage/shard-01",
      action: "agent/invoke",
      toolName: "ipfs_pin",
      spendAsset: "attoFIL",
      spendAttoFil: "50000000000000000",
      inputPayload: { carCid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi" },
      outputPayload: { dealId: 991042, pinned: true }
    },
    executorEd25519Signer: workerAgent,
    delegatorWebAuthnP256Signer: passkeySigner
  });

  const expiredChildUcan = issueUcanToken({
    issuerSigner: orchestrator,
    audienceDid: workerAgent.keyId,
    capabilities: validChildUcan.payload.att,
    notBeforeUnix: issuedAtUnix,
    expiresAtUnix: replayEvalUnixSeconds - 60,
    nonce: "ucan-child-expired-02",
    proofTokens: [rootUcan.token]
  });
  const v2Bundle = createUcanExecutionReceipt({
    ucanToken: expiredChildUcan.token,
    invocation: {
      nonce: "inv-demo-02",
      resource: "sacp://enclave/storage/shard-01",
      action: "agent/invoke",
      toolName: "ipfs_pin",
      spendAsset: "attoFIL",
      spendAttoFil: "10000000000000000",
      inputPayload: { archiveRef: "expired-fixture-02" },
      outputPayload: { pinned: false }
    },
    executorEd25519Signer: workerAgent,
    delegatorWebAuthnP256Signer: passkeySigner
  });

  const v3Bundle = createUcanExecutionReceipt({
    ucanToken: validChildUcan.token,
    invocation: {
      nonce: "inv-demo-03",
      resource: "sacp://enclave/storage/shard-01",
      action: "agent/invoke",
      toolName: "shell_exec",
      spendAsset: "attoFIL",
      spendAttoFil: "10000000000000000",
      inputPayload: { cmd: "cat /etc/passwd" },
      outputPayload: {}
    },
    executorEd25519Signer: workerAgent,
    delegatorWebAuthnP256Signer: passkeySigner
  });

  const v4Bundle = createUcanExecutionReceipt({
    ucanToken: validChildUcan.token,
    invocation: {
      nonce: "inv-demo-04",
      resource: "sacp://enclave/storage/shard-01",
      action: "agent/invoke",
      toolName: "ipfs_pin",
      spendAsset: "attoFIL",
      spendAttoFil: "250000000000000000",
      inputPayload: { archiveRef: "overspend-fixture-04" },
      outputPayload: {}
    },
    executorEd25519Signer: workerAgent,
    delegatorWebAuthnP256Signer: passkeySigner
  });

  const tamperedReceipt = structuredClone(v1Bundle.receipt);
  tamperedReceipt.invocation.output_sha256 = sha256Hex("forged_output_result");

  const rawVectors = [
    {
      id: "01_valid_delegated_chain_ed25519_and_webauthn_p256",
      expectedDecision: "ALLOW",
      receipt: v1Bundle.receipt,
      jumbfHex: Buffer.from(v1Bundle.jumbfBytes).toString("hex")
    },
    {
      id: "02_expired_capability_rejected",
      expectedDecision: "DENY",
      receipt: v2Bundle.receipt
    },
    {
      id: "03_unauthorized_tool_escalation_rejected",
      expectedDecision: "DENY",
      receipt: v3Bundle.receipt
    },
    {
      id: "04_unauthorized_spend_escalation_rejected",
      expectedDecision: "DENY",
      receipt: v4Bundle.receipt
    },
    {
      id: "05_tampered_execution_receipt_rejected",
      expectedDecision: "DENY",
      receipt: tamperedReceipt
    }
  ];

  const verifiedVectors = rawVectors.map(v => {
    const res = verifyUcanExecutionReceipt({
      receipt: v.receipt,
      trustedRootDid: rootOwner.keyId,
      trustedRootPubX: rootOwner.publicKeyX,
      trustedWebAuthnPublicKeyJwk: passkeySigner.publicKeyJwk,
      evalUnixSeconds: replayEvalUnixSeconds
    });
    return {
      id: v.id,
      expectedDecision: v.expectedDecision,
      actualDecision: res.decision,
      passed: res.decision === v.expectedDecision,
      verificationReason: res.reason,
      prototypeTokenDigest: v.receipt.prototype_token_digest,
      eip712Digest: v.receipt.eip712.digest,
      jumbfSha256: v.jumbfHex ? sha256Hex(Buffer.from(v.jumbfHex, "hex")) : null,
      receipt: v.receipt
    };
  });

  const suite = {
    schema: "freelife.sacp.ucan_eip712_prototype.test_vectors.v2",
    protocolVersion: "0.1.2",
    tokenFormat: UCAN_PROTOTYPE_TOKEN_FORMAT,
    authenticatorFixtureType: "software_synthesized_webauthn_p256_test_assertion",
    license: "Apache-2.0",
    deterministicSeedRevision: "sacp-v0.1.1-rfc6979-seeded",
    issuedAtUnix,
    replayEvalUnixSeconds,
    evalUnixSeconds: replayEvalUnixSeconds,
    trustedRootAuthority: {
      did: rootOwner.keyId,
      publicKeyX: rootOwner.publicKeyX,
      trustedWebAuthnPublicKeyJwk: passkeySigner.publicKeyJwk,
      trustedWebAuthnJwkSha256: passkeySigner.jwkSha256
    },
    allPassed: verifiedVectors.every(v => v.passed),
    vectors: verifiedVectors
  };

  if (outputPath) {
    mkdirSync(dirname(outputPath), { recursive: true });
    writeFileSync(outputPath, JSON.stringify(suite, null, 2) + "\n");
  }

  return suite;
}

export { verifySacpJumbf };
