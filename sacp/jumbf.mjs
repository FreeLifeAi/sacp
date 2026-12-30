// SPDX-License-Identifier: Apache-2.0
// Sovereign Agent Capsule Protocol (SACP) - Standalone ISO/IEC 19566-5:2023 JUMBF + COSE_Sign1 Profile
// Packs and verifies `freelife.sacp.v1` JUMBF superboxes (`jumd` + `cbor` + `cose` COSE_Sign1 Ed25519 +
// W3C `did:key:z6Mk...` + canonical namespaced CAWG 1.1 assertions) against pinned local trust bundles.

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { decodeCbor, encodeCanonicalCbor } from "./cbor.mjs";

export const SACP_PROTOCOL_ID = "freelife.sacp.v1";
export const SACP_CARRIER_STATUS = "experimental_standalone_sacp_jumbf_cose_profile";
export const SACP_JUMBF_UUID_HEX = "f1ee11fe5ac04c2a9a110000005ac001";
export const SACP_JUMBF_UUID_BYTES = Uint8Array.from(Buffer.from(SACP_JUMBF_UUID_HEX, "hex"));

const FOURCC_JUMB = 0x6a756d62; // 'jumb'
const FOURCC_JUMD = 0x6a756d64; // 'jumd'
const FOURCC_CBOR = 0x63626f72; // 'cbor'
const FOURCC_COSE = 0x636f7365; // 'cose'

export const COSE_ALG_EDDSA = -8;

export const CAWG_CANONICAL_KEYS = Object.freeze([
  "cawg.ai_inference",
  "cawg.ai_training",
  "cawg.ai_generative_training",
  "cawg.data_mining"
]);

export const DEFAULT_CAWG_ASSERTIONS = Object.freeze({
  version: "1.1",
  standard_ref: "CAWG Training and Data Mining Assertion 1.1",
  entries: Object.freeze({
    "cawg.ai_inference": Object.freeze({ use: "allowed" }),
    "cawg.ai_training": Object.freeze({ use: "notAllowed" }),
    "cawg.ai_generative_training": Object.freeze({ use: "notAllowed" }),
    "cawg.data_mining": Object.freeze({ use: "notAllowed" })
  })
});

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export const SUPPORTED_COSE_CRITICAL_LABELS = Object.freeze([1, 3, 4]);

/**
 * Enforces RFC 9052 Section 3.1 COSE protected header and `crit` (label 2) rules:
 * - `crit` (label 2) is forbidden in the unprotected header map.
 * - If protected label `2` (`crit`) is present, it MUST be a non-empty array of unique integer
 *   or non-empty string labels, every referenced label MUST be present in the protected header map,
 *   and every referenced label MUST belong to this verifier's understood critical set (`1`, `3`, `4`).
 * - If protected label `3` (`content_type`) is present, it must match an accepted CBOR content type.
 */
export function validateCoseProtectedHeaders(protMap, unprotectedHeader = null) {
  if (!(protMap instanceof Map)) {
    return { ok: false, reason: "malformed_cose_protected_header_map" };
  }
  if (unprotectedHeader && typeof unprotectedHeader === "object" && Object.hasOwn(unprotectedHeader, "2")) {
    return { ok: false, reason: "unsupported_or_malformed_cose_crit_header" };
  }
  if (protMap.has(2)) {
    const crit = protMap.get(2);
    if (!Array.isArray(crit) || crit.length === 0) {
      return { ok: false, reason: "unsupported_or_malformed_cose_crit_header" };
    }
    const seen = new Set();
    for (const label of crit) {
      const validLabelType =
        (typeof label === "number" && Number.isSafeInteger(label)) ||
        (typeof label === "string" && label.length > 0);
      if (!validLabelType || seen.has(label) || !protMap.has(label)) {
        return { ok: false, reason: "unsupported_or_malformed_cose_crit_header" };
      }
      if (label !== 1 && label !== 3 && label !== 4) {
        return { ok: false, reason: "unsupported_or_malformed_cose_crit_header" };
      }
      seen.add(label);
    }
  }
  if (protMap.has(3)) {
    const ct = protMap.get(3);
    if (ct !== "application/cbor" && ct !== "application/sacp+cbor" && ct !== 60) {
      return { ok: false, reason: "unsupported_cose_content_type" };
    }
  }
  return { ok: true };
}

// RFC 8410 ASN.1 PKCS#8 prefix for a 32-byte Ed25519 private key seed
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

// ============================================================================
// W3C `did:key:z6Mk...` Multicodec (0xed01 + 32-byte Ed25519 Public Key)
// ============================================================================
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map([...BASE58_ALPHABET].map((ch, idx) => [ch, BigInt(idx)]));

export function encodeBase58Btc(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let zeros = 0;
  while (zeros < u8.length && u8[zeros] === 0) zeros++;
  let num = 0n;
  for (let i = zeros; i < u8.length; i++) {
    num = (num << 8n) + BigInt(u8[i]);
  }
  let encoded = "";
  while (num > 0n) {
    const rem = Number(num % 58n);
    num = num / 58n;
    encoded = BASE58_ALPHABET[rem] + encoded;
  }
  return "1".repeat(zeros) + encoded;
}

export function decodeBase58Btc(str) {
  if (typeof str !== "string" || str.length === 0) {
    throw new Error("Empty base58btc string");
  }
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") zeros++;
  let num = 0n;
  for (let i = zeros; i < str.length; i++) {
    const val = BASE58_MAP.get(str[i]);
    if (val === undefined) {
      throw new Error(`Invalid base58btc character '${str[i]}'`);
    }
    num = num * 58n + val;
  }
  const tail = [];
  while (num > 0n) {
    tail.push(Number(num & 0xffn));
    num >>= 8n;
  }
  tail.reverse();
  const out = new Uint8Array(zeros + tail.length);
  out.set(tail, zeros);
  return out;
}

export function encodeDidKeyEd25519(pubXOrRawBytes) {
  const raw = typeof pubXOrRawBytes === "string"
    ? new Uint8Array(Buffer.from(pubXOrRawBytes, "base64url"))
    : new Uint8Array(pubXOrRawBytes);
  if (raw.length !== 32) {
    throw new Error(`Ed25519 raw public key must be 32 bytes (got ${raw.length})`);
  }
  const multicodec = new Uint8Array(34);
  multicodec[0] = 0xed;
  multicodec[1] = 0x01;
  multicodec.set(raw, 2);
  return `did:key:z${encodeBase58Btc(multicodec)}`;
}

export function decodeDidKeyEd25519(didKeyStr) {
  if (typeof didKeyStr !== "string" || !didKeyStr.startsWith("did:key:z")) {
    throw new Error(`Malformed W3C Ed25519 did:key '${didKeyStr}'`);
  }
  const decoded = decodeBase58Btc(didKeyStr.slice("did:key:z".length));
  if (decoded.length !== 34 || decoded[0] !== 0xed || decoded[1] !== 0x01) {
    throw new Error(`Invalid Ed25519 multicodec header or length in '${didKeyStr}'`);
  }
  const rawPublicKey = decoded.subarray(2, 34);
  const publicKeyX = Buffer.from(rawPublicKey).toString("base64url");
  return { did: didKeyStr, rawPublicKey, publicKeyX };
}

export function sha256Hex(bytesOrUtf8) {
  return createHash("sha256").update(bytesOrUtf8).digest("hex");
}

/**
 * Generates a fresh random Ed25519 signing identity whose `keyId` is a W3C `did:key:z6Mk...`
 * derived from the 32-byte Ed25519 public key.
 */
export function generateEd25519Identity(_legacyHintOrLabel = "SACP Signer", maybeLabel = null) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubJwk = publicKey.export({ format: "jwk" });
  const privJwk = privateKey.export({ format: "jwk" });
  const didKey = encodeDidKeyEd25519(pubJwk.x);
  return {
    keyId: didKey,
    label: maybeLabel || _legacyHintOrLabel || "SACP Signer",
    publicKeyX: pubJwk.x,
    privateKeyD: privJwk.d,
    publicKey,
    privateKey
  };
}

/**
 * Derives a reproducible Ed25519 signing identity from deterministic 32-byte seed material
 * for byte-identical test vector generation. Never use static test seeds in production.
 */
export function generateDeterministicEd25519Identity(seedLabelOrBytes, label = "Deterministic Test Signer") {
  const seed32 = seedLabelOrBytes instanceof Uint8Array && seedLabelOrBytes.byteLength === 32
    ? Buffer.from(seedLabelOrBytes)
    : createHash("sha256").update(`sacp.deterministic.ed25519.v1:${String(seedLabelOrBytes)}`).digest();
  const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, seed32]);
  const privateKey = createPrivateKey({ key: pkcs8Der, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  const pubJwk = publicKey.export({ format: "jwk" });
  const privJwk = privateKey.export({ format: "jwk" });
  const didKey = encodeDidKeyEd25519(pubJwk.x);
  return {
    keyId: didKey,
    label,
    publicKeyX: pubJwk.x,
    privateKeyD: privJwk.d,
    publicKey,
    privateKey
  };
}

export function importEd25519PublicKeyFromX(pubX) {
  return createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: pubX },
    format: "jwk"
  });
}

export function importEd25519PrivateKeyFromJwk(pubX, privD) {
  return createPrivateKey({
    key: { kty: "OKP", crv: "Ed25519", x: pubX, d: privD },
    format: "jwk"
  });
}

// ============================================================================
// Canonical CAWG 1.1 Namespaced Normalization & Fail-Closed Evaluation
// ============================================================================
export function toCanonicalCawgKey(key) {
  if (typeof key !== "string") {
    throw new TypeError("CAWG 1.1 capability key must be a string");
  }
  const clean = key.trim();
  if (!clean) {
    throw new TypeError("CAWG 1.1 capability key must not be empty");
  }
  return clean.startsWith("cawg.") ? clean : `cawg.${clean}`;
}

export function normalizeCawgUseValue(entry) {
  if (typeof entry === "string") {
    const s = entry.trim();
    if (s === "allowed" || s === "ALLOW") return "allowed";
    if (s === "notAllowed" || s === "DENY") return "notAllowed";
    if (s === "constrained" || s === "CONSTRAINED") return "constrained";
    return "unknown";
  }
  if (typeof entry === "object" && entry !== null && !Array.isArray(entry)) {
    if (typeof entry.use !== "string") return "unknown";
    const u = normalizeCawgUseValue(entry.use);
    // Custom `policy` fields never override CAWG `use`; if present and contradictory, fail closed.
    if (entry.policy !== undefined) {
      const p = normalizeCawgUseValue(String(entry.policy));
      if (p !== u) return "conflict";
    }
    return u;
  }
  return "unknown";
}

function buildCanonicalCawgAssertions(cawgOverrides) {
  const canonicalEntries = {
    "cawg.ai_inference": { use: "allowed" },
    "cawg.ai_training": { use: "notAllowed" },
    "cawg.ai_generative_training": { use: "notAllowed" },
    "cawg.data_mining": { use: "notAllowed" }
  };

  if (!cawgOverrides || typeof cawgOverrides !== "object") {
    return {
      version: "1.1",
      standard_ref: "CAWG Training and Data Mining Assertion 1.1",
      entries: canonicalEntries
    };
  }

  if (cawgOverrides.entries && typeof cawgOverrides.entries === "object") {
    const seenOverrideUses = new Map();
    for (const [rawKey, rawVal] of Object.entries(cawgOverrides.entries)) {
      const canonicalKey = toCanonicalCawgKey(rawKey);
      const useVal = normalizeCawgUseValue(rawVal);
      if (seenOverrideUses.has(canonicalKey) && seenOverrideUses.get(canonicalKey) !== useVal) {
        throw new Error(`Conflicting short/namespaced CAWG 1.1 override for '${canonicalKey}'`);
      }
      seenOverrideUses.set(canonicalKey, useVal);

      const normalizedObj = { use: useVal };
      if (typeof rawVal === "object" && rawVal !== null && !Array.isArray(rawVal)) {
        if (typeof rawVal.constraint_id === "string" && rawVal.constraint_id.length > 0) {
          normalizedObj.constraint_id = rawVal.constraint_id;
        }
        if (rawVal.constraints !== undefined) {
          normalizedObj.constraints = rawVal.constraints;
        }
      }
      canonicalEntries[canonicalKey] = normalizedObj;
    }
  }

  return {
    version: String(cawgOverrides.version || "1.1"),
    standard_ref: String(cawgOverrides.standard_ref || "CAWG Training and Data Mining Assertion 1.1"),
    entries: canonicalEntries
  };
}

export function evaluateCawgUse(cawgObj, requestedUse, satisfiedConstraints = []) {
  if (!cawgObj || typeof cawgObj !== "object" || !cawgObj.entries || typeof cawgObj.entries !== "object") {
    return { found: false, allow: false, reason: "missing_cawg_assertions" };
  }
  let canonicalKey;
  try {
    canonicalKey = toCanonicalCawgKey(requestedUse);
  } catch {
    return { found: false, allow: false, reason: `invalid_requested_use:${String(requestedUse)}` };
  }
  const shortKey = canonicalKey.slice("cawg.".length);
  const entries = cawgObj.entries;
  const hasCanon = Object.hasOwn(entries, canonicalKey);
  const hasShort = Object.hasOwn(entries, shortKey);

  if (!hasCanon && !hasShort) {
    return { found: false, allow: false, reason: `requested_use_not_granted:${canonicalKey}` };
  }

  if (hasCanon && hasShort) {
    const uCanon = normalizeCawgUseValue(entries[canonicalKey]);
    const uShort = normalizeCawgUseValue(entries[shortKey]);
    if (uCanon !== uShort) {
      return { found: true, allow: false, reason: `conflicting_cawg_alias_entries:${canonicalKey}` };
    }
  }

  const candidate = hasCanon ? entries[canonicalKey] : entries[shortKey];
  const useVal = normalizeCawgUseValue(candidate);

  if (useVal === "allowed") {
    return { found: true, allow: true, reason: `verified_${canonicalKey}_permitted` };
  }
  if (useVal === "constrained") {
    const requiredConstraintId = (
      typeof candidate === "object" &&
      candidate !== null &&
      typeof candidate.constraint_id === "string" &&
      candidate.constraint_id.length > 0
    )
      ? candidate.constraint_id
      : canonicalKey;
    const satSet = satisfiedConstraints instanceof Set
      ? satisfiedConstraints
      : new Set(Array.isArray(satisfiedConstraints) ? satisfiedConstraints : []);
    if (satSet.has(requiredConstraintId)) {
      return { found: true, allow: true, reason: `verified_${canonicalKey}_constraint_satisfied` };
    }
    return { found: true, allow: false, reason: `cawg_constrained_unsatisfied:${canonicalKey}` };
  }
  if (useVal === "conflict") {
    return { found: true, allow: false, reason: `cawg_conflicting_policy_and_use:${canonicalKey}` };
  }
  return { found: true, allow: false, reason: `cawg_policy_prohibits:${canonicalKey}` };
}

function makeIsoBox(fourccUint32, payloadBytes) {
  const totalLen = 8 + payloadBytes.length;
  const out = new Uint8Array(totalLen);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, totalLen, false);
  dv.setUint32(4, fourccUint32, false);
  out.set(payloadBytes, 8);
  return out;
}

function buildJumdPayload(label = SACP_PROTOCOL_ID) {
  const labelBytes = textEncoder.encode(label);
  const payload = new Uint8Array(16 + 1 + labelBytes.length + 1);
  payload.set(SACP_JUMBF_UUID_BYTES, 0);
  payload[16] = 0x03;
  payload.set(labelBytes, 17);
  payload[17 + labelBytes.length] = 0x00;
  return payload;
}

function parseJumdPayload(payload) {
  if (payload.length < 18) {
    throw new Error("Malformed JUMBF description box (jumd < 18 bytes)");
  }
  const uuidHex = Buffer.from(payload.subarray(0, 16)).toString("hex");
  const toggles = payload[16];
  let label = "";
  if ((toggles & 0x02) !== 0) {
    const nulIdx = payload.indexOf(0x00, 17);
    if (nulIdx === -1) {
      throw new Error("Missing NUL terminator in JUMBF jumd label");
    }
    label = textDecoder.decode(payload.subarray(17, nulIdx));
  }
  return { uuidHex, toggles, label };
}

function readIsoBoxes(buf, startOffset = 0, endOffset = buf.length) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const boxes = [];
  let offset = startOffset;
  while (offset < endOffset) {
    if (offset + 8 > endOffset) {
      throw new Error(`Truncated ISO BMFF/JUMBF box header at offset ${offset}`);
    }
    let boxLen = dv.getUint32(offset, false);
    const fourcc = dv.getUint32(offset + 4, false);
    let headerLen = 8;
    if (boxLen === 1) {
      if (offset + 16 > endOffset) {
        throw new Error(`Truncated XLBox 64-bit header at offset ${offset}`);
      }
      boxLen = Number(dv.getBigUint64(offset + 8, false));
      headerLen = 16;
    } else if (boxLen === 0) {
      throw new Error("Indefinite LBox=0 JUMBF length forbidden in deterministic SACP profile");
    }
    if (boxLen < headerLen || offset + boxLen > endOffset) {
      throw new Error(`Invalid JUMBF box length ${boxLen} at offset ${offset}`);
    }
    const type = String.fromCharCode(
      (fourcc >>> 24) & 0xff,
      (fourcc >>> 16) & 0xff,
      (fourcc >>> 8) & 0xff,
      fourcc & 0xff
    );
    const payload = buf.subarray(offset + headerLen, offset + boxLen);
    boxes.push({ type, fourcc, headerLen, boxLen, payload });
    offset += boxLen;
  }
  return boxes;
}

export function packSacpJumbf({
  capsule,
  signer,
  label = SACP_PROTOCOL_ID,
  cawgOverrides = null
}) {
  if (!signer || (!signer.privateKey && !signer.privateKeyD) || !signer.publicKeyX) {
    throw new Error("packSacpJumbf requires a valid Ed25519 signer");
  }
  const privKey = signer.privateKey || importEd25519PrivateKeyFromJwk(signer.publicKeyX, signer.privateKeyD);
  const keyId = signer.keyId || encodeDidKeyEd25519(signer.publicKeyX);
  const publicKeyX = signer.publicKeyX;
  const derived = createPublicKey(privKey).export({ format: "jwk" });
  if (derived.crv !== "Ed25519" || derived.x !== publicKeyX) {
    throw new Error("signer_key_pair_mismatch");
  }

  if (keyId.startsWith("did:key:z")) {
    const decoded = decodeDidKeyEd25519(keyId);
    if (decoded.publicKeyX !== publicKeyX) {
      throw new Error("Signer did:key does not match signer.publicKeyX");
    }
  }

  const mergedCawg = buildCanonicalCawgAssertions(cawgOverrides);

  // Spread `...capsule` FIRST so mandatory protocol/validity/signer invariants cannot be clobbered!
  const validFrom = capsule?.valid_from || "2026-01-01T00:00:00Z";
  const validUntil = capsule?.valid_until || "2028-01-01T00:00:00Z";
  const normalizedCapsule = {
    ...capsule,
    protocol: SACP_PROTOCOL_ID,
    c2pa_carrier_status: SACP_CARRIER_STATUS,
    iso_jumbf_spec: "ISO/IEC 19566-5:2023",
    valid_from: validFrom,
    valid_until: validUntil,
    signer_kid: keyId,
    signer_pub_x: publicKeyX,
    assertions: {
      ...(capsule?.assertions || {}),
      "cawg.training-mining": mergedCawg
    }
  };

  const jumdPayload = buildJumdPayload(label);
  const cborPayload = encodeCanonicalCbor(normalizedCapsule);
  const cborSha256 = sha256Hex(cborPayload);

  const protectedMap = new Map([
    [1, COSE_ALG_EDDSA],
    [3, "application/cbor"],
    [4, textEncoder.encode(keyId)]
  ]);
  const protectedBytes = encodeCanonicalCbor(protectedMap);

  const sigStructureBytes = encodeCanonicalCbor([
    "Signature1",
    protectedBytes,
    jumdPayload,
    cborPayload
  ]);
  const signatureBytes = new Uint8Array(sign(null, Buffer.from(sigStructureBytes), privKey));

  const unprotectedMap = {
    cawg_version: "1.1",
    carrier_status: SACP_CARRIER_STATUS,
    cbor_sha256: cborSha256,
    signer_kid: keyId,
    signer_pub_x: publicKeyX
  };

  const coseSign1Bytes = encodeCanonicalCbor([
    protectedBytes,
    unprotectedMap,
    null,
    signatureBytes
  ]);

  const jumdBox = makeIsoBox(FOURCC_JUMD, jumdPayload);
  const cborBox = makeIsoBox(FOURCC_CBOR, cborPayload);
  const coseBox = makeIsoBox(FOURCC_COSE, coseSign1Bytes);

  const innerLen = jumdBox.length + cborBox.length + coseBox.length;
  const innerBytes = new Uint8Array(innerLen);
  innerBytes.set(jumdBox, 0);
  innerBytes.set(cborBox, jumdBox.length);
  innerBytes.set(coseBox, jumdBox.length + cborBox.length);

  const jumbfBytes = makeIsoBox(FOURCC_JUMB, innerBytes);
  const jumbfSha256 = sha256Hex(jumbfBytes);

  return {
    jumbfBytes,
    jumbfSha256,
    cborSha256,
    capsule: normalizedCapsule,
    signatureHex: Buffer.from(signatureBytes).toString("hex")
  };
}

export function parseSacpJumbf(inputBytes) {
  const bytes = inputBytes instanceof Uint8Array
    ? new Uint8Array(inputBytes.buffer, inputBytes.byteOffset, inputBytes.byteLength)
    : new Uint8Array(inputBytes);

  const topBoxes = readIsoBoxes(bytes, 0, bytes.length);
  if (topBoxes.length !== 1 || topBoxes[0].fourcc !== FOURCC_JUMB) {
    throw new Error("Root container must be a single ISO/IEC 19566-5 'jumb' superbox");
  }
  const childBoxes = readIsoBoxes(topBoxes[0].payload, 0, topBoxes[0].payload.length);
  // Strict 3-box sequence: ['jumd', 'cbor', 'cose'] - rejects unsigned extra boxes!
  if (
    childBoxes.length !== 3 ||
    childBoxes[0].fourcc !== FOURCC_JUMD ||
    childBoxes[1].fourcc !== FOURCC_CBOR ||
    childBoxes[2].fourcc !== FOURCC_COSE
  ) {
    throw new Error("SACP JUMBF superbox must contain exactly 3 child boxes in order: ['jumd', 'cbor', 'cose']");
  }

  const jumd = parseJumdPayload(childBoxes[0].payload);
  const cborPayload = childBoxes[1].payload;
  const cosePayload = childBoxes[2].payload;
  const cborSha256 = sha256Hex(cborPayload);

  const capsule = decodeCbor(cborPayload, { strictCanonical: true });
  const coseSign1 = decodeCbor(cosePayload, { strictCanonical: true });
  if (!Array.isArray(coseSign1) || coseSign1.length !== 4) {
    throw new Error("Malformed RFC 9052 COSE_Sign1 structure in 'cose' box");
  }
  const [protectedBytes, unprotectedHeader, detachedPayload, signatureBytes] = coseSign1;
  if (!(protectedBytes instanceof Uint8Array) || !(signatureBytes instanceof Uint8Array)) {
    throw new Error("COSE_Sign1 protected header and signature must be byte strings");
  }
  if (detachedPayload !== null) {
    throw new Error("COSE_Sign1 detached payload slot must be null in JUMBF sibling profile");
  }
  if (!unprotectedHeader || typeof unprotectedHeader !== "object" || unprotectedHeader.cbor_sha256 !== cborSha256) {
    throw new Error("COSE_Sign1 unprotected cbor_sha256 missing or mismatched against 'cbor' box");
  }

  const protectedHeader = decodeCbor(protectedBytes, { strictCanonical: true, preserveNumericKeysAsMap: true });

  return {
    jumbfSha256: sha256Hex(bytes),
    jumd,
    jumdPayload: childBoxes[0].payload,
    cborPayload,
    cborSha256,
    capsule,
    cose: {
      protectedBytes,
      protectedHeader,
      unprotectedHeader,
      detachedPayload,
      signatureBytes
    }
  };
}

export function verifySacpJumbf(jumbfBytes, {
  trustBundle = null,
  requestedUse = "ai_inference",
  satisfiedConstraints = [],
  evaluationTimeIso = new Date().toISOString(),
  expectedHeadHash = null
} = {}) {
  const failEarly = (reason) => ({
    valid: false,
    decision: "DENY",
    reason,
    signatureValid: false,
    signerTrusted: false,
    revoked: false,
    headChecked: false,
    headCurrent: false,
    usePermitted: false,
    carrierClassification: SACP_CARRIER_STATUS
  });

  let parsed;
  try {
    parsed = parseSacpJumbf(jumbfBytes);
  } catch (err) {
    return failEarly(`jumbf_or_cbor_parse_failure:${err.message}`);
  }

  if (parsed.jumd.uuidHex !== SACP_JUMBF_UUID_HEX) {
    return failEarly(`unexpected_jumbf_uuid:${parsed.jumd.uuidHex}`);
  }

  if (parsed.capsule?.protocol !== SACP_PROTOCOL_ID) {
    return failEarly("unsupported_sacp_protocol_version");
  }

  const critCheck = validateCoseProtectedHeaders(parsed.cose.protectedHeader, parsed.cose.unprotectedHeader);
  if (!critCheck.ok) {
    return failEarly(critCheck.reason);
  }

  const alg = parsed.cose.protectedHeader instanceof Map
    ? parsed.cose.protectedHeader.get(1)
    : null;
  if (alg !== COSE_ALG_EDDSA) {
    return failEarly(`unsupported_cose_alg:${alg}`);
  }

  // Mandatory protected `kid` (header label 4) - never fall back to unprotected fields!
  const kidBytes = parsed.cose.protectedHeader instanceof Map
    ? parsed.cose.protectedHeader.get(4)
    : null;
  if (!(kidBytes instanceof Uint8Array) || kidBytes.length === 0) {
    return failEarly("missing_protected_cose_kid");
  }

  let coseKid;
  try {
    coseKid = textDecoder.decode(kidBytes);
  } catch {
    return failEarly("malformed_protected_cose_kid_utf8");
  }

  if (coseKid !== parsed.capsule.signer_kid) {
    return failEarly("cose_kid_capsule_signer_mismatch");
  }

  // Verify self-authenticating W3C `did:key:z6Mk...` binding against `signer_pub_x`
  let verifiedPubX = parsed.capsule.signer_pub_x;
  if (coseKid.startsWith("did:key:z")) {
    try {
      const didDecoded = decodeDidKeyEd25519(coseKid);
      if (didDecoded.publicKeyX !== parsed.capsule.signer_pub_x) {
        return failEarly("did_key_public_key_mismatch");
      }
      verifiedPubX = didDecoded.publicKeyX;
    } catch (err) {
      return failEarly(`invalid_signer_did_key:${err.message}`);
    }
  }

  const sigStructureBytes = encodeCanonicalCbor([
    "Signature1",
    parsed.cose.protectedBytes,
    parsed.jumdPayload,
    parsed.cborPayload
  ]);

  let signatureValid = false;
  try {
    const pubKey = importEd25519PublicKeyFromX(verifiedPubX);
    signatureValid = verify(null, Buffer.from(sigStructureBytes), pubKey, Buffer.from(parsed.cose.signatureBytes));
  } catch {
    signatureValid = false;
  }

  if (!signatureValid) {
    return {
      ...failEarly("cose_ed25519_signature_invalid"),
      jumbfSha256: parsed.jumbfSha256
    };
  }

  // Compute orthogonal verification dimensions once cryptographic signature is proven
  const headChecked = expectedHeadHash != null;
  const headCurrent = !headChecked || (typeof expectedHeadHash === "string" &&
    expectedHeadHash.length > 0 && parsed.capsule.dag_node_hash === expectedHeadHash);
  const cawg = parsed.capsule.assertions?.["cawg.training-mining"];
  const useCheck = evaluateCawgUse(cawg, requestedUse, satisfiedConstraints);
  const usePermitted = Boolean(useCheck.found && useCheck.allow);

  const hasTrustBundle = Boolean(
    trustBundle &&
    typeof trustBundle === "object" &&
    Array.isArray(trustBundle.trustedSigners)
  );
  const revokedList = hasTrustBundle && Array.isArray(trustBundle.revokedKeyIds)
    ? trustBundle.revokedKeyIds
    : [];
  const revoked = revokedList.includes(coseKid);

  const evalMs = Date.parse(evaluationTimeIso);
  const fromMs = Date.parse(parsed.capsule.valid_from);
  const untilMs = Date.parse(parsed.capsule.valid_until);
  const timestampsValid = Number.isFinite(evalMs) && Number.isFinite(fromMs) && Number.isFinite(untilMs);
  const trustBundleExpired = Boolean(
    hasTrustBundle &&
    trustBundle.expiresAtIso !== undefined &&
    (!Number.isFinite(Date.parse(trustBundle.expiresAtIso)) || evalMs >= Date.parse(trustBundle.expiresAtIso))
  );

  const signerTrusted = Boolean(
    hasTrustBundle &&
    !trustBundleExpired &&
    !revoked &&
    trustBundle.trustedSigners.some(t => t && t.keyId === coseKid && t.publicKeyX === verifiedPubX)
  );

  const orthogonal = {
    signatureValid,
    signerTrusted,
    revoked,
    headChecked,
    headCurrent,
    usePermitted
  };

  if (!headCurrent) {
    return {
      valid: false,
      decision: "DENY",
      reason: "rollback_or_head_mismatch_detected",
      ...orthogonal,
      expectedHeadHash,
      actualHeadHash: parsed.capsule.dag_node_hash,
      carrierClassification: SACP_CARRIER_STATUS,
      jumbfSha256: parsed.jumbfSha256
    };
  }

  if (!timestampsValid) {
    return {
      valid: false,
      decision: "DENY",
      reason: "invalid_validity_timestamps",
      ...orthogonal,
      carrierClassification: SACP_CARRIER_STATUS,
      jumbfSha256: parsed.jumbfSha256
    };
  }
  if (evalMs < fromMs || evalMs > untilMs) {
    return {
      valid: false,
      decision: "DENY",
      reason: "capsule_expired_or_not_yet_valid",
      ...orthogonal,
      carrierClassification: SACP_CARRIER_STATUS,
      jumbfSha256: parsed.jumbfSha256
    };
  }

  // Fail closed when trustBundle is omitted or null: never self-authorize!
  if (!hasTrustBundle) {
    return {
      valid: false,
      decision: "UNTRUSTED",
      reason: "unanchored_missing_trust_bundle",
      ...orthogonal,
      signerKid: coseKid,
      carrierClassification: SACP_CARRIER_STATUS,
      jumbfSha256: parsed.jumbfSha256,
      cborSha256: parsed.cborSha256
    };
  }

  if (trustBundleExpired) {
    return {
      valid: false,
      decision: "DENY",
      reason: "expired_trust_or_revocation_bundle",
      ...orthogonal,
      signerKid: coseKid,
      carrierClassification: SACP_CARRIER_STATUS,
      jumbfSha256: parsed.jumbfSha256
    };
  }

  if (revoked) {
    return {
      valid: false,
      decision: "DENY",
      reason: "signer_key_revoked_in_pinned_bundle",
      ...orthogonal,
      signerKid: coseKid,
      carrierClassification: SACP_CARRIER_STATUS,
      jumbfSha256: parsed.jumbfSha256
    };
  }

  if (!signerTrusted) {
    return {
      valid: false,
      decision: "UNTRUSTED",
      reason: "valid_signature_untrusted_signer",
      ...orthogonal,
      signerKid: coseKid,
      carrierClassification: SACP_CARRIER_STATUS,
      jumbfSha256: parsed.jumbfSha256
    };
  }

  if (!useCheck.found || !usePermitted) {
    return {
      valid: false,
      decision: "DENY",
      reason: useCheck.reason,
      ...orthogonal,
      carrierClassification: SACP_CARRIER_STATUS,
      jumbfSha256: parsed.jumbfSha256,
      cborSha256: parsed.cborSha256
    };
  }

  // Invariant: valid=true, decision="ALLOW" ONLY when all 5 orthogonal gates hold
  const allGatesGreen = signatureValid && signerTrusted && !revoked && headCurrent && usePermitted;
  if (!allGatesGreen) {
    return {
      valid: false,
      decision: "DENY",
      reason: "orthogonal_verification_gate_failed",
      ...orthogonal,
      carrierClassification: SACP_CARRIER_STATUS
    };
  }

  return {
    valid: true,
    decision: "ALLOW",
    reason: `verified_${requestedUse}_permitted`,
    ...orthogonal,
    carrierClassification: SACP_CARRIER_STATUS,
    jumbfUuid: parsed.jumd.uuidHex,
    jumbfLabel: parsed.jumd.label,
    jumbfSha256: parsed.jumbfSha256,
    cborSha256: parsed.cborSha256,
    signerKid: coseKid,
    dagNodeHash: parsed.capsule.dag_node_hash || null,
    capsule: parsed.capsule
  };
}
