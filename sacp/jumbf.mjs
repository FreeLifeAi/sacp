// SPDX-License-Identifier: Apache-2.0
// Sovereign Agent Capsule Protocol (SACP) — ISO/IEC 19566-5:2023 (C2PA 2.5) JUMBF Superbox
// Packs & verifies C2PA-carried `freelife.sacp.v1` JUMBF superboxes (`jumd` + `cbor` + `cose` COSE_Sign1 Ed25519 + W3C `did:key:z6Mk...` + CAWG 1.1)

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { decodeCbor, encodeCanonicalCbor } from "./cbor.mjs";

export const SACP_PROTOCOL_ID = "freelife.sacp.v1";
export const SACP_CARRIER_STATUS = "c2pa_carried_extension_superbox";
export const SACP_JUMBF_UUID_HEX = "f1ee11fe5ac04c2a9a110000005ac001";
export const SACP_JUMBF_UUID_BYTES = Uint8Array.from(Buffer.from(SACP_JUMBF_UUID_HEX, "hex"));

const FOURCC_JUMB = 0x6a756d62; // 'jumb'
const FOURCC_JUMD = 0x6a756d64; // 'jumd'
const FOURCC_CBOR = 0x63626f72; // 'cbor'
const FOURCC_COSE = 0x636f7365; // 'cose'

export const COSE_ALG_EDDSA = -8;

export const DEFAULT_CAWG_ASSERTIONS = Object.freeze({
  version: "1.1",
  standard_ref: "CAWG Training and Data Mining Assertion 1.1",
  entries: {
    ai_inference: "ALLOW",
    ai_training: "DENY",
    ai_generative_training: "DENY",
    data_mining: "DENY",
    "cawg.ai_inference": { use: "allowed", policy: "ALLOW" },
    "cawg.ai_training": { use: "notAllowed", policy: "DENY" },
    "cawg.ai_generative_training": { use: "notAllowed", policy: "DENY" },
    "cawg.data_mining": { use: "notAllowed", policy: "DENY" }
  }
});

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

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
 * Generates an Ed25519 signing identity whose `keyId` is always a cryptographic W3C `did:key:z6Mk...`
 * derived directly from the raw 32-byte Ed25519 public key.
 */
export function generateEd25519Identity(_legacyHintOrLabel = "SACP Sovereign Signer", maybeLabel = null) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubJwk = publicKey.export({ format: "jwk" });
  const privJwk = privateKey.export({ format: "jwk" });
  const didKey = encodeDidKeyEd25519(pubJwk.x);
  return {
    keyId: didKey,
    label: maybeLabel || _legacyHintOrLabel || "SACP Sovereign Signer",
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

  if (keyId.startsWith("did:key:z")) {
    const decoded = decodeDidKeyEd25519(keyId);
    if (decoded.publicKeyX !== publicKeyX) {
      throw new Error("Signer did:key does not match signer.publicKeyX");
    }
  }

  const mergedCawg = cawgOverrides
    ? {
        ...DEFAULT_CAWG_ASSERTIONS,
        ...cawgOverrides,
        entries: { ...DEFAULT_CAWG_ASSERTIONS.entries, ...(cawgOverrides.entries || {}) }
      }
    : DEFAULT_CAWG_ASSERTIONS;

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
  // Strict 3-box sequence: ['jumd', 'cbor', 'cose'] — rejects unsigned extra boxes!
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

function normalizeRequestedUseDecision(cawgObj, requestedUse) {
  if (!cawgObj || typeof cawgObj !== "object" || !cawgObj.entries) {
    return { found: false, allow: false };
  }
  const entries = cawgObj.entries;
  const shortKey = requestedUse.replace(/^cawg\./, "");
  const cawgKey = requestedUse.startsWith("cawg.") ? requestedUse : `cawg.${requestedUse}`;

  const candidate = entries[requestedUse] ?? entries[shortKey] ?? entries[cawgKey];
  if (candidate === undefined) {
    return { found: false, allow: false };
  }
  if (typeof candidate === "string") {
    const up = candidate.toUpperCase();
    return { found: true, allow: up === "ALLOW" || up === "ALLOWED" || up === "CONSTRAINED" };
  }
  if (typeof candidate === "object" && candidate !== null) {
    const p = String(candidate.policy || candidate.use || "").toUpperCase();
    return { found: true, allow: p === "ALLOW" || p === "ALLOWED" || p === "CONSTRAINED" };
  }
  return { found: true, allow: false };
}

export function verifySacpJumbf(jumbfBytes, {
  trustBundle = null,
  requestedUse = "ai_inference",
  evaluationTimeIso = new Date().toISOString(),
  expectedHeadHash = null
} = {}) {
  let parsed;
  try {
    parsed = parseSacpJumbf(jumbfBytes);
  } catch (err) {
    return {
      valid: false,
      decision: "DENY",
      reason: `jumbf_or_cbor_parse_failure:${err.message}`,
      carrierClassification: SACP_CARRIER_STATUS
    };
  }

  if (parsed.jumd.uuidHex !== SACP_JUMBF_UUID_HEX) {
    return {
      valid: false,
      decision: "DENY",
      reason: `unexpected_jumbf_uuid:${parsed.jumd.uuidHex}`,
      carrierClassification: SACP_CARRIER_STATUS
    };
  }

  if (parsed.capsule?.protocol !== SACP_PROTOCOL_ID) {
    return {
      valid: false,
      decision: "DENY",
      reason: "unsupported_sacp_protocol_version",
      carrierClassification: SACP_CARRIER_STATUS
    };
  }

  const alg = parsed.cose.protectedHeader instanceof Map
    ? parsed.cose.protectedHeader.get(1)
    : null;
  if (alg !== COSE_ALG_EDDSA) {
    return {
      valid: false,
      decision: "DENY",
      reason: `unsupported_cose_alg:${alg}`,
      carrierClassification: SACP_CARRIER_STATUS
    };
  }

  // Mandatory protected `kid` (header label 4) — never fall back to unprotected fields!
  const kidBytes = parsed.cose.protectedHeader instanceof Map
    ? parsed.cose.protectedHeader.get(4)
    : null;
  if (!(kidBytes instanceof Uint8Array) || kidBytes.length === 0) {
    return {
      valid: false,
      decision: "DENY",
      reason: "missing_protected_cose_kid",
      carrierClassification: SACP_CARRIER_STATUS
    };
  }

  let coseKid;
  try {
    coseKid = textDecoder.decode(kidBytes);
  } catch {
    return {
      valid: false,
      decision: "DENY",
      reason: "malformed_protected_cose_kid_utf8",
      carrierClassification: SACP_CARRIER_STATUS
    };
  }

  if (coseKid !== parsed.capsule.signer_kid) {
    return {
      valid: false,
      decision: "DENY",
      reason: "cose_kid_capsule_signer_mismatch",
      carrierClassification: SACP_CARRIER_STATUS
    };
  }

  // Verify self-authenticating W3C `did:key:z6Mk...` binding against `signer_pub_x`
  let verifiedPubX = parsed.capsule.signer_pub_x;
  if (coseKid.startsWith("did:key:z")) {
    try {
      const didDecoded = decodeDidKeyEd25519(coseKid);
      if (didDecoded.publicKeyX !== parsed.capsule.signer_pub_x) {
        return {
          valid: false,
          decision: "DENY",
          reason: "did_key_public_key_mismatch",
          carrierClassification: SACP_CARRIER_STATUS
        };
      }
      verifiedPubX = didDecoded.publicKeyX;
    } catch (err) {
      return {
        valid: false,
        decision: "DENY",
        reason: `invalid_signer_did_key:${err.message}`,
        carrierClassification: SACP_CARRIER_STATUS
      };
    }
  }

  const sigStructureBytes = encodeCanonicalCbor([
    "Signature1",
    parsed.cose.protectedBytes,
    parsed.jumdPayload,
    parsed.cborPayload
  ]);

  let sigOk = false;
  try {
    const pubKey = importEd25519PublicKeyFromX(verifiedPubX);
    sigOk = verify(null, Buffer.from(sigStructureBytes), pubKey, Buffer.from(parsed.cose.signatureBytes));
  } catch {
    sigOk = false;
  }

  if (!sigOk) {
    return {
      valid: false,
      decision: "DENY",
      reason: "cose_ed25519_signature_invalid",
      carrierClassification: SACP_CARRIER_STATUS,
      jumbfSha256: parsed.jumbfSha256
    };
  }

  if (expectedHeadHash && parsed.capsule.dag_node_hash !== expectedHeadHash) {
    return {
      valid: false,
      decision: "DENY",
      reason: "rollback_or_head_mismatch_detected",
      expectedHeadHash,
      actualHeadHash: parsed.capsule.dag_node_hash,
      carrierClassification: SACP_CARRIER_STATUS,
      jumbfSha256: parsed.jumbfSha256
    };
  }

  if (trustBundle) {
    const revoked = Array.isArray(trustBundle.revokedKeyIds) ? trustBundle.revokedKeyIds : [];
    if (revoked.includes(coseKid)) {
      return {
        valid: false,
        decision: "DENY",
        reason: "signer_key_revoked_in_pinned_bundle",
        signerKid: coseKid,
        carrierClassification: SACP_CARRIER_STATUS
      };
    }
    const trusted = Array.isArray(trustBundle.trustedSigners) ? trustBundle.trustedSigners : [];
    const match = trusted.find(t => t.keyId === coseKid && t.publicKeyX === verifiedPubX);
    if (!match) {
      return {
        valid: false,
        decision: "UNTRUSTED",
        reason: "valid_signature_untrusted_signer",
        signerKid: coseKid,
        carrierClassification: SACP_CARRIER_STATUS,
        jumbfSha256: parsed.jumbfSha256
      };
    }
  }

  const evalMs = Date.parse(evaluationTimeIso);
  const fromMs = Date.parse(parsed.capsule.valid_from);
  const untilMs = Date.parse(parsed.capsule.valid_until);
  if (!Number.isFinite(evalMs) || !Number.isFinite(fromMs) || !Number.isFinite(untilMs)) {
    return {
      valid: false,
      decision: "DENY",
      reason: "invalid_validity_timestamps",
      carrierClassification: SACP_CARRIER_STATUS
    };
  }
  if (evalMs < fromMs || evalMs > untilMs) {
    return {
      valid: false,
      decision: "DENY",
      reason: "capsule_expired_or_not_yet_valid",
      carrierClassification: SACP_CARRIER_STATUS
    };
  }

  const cawg = parsed.capsule.assertions?.["cawg.training-mining"];
  const useCheck = normalizeRequestedUseDecision(cawg, requestedUse);
  if (!useCheck.found) {
    return {
      valid: false,
      decision: "DENY",
      reason: `requested_use_not_granted:${requestedUse}`,
      carrierClassification: SACP_CARRIER_STATUS
    };
  }
  if (!useCheck.allow) {
    return {
      valid: false,
      decision: "DENY",
      reason: `cawg_policy_prohibits:${requestedUse}`,
      carrierClassification: SACP_CARRIER_STATUS,
      jumbfSha256: parsed.jumbfSha256,
      cborSha256: parsed.cborSha256
    };
  }

  return {
    valid: true,
    decision: "ALLOW",
    reason: `verified_${requestedUse}_permitted`,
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
