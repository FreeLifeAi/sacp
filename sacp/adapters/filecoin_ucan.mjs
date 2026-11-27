// SPDX-License-Identifier: Apache-2.0
// Filecoin ProPGF RFP 3 Capability-Control Bridge over SACP
// W3C `did:key:z6Mk...` UCAN Delegated Invocation + Genuine Keccak-256 EIP-712 (input+output bound)
// + Ed25519 & Pinned/Root-Bound WebAuthn P-256 Execution Receipts

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { cborSha256Hex, encodeCanonicalCbor } from "../cbor.mjs";
import {
  decodeDidKeyEd25519,
  generateEd25519Identity,
  importEd25519PublicKeyFromX,
  packSacpJumbf,
  sha256Hex,
  verifySacpJumbf
} from "../jumbf.mjs";

const textEncoder = new TextEncoder();
const MAX_UINT256 = (1n << 256n) - 1n;

// ============================================================================
// Pure-JS Keccak-256 (Ethereum pre-NIST 0x01 padding, zero external packages)
// ============================================================================
const KECCAK_ROUNDS = 24;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000800an,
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
  return ((x << s) | (x >> (64n - s))) & MASK_64;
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
  const msg = typeof input === "string" ? textEncoder.encode(input) : input;
  const rate = 136;
  const state = new Array(25).fill(0n);

  const paddedLen = Math.ceil((msg.length + 1) / rate) * rate;
  const buf = new Uint8Array(paddedLen);
  buf.set(msg, 0);
  buf[msg.length] ^= 0x01;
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
  const v = typeof nBigOrNum === "bigint" ? nBigOrNum : BigInt(nBigOrNum);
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
 * Computes deterministic Ethereum EIP-712 typed-data digest (`\x19\x01 || domainSep || structHash`)
 * binding BOTH `inputSha256` and `outputSha256` alongside `spendAttoFil` and `expiresAtUnix`.
 */
export function computeEip712InvocationDigest({
  chainId = 314,
  verifyingContract = "0x5ac0000000000000000000000000000000000314",
  ucanCid,
  resource,
  action,
  toolName,
  spendAttoFil = 0n,
  inputSha256Hex,
  outputSha256Hex,
  expiresAtUnix
}) {
  const domainTypeHash = keccak256Bytes(
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
  );
  const contractClean = verifyingContract.replace(/^0x/i, "").padStart(40, "0");
  const contractWord = new Uint8Array(32);
  contractWord.set(Buffer.from(contractClean, "hex"), 12);

  const domainSeparator = keccak256Bytes(concatBytes([
    domainTypeHash,
    keccak256Bytes("FreeLife.SACP.UCAN.Bridge"),
    keccak256Bytes("1"),
    encodeUint256Word(chainId),
    contractWord
  ]));

  const invocationTypeHash = keccak256Bytes(
    "AgentInvocation(string ucanCid,string resource,string action,string toolName,uint256 spendAttoFil,bytes32 inputSha256,bytes32 outputSha256,uint256 expiresAtUnix)"
  );
  const inputBytes32 = Buffer.from(String(inputSha256Hex).replace(/^0x/i, "").padStart(64, "0"), "hex");
  const outputBytes32 = Buffer.from(String(outputSha256Hex).replace(/^0x/i, "").padStart(64, "0"), "hex");
  if (inputBytes32.length !== 32 || outputBytes32.length !== 32) {
    throw new Error("EIP-712 inputSha256 and outputSha256 must be 32-byte digests");
  }

  const structHash = keccak256Bytes(concatBytes([
    invocationTypeHash,
    keccak256Bytes(ucanCid),
    keccak256Bytes(resource),
    keccak256Bytes(action),
    keccak256Bytes(toolName),
    encodeUint256Word(spendAttoFil),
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
    domainSeparatorHex: "0x" + Buffer.from(domainSeparator).toString("hex"),
    structHashHex: "0x" + Buffer.from(structHash).toString("hex"),
    eip712DigestBytes: digestBytes,
    eip712DigestHex: "0x" + Buffer.from(digestBytes).toString("hex")
  };
}

// ============================================================================
// WebAuthn P-256 Hardware Passkey Identity, JWK Pinning & Strict Verification
// ============================================================================
export function computeWebAuthnJwkSha256(jwk) {
  if (!jwk || jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y) {
    throw new Error("Invalid WebAuthn P-256 JWK");
  }
  return cborSha256Hex({ crv: "P-256", kty: "EC", x: String(jwk.x), y: String(jwk.y) });
}

export function generateWebAuthnP256Identity(credentialId = "webauthn-cred-sacp-01") {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const pubJwk = publicKey.export({ format: "jwk" });
  const privJwk = privateKey.export({ format: "jwk" });
  const publicKeyJwk = { kty: "EC", crv: "P-256", x: pubJwk.x, y: pubJwk.y };
  return {
    credentialId,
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

export function signWebAuthnAssertion({
  p256Signer,
  challengeBytes,
  rpId = "sacp.freelifeai.local",
  origin = "https://sacp.freelifeai.local"
}) {
  const rpIdHash = createHash("sha256").update(rpId).digest();
  const flagsAndCount = Buffer.from([0x05, 0x00, 0x00, 0x00, 0x01]);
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

  const privKey = p256Signer.privateKey || createPrivateKey({
    key: { kty: "EC", crv: "P-256", x: p256Signer.x, y: p256Signer.y, d: p256Signer.d },
    format: "jwk"
  });
  const sigP1363 = sign("sha256", signedPayload, { key: privKey, dsaEncoding: "ieee-p1363" });
  const publicKeyJwk = { kty: "EC", crv: "P-256", x: p256Signer.x, y: p256Signer.y };

  return {
    credentialId: p256Signer.credentialId,
    rpId,
    origin,
    publicKeyJwk,
    publicKeyJwkSha256: computeWebAuthnJwkSha256(publicKeyJwk),
    authenticatorDataB64u: authenticatorData.toString("base64url"),
    clientDataJSONB64u: clientDataJSON.toString("base64url"),
    signatureP1363B64u: sigP1363.toString("base64url")
  };
}

export function verifyWebAuthnAssertion({
  assertion,
  expectedChallengeBytes,
  expectedRpId = "sacp.freelifeai.local",
  expectedOrigin = "https://sacp.freelifeai.local",
  expectedJwkSha256 = null
}) {
  try {
    if (!assertion || !assertion.publicKeyJwk) {
      return { valid: false, reason: "missing_webauthn_assertion_or_jwk" };
    }
    const actualJwkSha = computeWebAuthnJwkSha256(assertion.publicKeyJwk);
    if (expectedJwkSha256 && actualJwkSha !== expectedJwkSha256) {
      return { valid: false, reason: "untrusted_webauthn_public_key" };
    }

    const authenticatorData = Buffer.from(assertion.authenticatorDataB64u, "base64url");
    const clientDataJSON = Buffer.from(assertion.clientDataJSONB64u, "base64url");
    const signatureP1363 = Buffer.from(assertion.signatureP1363B64u, "base64url");

    if (authenticatorData.length < 37) {
      return { valid: false, reason: "short_authenticator_data" };
    }
    if (signatureP1363.length !== 64) {
      return { valid: false, reason: "invalid_p256_p1363_sig_length" };
    }
    const expectedRpHash = createHash("sha256").update(expectedRpId).digest();
    if (!authenticatorData.subarray(0, 32).equals(expectedRpHash)) {
      return { valid: false, reason: "rp_id_hash_mismatch" };
    }
    if ((authenticatorData[32] & 0x01) === 0) {
      return { valid: false, reason: "user_presence_flag_missing" };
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
    const ok = verify("sha256", signedPayload, { key: pubKey, dsaEncoding: "ieee-p1363" }, signatureP1363);
    return ok ? { valid: true, reason: "webauthn_p256_verified", jwkSha256: actualJwkSha } : { valid: false, reason: "webauthn_p256_sig_invalid" };
  } catch (err) {
    return { valid: false, reason: `webauthn_error:${err.message}` };
  }
}

// ============================================================================
// Segment-Safe Resource Wildcard & UCAN Attenuation Verification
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
  if (pNb.maxSpendAttoFil !== undefined) {
    const pMax = BigInt(pNb.maxSpendAttoFil);
    if (pMax < 0n || pMax > MAX_UINT256) {
      return { ok: false, reason: "invalid_parent_max_spend" };
    }
    if (cNb.maxSpendAttoFil === undefined) {
      return { ok: false, reason: "missing_child_spend_cap_attenuation" };
    }
    const cMax = BigInt(cNb.maxSpendAttoFil);
    if (cMax < 0n || cMax > pMax) {
      return { ok: false, reason: "unauthorized_spend_escalation_in_delegation" };
    }
  }
  return { ok: true };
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
  // Ensure audienceDid is also a valid W3C did:key
  decodeDidKeyEd25519(audienceDid);

  const header = { alg: "EdDSA", typ: "JWT", ucv: "0.10.0" };
  const payload = {
    iss: issuerSigner.keyId,
    iss_pub_x: issuerSigner.publicKeyX,
    aud: audienceDid,
    att: capabilities,
    fct: facts,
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
  const cid = `bafyucan${sha256Hex(token).slice(0, 32)}`;
  return { token, cid, header, payload };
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
  // Validate `aud` is also a structurally valid W3C `did:key`
  decodeDidKeyEd25519(payload.aud);

  const pubKey = importEd25519PublicKeyFromX(issDid.publicKeyX);
  const ok = verify(null, Buffer.from(`${parts[0]}.${parts[1]}`, "utf8"), pubKey, sigBytes);
  if (!ok) throw new Error("invalid_ucan_ed25519_signature");
  return { header, payload, issPublicKeyX: issDid.publicKeyX, cid: `bafyucan${sha256Hex(token).slice(0, 32)}` };
}

export function createUcanExecutionReceipt({
  ucanToken,
  invocation,
  executorEd25519Signer,
  delegatorWebAuthnP256Signer = null
}) {
  const execDid = decodeDidKeyEd25519(executorEd25519Signer.keyId);
  if (execDid.publicKeyX !== executorEd25519Signer.publicKeyX) {
    throw new Error("executorEd25519Signer did:key mismatch");
  }

  const parsedLeaf = parseAndVerifySingleUcanJwt(ucanToken);
  const inputSha = sha256Hex(encodeCanonicalCbor(invocation.inputPayload ?? {}));
  const outputSha = sha256Hex(encodeCanonicalCbor(invocation.outputPayload ?? {}));

  const spendBig = BigInt(invocation.spendAttoFil ?? 0);
  if (spendBig < 0n || spendBig > MAX_UINT256) {
    throw new RangeError("spendAttoFil must be non-negative uint256");
  }

  const eip712 = computeEip712InvocationDigest({
    ucanCid: parsedLeaf.cid,
    resource: invocation.resource,
    action: invocation.action,
    toolName: invocation.toolName,
    spendAttoFil: spendBig,
    inputSha256Hex: inputSha,
    outputSha256Hex: outputSha,
    expiresAtUnix: parsedLeaf.payload.exp
  });

  const ed25519ReceiptSig = sign(
    null,
    Buffer.from(eip712.eip712DigestBytes),
    executorEd25519Signer.privateKey
  ).toString("base64url");

  const webauthnAssertion = delegatorWebAuthnP256Signer
    ? signWebAuthnAssertion({
        p256Signer: delegatorWebAuthnP256Signer,
        challengeBytes: eip712.eip712DigestBytes
      })
    : null;

  const receiptBody = {
    schema: "filecoin.propgf.rfp3.ucan_execution_receipt.v1",
    ucan_token: ucanToken,
    ucan_cid: parsedLeaf.cid,
    invocation: {
      resource: invocation.resource,
      action: invocation.action,
      tool_name: invocation.toolName,
      spend_atto_fil: spendBig.toString(),
      input_sha256: inputSha,
      output_sha256: outputSha
    },
    eip712: {
      domain_separator: eip712.domainSeparatorHex,
      struct_hash: eip712.structHashHex,
      digest: eip712.eip712DigestHex
    },
    executor_did: executorEd25519Signer.keyId,
    executor_pub_x: executorEd25519Signer.publicKeyX,
    ed25519_eip712_sig_b64u: ed25519ReceiptSig,
    webauthn_p256_assertion: webauthnAssertion
  };

  const jumbf = packSacpJumbf({
    capsule: {
      capsule_id: `ucan-rcpt-${parsedLeaf.cid.slice(-12)}`,
      dag_node_hash: sha256Hex(encodeCanonicalCbor(receiptBody)),
      adapter: "filecoin.propgf.rfp3.v1",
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

export function verifyUcanExecutionReceipt({
  receipt,
  trustedRootDid,
  trustedRootPubX = null,
  trustedWebAuthnPublicKeyJwk = null,
  evalUnixSeconds = 1795723200
}) {
  try {
    if (!receipt || !receipt.invocation || !receipt.eip712) {
      return { valid: false, decision: "DENY", reason: "malformed_receipt" };
    }

    const leaf = parseAndVerifySingleUcanJwt(receipt.ucan_token);

    // 1. Verify executor DID matches leaf UCAN audience AND derive executor pubkey directly from `leaf.payload.aud`!
    if (leaf.payload.aud !== receipt.executor_did) {
      return { valid: false, decision: "DENY", reason: "executor_not_ucan_audience" };
    }
    const execDid = decodeDidKeyEd25519(leaf.payload.aud);
    if (receipt.executor_pub_x !== execDid.publicKeyX) {
      return { valid: false, decision: "DENY", reason: "executor_did_key_pub_x_mismatch" };
    }

    // 2. Expiry & not-before check on leaf
    if (!Number.isFinite(leaf.payload.exp) || evalUnixSeconds > leaf.payload.exp) {
      return { valid: false, decision: "DENY", reason: "expired_ucan_capability" };
    }
    if (leaf.payload.nbf !== undefined && (!Number.isFinite(leaf.payload.nbf) || evalUnixSeconds < leaf.payload.nbf)) {
      return { valid: false, decision: "DENY", reason: "premature_ucan_nbf" };
    }

    // 3. Walk parent proof chain (`prf`) up to trusted root DID and enforce strict attenuation
    let current = leaf;
    let chainDepth = 0;
    while (current.payload.prf && current.payload.prf.length > 0) {
      chainDepth++;
      if (chainDepth > 16) {
        return { valid: false, decision: "DENY", reason: "ucan_proof_chain_depth_exceeded" };
      }
      const parent = parseAndVerifySingleUcanJwt(current.payload.prf[0]);
      if (parent.payload.aud !== current.payload.iss) {
        return { valid: false, decision: "DENY", reason: "broken_ucan_delegation_audience_link" };
      }
      if (!Number.isFinite(parent.payload.exp) || evalUnixSeconds > parent.payload.exp || current.payload.exp > parent.payload.exp) {
        return { valid: false, decision: "DENY", reason: "ucan_expiry_attenuation_violation" };
      }
      if (parent.payload.nbf !== undefined && (!Number.isFinite(parent.payload.nbf) || evalUnixSeconds < parent.payload.nbf)) {
        return { valid: false, decision: "DENY", reason: "parent_ucan_nbf_violation" };
      }
      if (!Array.isArray(current.payload.att) || current.payload.att.length === 0) {
        return { valid: false, decision: "DENY", reason: "empty_child_capabilities" };
      }
      for (const cCap of current.payload.att) {
        const pMatch = (parent.payload.att || []).find(pCap => checkCapabilityAttenuation(pCap, cCap).ok);
        if (!pMatch) {
          const diag = parent.payload.att?.[0]
            ? checkCapabilityAttenuation(parent.payload.att[0], cCap).reason
            : "missing_parent_capability";
          return { valid: false, decision: "DENY", reason: diag };
        }
      }
      current = parent;
    }

    // `current` is now the root UCAN
    if (trustedRootDid) {
      const trustedDidDecoded = decodeDidKeyEd25519(trustedRootDid);
      if (trustedRootPubX && trustedDidDecoded.publicKeyX !== trustedRootPubX) {
        return { valid: false, decision: "DENY", reason: "trusted_root_did_pubkey_mismatch" };
      }
      if (current.payload.iss !== trustedRootDid || current.issPublicKeyX !== trustedDidDecoded.publicKeyX) {
        return { valid: false, decision: "DENY", reason: "untrusted_ucan_root_authority" };
      }
    }

    // 4. Validate invocation spend bounds and match across ALL capabilities in `leaf.payload.att`
    const inv = receipt.invocation;
    let spendBig;
    try {
      spendBig = BigInt(inv.spend_atto_fil);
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
      if (cap.nb?.maxSpendAttoFil !== undefined) {
        const capMax = BigInt(cap.nb.maxSpendAttoFil);
        if (spendBig > capMax) {
          caveatFailureReason = "unauthorized_spend_escalation";
          return false;
        }
      }
      return true;
    });

    if (!satisfiedCap) {
      return { valid: false, decision: "DENY", reason: caveatFailureReason };
    }

    // 5. Recompute EIP-712 digest (binding BOTH input_sha256 and output_sha256) & verify signatures
    const recomputedEip712 = computeEip712InvocationDigest({
      ucanCid: leaf.cid,
      resource: inv.resource,
      action: inv.action,
      toolName: inv.tool_name,
      spendAttoFil: spendBig,
      inputSha256Hex: inv.input_sha256,
      outputSha256Hex: inv.output_sha256,
      expiresAtUnix: leaf.payload.exp
    });

    if (recomputedEip712.eip712DigestHex !== receipt.eip712.digest) {
      return { valid: false, decision: "DENY", reason: "tampered_receipt_eip712_digest_mismatch" };
    }

    const execPubKey = importEd25519PublicKeyFromX(execDid.publicKeyX);
    const edOk = verify(
      null,
      Buffer.from(recomputedEip712.eip712DigestBytes),
      execPubKey,
      Buffer.from(receipt.ed25519_eip712_sig_b64u, "base64url")
    );
    if (!edOk) {
      return { valid: false, decision: "DENY", reason: "tampered_receipt_ed25519_sig_invalid" };
    }

    // 6. Verify pinned / root-UCAN-bound WebAuthn P-256 hardware assertion
    const rootPinnedWebAuthnSha = Array.isArray(current.payload.fct)
      ? current.payload.fct.find(f => f && typeof f.webauthn_jwk_sha256 === "string")?.webauthn_jwk_sha256 || null
      : null;
    const callerPinnedWebAuthnSha = trustedWebAuthnPublicKeyJwk
      ? computeWebAuthnJwkSha256(trustedWebAuthnPublicKeyJwk)
      : null;
    const expectedWebAuthnSha = callerPinnedWebAuthnSha || rootPinnedWebAuthnSha;

    if (receipt.webauthn_p256_assertion) {
      if (!expectedWebAuthnSha) {
        return { valid: false, decision: "DENY", reason: "unpinned_webauthn_assertion_rejected" };
      }
      if (rootPinnedWebAuthnSha && callerPinnedWebAuthnSha && rootPinnedWebAuthnSha !== callerPinnedWebAuthnSha) {
        return { valid: false, decision: "DENY", reason: "conflicting_pinned_webauthn_keys" };
      }
      const wa = verifyWebAuthnAssertion({
        assertion: receipt.webauthn_p256_assertion,
        expectedChallengeBytes: recomputedEip712.eip712DigestBytes,
        expectedJwkSha256: expectedWebAuthnSha
      });
      if (!wa.valid) {
        return { valid: false, decision: "DENY", reason: `tampered_webauthn_assertion:${wa.reason}` };
      }
    }

    return {
      valid: true,
      decision: "ALLOW",
      reason: "ucan_chain_eip712_and_signatures_verified",
      ucanCid: leaf.cid,
      eip712Digest: recomputedEip712.eip712DigestHex,
      webauthnVerified: Boolean(receipt.webauthn_p256_assertion)
    };
  } catch (err) {
    return { valid: false, decision: "DENY", reason: `ucan_verification_failed:${err.message}` };
  }
}

export function generateAndWriteUcanTestVectors(outputPath = null) {
  const rootOwner = generateEd25519Identity("Root Filecoin Operator");
  const orchestrator = generateEd25519Identity("Orchestrator Agent");
  const workerAgent = generateEd25519Identity("Edge Worker Agent");
  const passkeySigner = generateWebAuthnP256Identity("cred-yubikey-bio-01");

  const evalUnix = 1795723200;

  // Root UCAN cryptographically binds `webauthn_jwk_sha256` inside signed `fct` facts!
  const rootUcan = issueUcanToken({
    issuerSigner: rootOwner,
    audienceDid: orchestrator.keyId,
    capabilities: [{
      with: "sacp://enclave/storage/*",
      can: "agent/invoke",
      nb: {
        allowedTools: ["ipfs_pin", "car_verify"],
        maxSpendAttoFil: "500000000000000000"
      }
    }],
    facts: [{ webauthn_jwk_sha256: passkeySigner.jwkSha256 }],
    expiresAtUnix: evalUnix + 86400
  });

  const validChildUcan = issueUcanToken({
    issuerSigner: orchestrator,
    audienceDid: workerAgent.keyId,
    capabilities: [{
      with: "sacp://enclave/storage/shard-01",
      can: "agent/invoke",
      nb: {
        allowedTools: ["ipfs_pin"],
        maxSpendAttoFil: "100000000000000000"
      }
    }],
    expiresAtUnix: evalUnix + 3600,
    proofTokens: [rootUcan.token]
  });

  const v1Bundle = createUcanExecutionReceipt({
    ucanToken: validChildUcan.token,
    invocation: {
      resource: "sacp://enclave/storage/shard-01",
      action: "agent/invoke",
      toolName: "ipfs_pin",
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
    expiresAtUnix: evalUnix - 60,
    proofTokens: [rootUcan.token]
  });
  const v2Bundle = createUcanExecutionReceipt({
    ucanToken: expiredChildUcan.token,
    invocation: {
      resource: "sacp://enclave/storage/shard-01",
      action: "agent/invoke",
      toolName: "ipfs_pin",
      spendAttoFil: "10000000000000000",
      inputPayload: { carCid: "bafyexpired" },
      outputPayload: { pinned: false }
    },
    executorEd25519Signer: workerAgent
  });

  const v3Bundle = createUcanExecutionReceipt({
    ucanToken: validChildUcan.token,
    invocation: {
      resource: "sacp://enclave/storage/shard-01",
      action: "agent/invoke",
      toolName: "shell_exec",
      spendAttoFil: "10000000000000000",
      inputPayload: { cmd: "cat /etc/passwd" },
      outputPayload: {}
    },
    executorEd25519Signer: workerAgent
  });

  const v4Bundle = createUcanExecutionReceipt({
    ucanToken: validChildUcan.token,
    invocation: {
      resource: "sacp://enclave/storage/shard-01",
      action: "agent/invoke",
      toolName: "ipfs_pin",
      spendAttoFil: "250000000000000000",
      inputPayload: { carCid: "bafyoverspend" },
      outputPayload: {}
    },
    executorEd25519Signer: workerAgent
  });

  const tamperedReceipt = structuredClone(v1Bundle.receipt);
  tamperedReceipt.invocation.output_sha256 = sha256Hex("forged_output_result");

  const rawVectors = [
    { id: "01_valid_delegated_chain_ed25519_and_webauthn_p256", expectedDecision: "ALLOW", receipt: v1Bundle.receipt, jumbfHex: Buffer.from(v1Bundle.jumbfBytes).toString("hex") },
    { id: "02_expired_capability_rejected", expectedDecision: "DENY", receipt: v2Bundle.receipt },
    { id: "03_unauthorized_tool_escalation_rejected", expectedDecision: "DENY", receipt: v3Bundle.receipt },
    { id: "04_unauthorized_spend_escalation_rejected", expectedDecision: "DENY", receipt: v4Bundle.receipt },
    { id: "05_tampered_execution_receipt_rejected", expectedDecision: "DENY", receipt: tamperedReceipt }
  ];

  const verifiedVectors = rawVectors.map(v => {
    const res = verifyUcanExecutionReceipt({
      receipt: v.receipt,
      trustedRootDid: rootOwner.keyId,
      trustedRootPubX: rootOwner.publicKeyX,
      trustedWebAuthnPublicKeyJwk: passkeySigner.publicKeyJwk,
      evalUnixSeconds: evalUnix
    });
    return {
      id: v.id,
      expectedDecision: v.expectedDecision,
      actualDecision: res.decision,
      passed: res.decision === v.expectedDecision,
      verificationReason: res.reason,
      eip712Digest: v.receipt.eip712.digest,
      jumbfSha256: v.jumbfHex ? sha256Hex(Buffer.from(v.jumbfHex, "hex")) : null,
      receipt: v.receipt
    };
  });

  const suite = {
    schema: "freelife.sacp.filecoin_propgf_rfp3.test_vectors.v1",
    license: "Apache-2.0",
    generatedAtUtc: new Date().toISOString(),
    trustedRootAuthority: {
      did: rootOwner.keyId,
      publicKeyX: rootOwner.publicKeyX,
      trustedWebAuthnPublicKeyJwk: passkeySigner.publicKeyJwk,
      trustedWebAuthnJwkSha256: passkeySigner.jwkSha256
    },
    evalUnixSeconds: evalUnix,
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
