#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Standalone SACP Protocol & Adversarial Regression Suite (Zero External Dependencies)

import { sign } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { decodeCbor, encodeCanonicalCbor } from "../sacp/cbor.mjs";
import {
  decodeDidKeyEd25519,
  encodeDidKeyEd25519,
  generateEd25519Identity,
  packSacpJumbf,
  parseSacpJumbf,
  sha256Hex,
  verifySacpJumbf
} from "../sacp/jumbf.mjs";
import {
  CasConflictError,
  computeSchemaDigests,
  evaluateShardHandoff,
  ReplayConflictError,
  SacpCasDag
} from "../sacp/cas_dag.mjs";
import { MozillaCqKnowledgeCommons } from "../sacp/adapters/mozilla_cq.mjs";
import {
  createUcanExecutionReceipt,
  encodeUint256Word,
  generateAndWriteUcanTestVectors,
  generateWebAuthnP256Identity,
  issueUcanToken,
  signWebAuthnAssertion,
  verifyUcanExecutionReceipt
} from "../sacp/adapters/filecoin_ucan.mjs";
import { EmbodiedRoverCustodyChain } from "../sacp/adapters/embodied_rover.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");
const RUNTIME_DIR = resolve(ROOT, "evidence", "runtime_state");
mkdirSync(RUNTIME_DIR, { recursive: true });

const assertions = [];
function assertCheck(id, condition, detail = "") {
  const passed = Boolean(condition);
  assertions.push({ id, passed, detail: String(detail) });
  if (!passed) {
    throw new Error(`ASSERTION FAILED [${id}]: ${detail}`);
  }
}

function makeRawBox(fourccStr, payloadBytes) {
  const b = new Uint8Array(8 + payloadBytes.length);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, b.length, false);
  for (let i = 0; i < 4; i++) b[4 + i] = fourccStr.charCodeAt(i);
  b.set(payloadBytes, 8);
  return b;
}

const t0 = performance.now();

assertCheck("01_zero_node_modules", !existsSync(join(ROOT, "node_modules")), "Zero external npm dependencies");

// 1. Canonical RFC 8949 CBOR & Adversarial Decoder Checks
const objOrderA = { z_last: [1, -42, true, null, new Uint8Array([9, 8, 7])], a_first: "sacp", m_float: 0.5, big: 9007199254740993n };
const objOrderB = { a_first: "sacp", big: 9007199254740993n, m_float: 0.5, z_last: [1, -42, true, null, new Uint8Array([9, 8, 7])] };
const cborA = encodeCanonicalCbor(objOrderA);
const cborB = encodeCanonicalCbor(objOrderB);
assertCheck("02_rfc8949_canonical_cbor_determinism", Buffer.from(cborA).equals(Buffer.from(cborB)), sha256Hex(cborA));

const decodedCbor = decodeCbor(cborA);
assertCheck("03_rfc8949_cbor_roundtrip_exact", decodedCbor.a_first === "sacp" && decodedCbor.big === 9007199254740993n && decodedCbor.m_float === 0.5);

let nonCanonRejected = false;
try { decodeCbor(new Uint8Array([0xa2, 0x62, 0x62, 0x62, 0x01, 0x61, 0x61, 0x02])); } catch { nonCanonRejected = true; }
assertCheck("04_strict_cbor_rejects_noncanonical_key_order", nonCanonRejected);

const protoDecoded = decodeCbor(encodeCanonicalCbor(new Map([["__proto__", { isAdminPolluted: true }], ["normal", 1]])));
assertCheck("05_cbor_blocks_proto_pollution", ({}).isAdminPolluted === undefined && Object.hasOwn(protoDecoded, "__proto__"));

let arrayDosBlocked = false;
try { decodeCbor(new Uint8Array([0x9a, 0xff, 0xff, 0xff, 0xff])); } catch { arrayDosBlocked = true; }
assertCheck("06_cbor_blocks_4gb_array_prealloc_dos", arrayDosBlocked);

let dupStrKeyBlocked = false;
try { decodeCbor(new Uint8Array([0xa2, 0x01, 0x0a, 0x61, 0x31, 0x0b])); } catch { dupStrKeyBlocked = true; }
assertCheck("07_cbor_rejects_duplicate_stringified_map_keys", dupStrKeyBlocked);

let nonShortestBlocked = false;
let nonCanonNanBlocked = false;
try { decodeCbor(new Uint8Array([0xfb, 0x3f, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])); } catch { nonShortestBlocked = true; }
try { decodeCbor(new Uint8Array([0xf9, 0x7e, 0x01])); } catch { nonCanonNanBlocked = true; }
assertCheck("08_cbor_rejects_nonshortest_float_and_noncanonical_nan", nonShortestBlocked && nonCanonNanBlocked);

// 2. W3C did:key + ISO/IEC 19566-5 JUMBF + COSE_Sign1 + CAWG 1.1
const signerAlpha = generateEd25519Identity("Agent Alpha");
const signerBeta = generateEd25519Identity("Agent Beta");
const signerUntrusted = generateEd25519Identity("Untrusted Actor");

assertCheck("09_w3c_did_key_z6mk_multicodec",
  signerAlpha.keyId.startsWith("did:key:z6Mk") &&
  decodeDidKeyEd25519(signerAlpha.keyId).publicKeyX === signerAlpha.publicKeyX &&
  encodeDidKeyEd25519(signerAlpha.publicKeyX) === signerAlpha.keyId
);

const trustBundle = {
  bundleId: "sacp-pinned-local-trust-v1",
  trustedSigners: [
    { keyId: signerAlpha.keyId, publicKeyX: signerAlpha.publicKeyX },
    { keyId: signerBeta.keyId, publicKeyX: signerBeta.publicKeyX }
  ],
  revokedKeyIds: ["did:key:z6MkRevokedPlaceholder"]
};

const sampleJumbf = packSacpJumbf({
  capsule: {
    protocol: "evil.clobber.attempt",
    capsule_id: "cap-jumbf-01",
    dag_node_hash: sha256Hex("node-01"),
    parent_hash: null,
    seq: 1,
    runtime_model_id: "Qwen-2.5-32B-FP16"
  },
  signer: signerAlpha
});
assertCheck("10_pack_jumbf_prevents_protocol_clobber", sampleJumbf.capsule.protocol === "freelife.sacp.v1");

assertCheck("11_jumbf_cose_cawg_allow_inference_deny_training",
  verifySacpJumbf(sampleJumbf.jumbfBytes, { trustBundle, requestedUse: "ai_inference" }).decision === "ALLOW" &&
  verifySacpJumbf(sampleJumbf.jumbfBytes, { trustBundle, requestedUse: "ai_training" }).decision === "DENY" &&
  verifySacpJumbf(sampleJumbf.jumbfBytes, { trustBundle, requestedUse: "ai_generative_training" }).decision === "DENY" &&
  verifySacpJumbf(sampleJumbf.jumbfBytes, { trustBundle, requestedUse: "data_mining" }).decision === "DENY"
);

const untrustedJumbf = packSacpJumbf({ capsule: { capsule_id: "cap-u", dag_node_hash: sha256Hex("u") }, signer: signerUntrusted });
assertCheck("12_jumbf_pinned_trust_flags_untrusted_signer",
  verifySacpJumbf(untrustedJumbf.jumbfBytes, { trustBundle, requestedUse: "ai_inference" }).decision === "UNTRUSTED"
);

const extraBox = makeRawBox("json", new TextEncoder().encode("{\"injected\":true}"));
const innerWith4thBox = new Uint8Array(sampleJumbf.jumbfBytes.length - 8 + extraBox.length);
innerWith4thBox.set(sampleJumbf.jumbfBytes.subarray(8), 0);
innerWith4thBox.set(extraBox, sampleJumbf.jumbfBytes.length - 8);
assertCheck("13_jumbf_rejects_unsigned_4th_child_box",
  verifySacpJumbf(makeRawBox("jumb", innerWith4thBox), { trustBundle }).decision === "DENY"
);

const parsedSample = parseSacpJumbf(sampleJumbf.jumbfBytes);
const noKidProtBytes = encodeCanonicalCbor(new Map([[1, -8], [3, "application/cbor"]]));
const noKidSig = new Uint8Array(sign(null, Buffer.from(encodeCanonicalCbor(["Signature1", noKidProtBytes, parsedSample.jumdPayload, parsedSample.cborPayload])), signerAlpha.privateKey));
const noKidJumbf = makeRawBox("jumb", new Uint8Array([
  ...makeRawBox("jumd", parsedSample.jumdPayload),
  ...makeRawBox("cbor", parsedSample.cborPayload),
  ...makeRawBox("cose", encodeCanonicalCbor([noKidProtBytes, parsedSample.cose.unprotectedHeader, null, noKidSig]))
]));
assertCheck("14_jumbf_rejects_missing_protected_kid", verifySacpJumbf(noKidJumbf, { trustBundle }).reason === "missing_protected_cose_kid");

const badDateJumbf = packSacpJumbf({
  capsule: { capsule_id: "cap-baddate", dag_node_hash: sha256Hex("bd"), valid_until: "not-a-valid-iso-date" },
  signer: signerAlpha
});
assertCheck("15_jumbf_rejects_nan_validity_timestamps", verifySacpJumbf(badDateJumbf.jumbfBytes, { trustBundle }).reason === "invalid_validity_timestamps");

// 3. SQLite WAL CAS DAG, Replay, Rollback, Schema-Order & Layer C Shard Guard
const dbPath = resolve(RUNTIME_DIR, "sacp_test.sqlite3");
rmSync(dbPath, { force: true });
rmSync(dbPath + "-wal", { force: true });
rmSync(dbPath + "-shm", { force: true });

const dag = new SacpCasDag(dbPath);
const baseSchemas = [
  { name: "read_sensor", parameters: { channel: "string", window_ms: "number" } },
  { name: "actuate_valve", parameters: { pressure_kpa: "number", confirm: "boolean" } }
];
const expectedSchemaOrder = computeSchemaDigests(baseSchemas).schemaOrderSha256;

assertCheck("16_cbor_schema_digest_collision_resistant",
  computeSchemaDigests([{ name: "a", parameters: { "x,y": "string" } }]).schemaOrderSha256 !==
  computeSchemaDigests([{ name: "a", parameters: { x: "string", y: "string" } }]).schemaOrderSha256
);

let head = null;
let headAt25 = null;
for (let i = 1; i <= 50; i++) {
  const tx = dag.appendTransition({
    streamId: "stream-50",
    expectedHead: head,
    runtimeModelId: "Qwen-2.5-32B-FP16",
    policyBundleHash: "policy-v1",
    toolSchemas: baseSchemas,
    promptText: `Prompt step #${i}`,
    toolIo: { step: i, ok: true },
    outputText: `Transition #${i}`,
    signer: signerAlpha
  });
  head = tx.nodeHash;
  if (i === 25) headAt25 = tx.nodeHash;
}
assertCheck("17_50_signed_capsules_committed", head !== null);

let casErr = null;
try {
  dag.appendTransition({
    streamId: "stream-50",
    expectedHead: headAt25,
    runtimeModelId: "Qwen-2.5-32B-FP16",
    policyBundleHash: "policy-v1",
    toolSchemas: baseSchemas,
    promptText: "Stale writer",
    outputText: "Conflict",
    signer: signerAlpha
  });
} catch (e) { casErr = e; }
assertCheck("18_atomic_409_cas_conflict_logs_fork",
  casErr instanceof CasConflictError && casErr.status === 409 && dag.listForks("stream-50").length === 1
);

const rTx1 = dag.appendTransition({
  streamId: "replay-stream",
  expectedHead: null,
  runtimeModelId: "Qwen-2.5-32B-FP16",
  policyBundleHash: "pol-1",
  promptText: "step-1",
  outputText: "out-1",
  nonce: "nonce-9001",
  signer: signerAlpha
});
let replayErr = null;
try {
  dag.appendTransition({
    streamId: "replay-stream",
    expectedHead: rTx1.nodeHash,
    runtimeModelId: "Qwen-2.5-32B-FP16",
    policyBundleHash: "pol-1",
    promptText: "step-1-replayed",
    outputText: "out-1",
    nonce: "nonce-9001",
    signer: signerAlpha
  });
} catch (e) { replayErr = e; }
assertCheck("19_409_replay_conflict_distinct_from_cas", replayErr instanceof ReplayConflictError && replayErr.status === 409);

assertCheck("20_lineage_verified",
  dag.verifyStreamLineage("stream-50", { pinnedHeadHash: head, expectedSchemaOrderSha256: expectedSchemaOrder, trustBundle }).valid
);

assertCheck("21_rollback_against_pinned_head_rejected",
  dag.verifyStreamLineage("stream-50", { pinnedHeadHash: head, overrideNodes: dag.getStreamNodes("stream-50").slice(0, 30), trustBundle }).reason === "rollback_detected_against_pinned_head"
);

const tamperedNodes = dag.getStreamNodes("stream-50");
tamperedNodes[5].jumbfBytes[tamperedNodes[5].jumbfBytes.length - 5] ^= 0xff;
assertCheck("22_jumbf_byte_tamper_rejected", !dag.verifyStreamLineage("stream-50", { pinnedHeadHash: head, overrideNodes: tamperedNodes, trustBundle }).valid);

const sOrder1 = dag.appendTransition({
  streamId: "schema-order-stream",
  expectedHead: null,
  runtimeModelId: "Qwen-2.5-32B-FP16",
  policyBundleHash: "pol-1",
  toolSchemas: baseSchemas,
  promptText: "step1",
  outputText: "ok1",
  signer: signerAlpha
});
dag.appendTransition({
  streamId: "schema-order-stream",
  expectedHead: sOrder1.nodeHash,
  runtimeModelId: "Qwen-2.5-32B-FP16",
  policyBundleHash: "pol-1",
  toolSchemas: [baseSchemas[1], baseSchemas[0]],
  promptText: "step2",
  outputText: "ok2",
  signer: signerAlpha
});
assertCheck("23_schema_order_permutation_detected",
  dag.verifyStreamLineage("schema-order-stream", { expectedSchemaOrderSha256: expectedSchemaOrder, trustBundle }).reason === "schema_order_mutation_detected_at_seq_2"
);

const qwenManifest = {
  model_id: "Qwen-2.5-32B-FP16",
  model_sha256: sha256Hex("qwen-2.5-32b-weights"),
  tokenizer_sha256: sha256Hex("qwen-tiktoken-152k"),
  dtype: "FP16",
  quant: "NONE",
  runtime_abi: "mlx-darwin-arm64-abi-v3"
};
const llamaManifest = {
  model_id: "Llama-3.3-70B-INT4",
  model_sha256: sha256Hex("llama-3.3-70b-weights"),
  tokenizer_sha256: sha256Hex("llama3-sentencepiece-128k"),
  dtype: "INT4",
  quant: "AWQ_4BIT",
  runtime_abi: "mlx-darwin-arm64-abi-v3"
};
assertCheck("24_layer_c_identical_abi_fastpath", evaluateShardHandoff(qwenManifest, { ...qwenManifest }).mode === "ZERO_COPY_POSIX_SHM_FAST_PATH");
assertCheck("25_layer_c_cross_model_rehydrates_semantically", evaluateShardHandoff(qwenManifest, llamaManifest, { headHash: head }).mode === "PORTABLE_SEMANTIC_CAUSAL_REHYDRATION");

// 4. Adapters: Mozilla.ai cq, Filecoin UCAN + EIP-712 + WebAuthn P-256, Embodied Rover
const cq = new MozillaCqKnowledgeCommons({ dag });
const prop = cq.propose({
  topic: "C2PA JUMBF Agent State",
  statement: "Carry SACP CBOR capsules inside ISO/IEC 19566-5 jumb superboxes.",
  evidenceRefs: ["ISO-19566-5"],
  domainTags: ["protocol"],
  agentSigner: signerAlpha
});
cq.endorse({ claimId: prop.claimId, rationale: "Verified in WebCrypto", agentSigner: signerBeta });
assertCheck("26_mozilla_cq_propose_endorse_query", cq.query({ search: "JUMBF", trustBundle }).count === 1);

let unauthRevokeBlocked = false;
try { cq.revoke({ claimId: prop.claimId, reason: "Griefing", agentSigner: signerBeta }); } catch (e) { unauthRevokeBlocked = e.status === 403; }
assertCheck("27_mozilla_cq_blocks_third_party_revoke", unauthRevokeBlocked);

const cqRehydrated = new MozillaCqKnowledgeCommons({ dag });
assertCheck("28_mozilla_cq_rehydrates_from_sqlite", cqRehydrated.query({ search: "JUMBF", trustBundle }).count === 1);

const tamperedClaim = cqRehydrated.claims.get(prop.claimId);
const origByte = tamperedClaim.capsuleHistory[0].jumbfBytes[tamperedClaim.capsuleHistory[0].jumbfBytes.length - 3];
tamperedClaim.capsuleHistory[0].jumbfBytes[tamperedClaim.capsuleHistory[0].jumbfBytes.length - 3] ^= 0xff;
assertCheck("29_mozilla_cq_verifies_full_history", cqRehydrated.query({ search: "JUMBF", trustBundle }).count === 0);
tamperedClaim.capsuleHistory[0].jumbfBytes[tamperedClaim.capsuleHistory[0].jumbfBytes.length - 3] = origByte;

const ucanSuite = generateAndWriteUcanTestVectors(resolve(RUNTIME_DIR, "ucan_vectors_check.json"));
assertCheck("30_filecoin_ucan_5_conformance_vectors", ucanSuite.allPassed && ucanSuite.vectors.length === 5);

let negUintBlocked = false;
try { encodeUint256Word(-1n); } catch { negUintBlocked = true; }
assertCheck("31_eip712_rejects_negative_uint256", negUintBlocked);

const advRoot = generateEd25519Identity("Adv Root");
const advWorker = generateEd25519Identity("Adv Worker");
const advAttacker = generateEd25519Identity("Adv Attacker");
const advTrustedPasskey = generateWebAuthnP256Identity("trusted-passkey");
const advAttackerPasskey = generateWebAuthnP256Identity("attacker-passkey");
const evalUnix = 1795723200;

const zeroSpendUcan = issueUcanToken({
  issuerSigner: advRoot,
  audienceDid: advWorker.keyId,
  capabilities: [{ with: "sacp://enclave/storage/*", can: "agent/invoke", nb: { allowedTools: ["ipfs_pin"], maxSpendAttoFil: "0" } }],
  facts: [{ webauthn_jwk_sha256: advTrustedPasskey.jwkSha256 }],
  expiresAtUnix: evalUnix + 3600
});

const zeroSpendViolation = createUcanExecutionReceipt({
  ucanToken: zeroSpendUcan.token,
  invocation: { resource: "sacp://enclave/storage/item1", action: "agent/invoke", toolName: "ipfs_pin", spendAttoFil: "1", inputPayload: {}, outputPayload: {} },
  executorEd25519Signer: advWorker
});
assertCheck("32_ucan_enforces_zero_spend_cap", verifyUcanExecutionReceipt({ receipt: zeroSpendViolation.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix }).decision === "DENY");

const traversalBundle = createUcanExecutionReceipt({
  ucanToken: zeroSpendUcan.token,
  invocation: { resource: "sacp://enclave/storage/../secret", action: "agent/invoke", toolName: "ipfs_pin", spendAttoFil: "0", inputPayload: {}, outputPayload: {} },
  executorEd25519Signer: advWorker
});
assertCheck("33_ucan_blocks_path_traversal", verifyUcanExecutionReceipt({ receipt: traversalBundle.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix }).decision === "DENY");

const forgedHeaderB64 = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "JWT", ucv: "0.10.0" })).toString("base64url");
const forgedPayloadB64 = Buffer.from(JSON.stringify({
  iss: advRoot.keyId,
  iss_pub_x: advAttacker.publicKeyX,
  aud: advWorker.keyId,
  att: [{ with: "sacp://enclave/storage/*", can: "agent/invoke", nb: { allowedTools: ["ipfs_pin"], maxSpendAttoFil: "0" } }],
  nbf: evalUnix - 100,
  exp: evalUnix + 3600
})).toString("base64url");
const forgedJwtSig = sign(null, Buffer.from(`${forgedHeaderB64}.${forgedPayloadB64}`), advAttacker.privateKey).toString("base64url");
const forgedSpoof = structuredClone(zeroSpendViolation.receipt);
forgedSpoof.ucan_token = `${forgedHeaderB64}.${forgedPayloadB64}.${forgedJwtSig}`;
forgedSpoof.invocation.spend_atto_fil = "0";
assertCheck("34_ucan_blocks_did_key_spoof", verifyUcanExecutionReceipt({ receipt: forgedSpoof, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix }).decision === "DENY");

const attackerWebAuthn = createUcanExecutionReceipt({
  ucanToken: zeroSpendUcan.token,
  invocation: { resource: "sacp://enclave/storage/item1", action: "agent/invoke", toolName: "ipfs_pin", spendAttoFil: "0", inputPayload: {}, outputPayload: {} },
  executorEd25519Signer: advWorker,
  delegatorWebAuthnP256Signer: advAttackerPasskey
});
assertCheck("35_webauthn_blocks_unpinned_p256_jwk", verifyUcanExecutionReceipt({
  receipt: attackerWebAuthn.receipt,
  trustedRootDid: advRoot.keyId,
  trustedWebAuthnPublicKeyJwk: advTrustedPasskey.publicKeyJwk,
  evalUnixSeconds: evalUnix
}).decision === "DENY");

const wrongOrigin = structuredClone(ucanSuite.vectors[0].receipt);
wrongOrigin.webauthn_p256_assertion = signWebAuthnAssertion({
  p256Signer: advTrustedPasskey,
  challengeBytes: Buffer.from(wrongOrigin.eip712.digest.slice(2), "hex"),
  origin: "https://phishing.evil.example"
});
assertCheck("36_webauthn_blocks_wrong_origin", verifyUcanExecutionReceipt({
  receipt: wrongOrigin,
  trustedRootDid: ucanSuite.trustedRootAuthority.did,
  trustedWebAuthnPublicKeyJwk: advTrustedPasskey.publicKeyJwk,
  evalUnixSeconds: evalUnix
}).decision === "DENY");

const rover = new EmbodiedRoverCustodyChain({
  dag,
  roverId: "rover-01",
  activeRuntimeManifest: qwenManifest,
  policyBundleHash: "rover-safety-v1",
  signer: signerAlpha
});
let nanBlocked = false;
try {
  rover.recordControlTick({
    sensorFrame: { lux: 300, thermal_c: Number.NaN, lidar_min_dist_m: undefined },
    actuatorCommand: { steering_rad: 0.0, throttle_pct: 20, brake_engaged: false, emergency_stop: false }
  });
} catch { nanBlocked = true; }
assertCheck("37_rover_fails_closed_on_nan_telemetry", nanBlocked);

rover.recordControlTick({
  sensorFrame: { lux: 410, thermal_c: 41.2, lidar_min_dist_m: 1.85, optical_frame_bytes_or_hex: "frame-001" },
  actuatorCommand: { steering_rad: 0.04, throttle_pct: 22, brake_engaged: false, emergency_stop: false }
});
const swap = rover.hotSwapRuntime(llamaManifest);
assertCheck("38_rover_cross_model_swap_receipt", swap.handoff.mode === "PORTABLE_SEMANTIC_CAUSAL_REHYDRATION");
assertCheck("39_offline_verifier_html_present", readFileSync(join(ROOT, "verifier", "verifier.html"), "utf8").includes("crypto.subtle"));

dag.close();
rmSync(RUNTIME_DIR, { recursive: true, force: true });

const elapsedMs = (performance.now() - t0).toFixed(1);
console.log(`SACP_OPEN_SUITE_PASSED: ${assertions.length}/${assertions.length} assertions in ${elapsedMs} ms`);
