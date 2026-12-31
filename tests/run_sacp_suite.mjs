#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SACP v0.1.4 Conformance, Adversarial Regression, Concurrent CAS & Headless Browser Suite
// Zero external npm dependencies (uses Node v24 built-in `node:crypto`, `node:sqlite`, `node:http`, `WebSocket`).

import "../verifier/sync.mjs";
import { testBudget014, testBudgetBrowser014 } from "./budget014.mjs";
import { testPicker014 } from "./picker014.mjs";
import { testSql014 } from "./sql014.mjs";
import { installLegacyTombstone } from "./legacy.mjs";
import { testBrowser013 } from "./browser013.mjs";
import { testRelease013 } from "./release013.mjs";
import { spawn } from "node:child_process";
import { sign } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  cborSha256Hex,
  DAG_CBOR_CID_TAG,
  DagCborCid,
  decodeCbor,
  decodeDagCbor,
  encodeCanonicalCbor,
  encodeDagCbor
} from "../sacp/cbor.mjs";
import {
  decodeDidKeyEd25519,
  encodeDidKeyEd25519,
  generateEd25519Identity,
  packSacpJumbf,
  parseSacpJumbf,
  SACP_CARRIER_STATUS,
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
  computeEip712InvocationDigest,
  createUcanExecutionReceipt,
  encodeUint256Word,
  ExecutionBudgetLedger,
  generateAndWriteUcanTestVectors,
  generateWebAuthnP256Identity,
  isCanonicalLowSP256P1363,
  issueUcanToken,
  keccak256Hex,
  P256_CURVE_ORDER_N,
  p256DerToP1363,
  p256P1363ToDer,
  signWebAuthnAssertion,
  UCAN_PROTOTYPE_TOKEN_FORMAT,
  verifyOfficialEip712MailVector,
  verifyUcanExecutionReceipt
} from "../sacp/adapters/filecoin_ucan.mjs";
import { EmbodiedRoverCustodyChain } from "../sacp/adapters/embodied_rover.mjs";
import { startOpenVerifierServer } from "../verifier/serve_verifier.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");
const scratch = resolve(ROOT, "evidence", "runtime_state");
mkdirSync(scratch, { recursive: true });
const RUNTIME_DIR = mkdtempSync(join(scratch, "suite-"));

const assertions = [];
function assertCheck(id, condition, detail = "") {
  const passed = Boolean(condition);
  assertions.push({ id, passed, detail: String(detail) });
  if (!passed) {
    throw new Error(`ASSERTION FAILED [${id}]: ${detail}`);
  }
}

function expectThrowsTypeError(fn) {
  try {
    fn();
    return false;
  } catch (err) {
    return err instanceof TypeError;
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

function locateBrowserBinary() {
  const candidates = [
    process.env.CHROME_BIN,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser"
  ].filter(Boolean);
  for (const p of candidates) {
    if (existsSync(p)) return p;
  }
  return null;
}

async function launchHeadlessBrowser(chromeBin) {
  const proc = spawn(
    chromeBin,
    [
      "--headless=new",
      "--user-data-dir=" + join(RUNTIME_DIR, "chrome-" + process.pid),
      ...(process.platform === "linux" ? ["--no-sandbox"] : []),
      "--disable-background-timer-throttling",
      "--disable-renderer-backgrounding",
      "--disable-backgrounding-occluded-windows",
      "--disable-gpu",
      "--disable-background-networking",
      "--disable-sync",
      "--disable-extensions",
      "--no-first-run",
      "--remote-debugging-port=0",
      "about:blank"
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  const wsUrl = await new Promise((resUrl, rej) => {
    let buf = "";
    const timer = setTimeout(() => rej(new Error("Timed out waiting for Chrome DevTools WS")), 15000);
    proc.stderr.on("data", chunk => {
      buf += chunk.toString("utf8");
      const m = buf.match(/DevTools listening on (ws:\/\/127\.0\.0\.1:\d+\/devtools\/browser\/[^\s]+)/);
      if (m) {
        clearTimeout(timer);
        resUrl(m[1]);
      }
    });
    proc.once("error", err => {
      clearTimeout(timer);
      rej(err);
    });
  });

  const ws = new WebSocket(wsUrl);
  await new Promise((res, rej) => {
    ws.addEventListener("open", res, { once: true });
    ws.addEventListener("error", rej, { once: true });
  });

  let nextId = 1;
  const pending = new Map();
  const externalNetworkUrls = [];

  ws.addEventListener("message", ev => {
    const msg = JSON.parse(ev.data.toString());
    if (msg.method === "Network.requestWillBeSent") {
      const u = msg.params?.request?.url || "";
      if (/^(https?|wss?):/i.test(u)) {
        externalNetworkUrls.push(u);
      }
    }
    if (msg.id && pending.has(msg.id)) {
      const { res, rej } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) rej(new Error(JSON.stringify(msg.error)));
      else res(msg.result);
    }
  });

  function send(method, params = {}, sessionId = undefined) {
    const id = nextId++;
    const payload = sessionId ? { id, method, params, sessionId } : { id, method, params };
    return new Promise((res, rej) => {
      if (process.env.SACP_TRACE) console.log("CDP", id, method, params.expression?.length ?? "");
      const timer = setTimeout(() => {
        pending.delete(id);
        rej(new Error("Chrome timeout on " + method + " #" + id));
      }, 20000);
      pending.set(id, { res: r => { clearTimeout(timer); res(r); }, rej: err => { clearTimeout(timer); rej(err); } });
      ws.send(JSON.stringify(payload));
    });
  }

  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Page.enable", {}, sessionId);
  await send("Runtime.enable", {}, sessionId);
  await send("Network.enable", {}, sessionId);

  return {
    send,
    sessionId,
    externalNetworkUrls,
    async close() {
      try { ws.close(); } catch {}
      if (proc.exitCode === null && proc.signalCode === null) {
        const exited = new Promise(r => proc.once("exit", r));
        proc.kill("SIGTERM");
        const timer = setTimeout(() => proc.kill("SIGKILL"), 5000);
        await exited;
        clearTimeout(timer);
      }
    }
  };
}

const t0 = performance.now();

assertCheck("01_zero_node_modules", !existsSync(join(ROOT, "node_modules")), "Zero external npm dependencies");

// ============================================================================
// 1. Canonical RFC 8949 CBOR & Strict IPLD DAG-CBOR Dual Codec Profile (`P1-R3`)
// ============================================================================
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

const protoPayload = encodeCanonicalCbor(new Map([["__proto__", { isAdminPolluted: true }], ["normal", 1]]));
const protoDecoded = decodeCbor(protoPayload);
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

// P1-R3: Strict IPLD DAG-CBOR Checks
const rfcHalf = encodeCanonicalCbor(0.5);
const dagHalf = encodeDagCbor(0.5);
assertCheck("09_dag_cbor_strict_float64_encoding",
  rfcHalf.byteLength === 3 &&
  rfcHalf[0] === 0xf9 &&
  dagHalf.byteLength === 9 &&
  dagHalf[0] === 0xfb &&
  Buffer.from(dagHalf).toString("hex") === "fb3fe0000000000000" &&
  decodeDagCbor(dagHalf) === 0.5
);

const sampleCidV1Bytes = Uint8Array.from(Buffer.from("017012202c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae", "hex"));
const dagCid = new DagCborCid(sampleCidV1Bytes);
const encodedCidCbor = encodeDagCbor({ link: dagCid });
const decodedCidObj = decodeDagCbor(encodedCidCbor);
assertCheck("10_dag_cbor_tag_42_cid_multibase_0x00_roundtrip",
  DAG_CBOR_CID_TAG === 42 &&
  encodedCidCbor.includes(0xd8) &&
  encodedCidCbor.includes(0x2a) &&
  decodedCidObj.link instanceof DagCborCid &&
  decodedCidObj.link.equals(dagCid) &&
  expectThrowsTypeError(() => decodeDagCbor(new Uint8Array([0xd8, 0x2a, 0x42, 0x01, 0x55]))) &&
  expectThrowsTypeError(() => decodeDagCbor(new Uint8Array([0xd8, 0x2a, 0x41, 0x00])))
);

const dagSortedBytes = encodeDagCbor({ aaa: 4, b: 2, aa: 3, a: 1 });
assertCheck("11_dag_cbor_length_first_canonical_key_order",
  Buffer.from(dagSortedBytes).toString("hex") === "a4616101616202626161036361616104" &&
  expectThrowsTypeError(() => decodeDagCbor(Buffer.from("a262616101616202", "hex")))
);

assertCheck("12_dag_cbor_rejects_forbidden_values_and_tags",
  expectThrowsTypeError(() => encodeDagCbor(Number.NaN)) &&
  expectThrowsTypeError(() => encodeDagCbor(Number.POSITIVE_INFINITY)) &&
  expectThrowsTypeError(() => encodeDagCbor(Number.NEGATIVE_INFINITY)) &&
  expectThrowsTypeError(() => encodeDagCbor(undefined)) &&
  expectThrowsTypeError(() => encodeDagCbor({ k: undefined })) &&
  expectThrowsTypeError(() => encodeDagCbor([undefined])) &&
  expectThrowsTypeError(() => encodeDagCbor(Symbol("x"))) &&
  expectThrowsTypeError(() => encodeDagCbor(() => {})) &&
  expectThrowsTypeError(() => encodeDagCbor(new Map([[1, "non-string-key"]]))) &&
  expectThrowsTypeError(() => encodeDagCbor({ $cborTag: 1, value: 0 })) &&
  expectThrowsTypeError(() => decodeDagCbor(new Uint8Array([0xf9, 0x38, 0x00]))) &&
  expectThrowsTypeError(() => decodeDagCbor(new Uint8Array([0xfa, 0x3f, 0x00, 0x00, 0x00]))) &&
  expectThrowsTypeError(() => decodeDagCbor(new Uint8Array([0xfb, 0x7f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]))) &&
  expectThrowsTypeError(() => decodeDagCbor(new Uint8Array([0xf7]))) &&
  expectThrowsTypeError(() => decodeDagCbor(new Uint8Array([0xc1, 0x00]))) &&
  expectThrowsTypeError(() => decodeDagCbor(new Uint8Array([0xa1, 0x01, 0x02]))) &&
  expectThrowsTypeError(() => decodeDagCbor(new Uint8Array([0x9f, 0x01, 0xff])))
);

// v0.1.2 Conformance: UTF-8 BOM preservation, lone UTF-16 surrogates, DAG-CBOR -0, & CIDv0/CIDv1 binary validation
const bomMapObj = { a: 1, "\uFEFFa": 2 };
const bomCoreDecoded = decodeCbor(encodeCanonicalCbor(bomMapObj));
const bomDagDecoded = decodeDagCbor(encodeDagCbor(bomMapObj));
const sampleCidV0Bytes = Uint8Array.from(Buffer.from("12202c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae", "hex"));
const validCidV0 = new DagCborCid(sampleCidV0Bytes);
const roundtripCidV0 = decodeDagCbor(encodeDagCbor(validCidV0));
assertCheck("12b_cbor_utf8_bom_lone_surrogates_neg_zero_and_cid_binary_validation",
  decodeCbor(encodeCanonicalCbor("\uFEFFa")) === "\uFEFFa" &&
  decodeDagCbor(encodeDagCbor("\uFEFFa")) === "\uFEFFa" &&
  Object.keys(bomCoreDecoded).length === 2 &&
  bomCoreDecoded.a === 1 &&
  bomCoreDecoded["\uFEFFa"] === 2 &&
  Object.keys(bomDagDecoded).length === 2 &&
  bomDagDecoded.a === 1 &&
  bomDagDecoded["\uFEFFa"] === 2 &&
  expectThrowsTypeError(() => encodeCanonicalCbor("\uD800")) &&
  expectThrowsTypeError(() => encodeDagCbor("\uD800")) &&
  expectThrowsTypeError(() => encodeDagCbor({ "\uD800": 1, "\uD801": 2 })) &&
  expectThrowsTypeError(() => encodeDagCbor(new Map([["\uDC00", 1]]))) &&
  Object.is(decodeCbor(encodeCanonicalCbor(-0)), -0) &&
  expectThrowsTypeError(() => encodeDagCbor(-0)) &&
  expectThrowsTypeError(() => decodeDagCbor(Buffer.from("fb8000000000000000", "hex"))) &&
  roundtripCidV0 instanceof DagCborCid &&
  roundtripCidV0.equals(validCidV0) &&
  expectThrowsTypeError(() => new DagCborCid(new Uint8Array([0x01]))) &&
  expectThrowsTypeError(() => decodeDagCbor(Buffer.from("d82a420001", "hex"))) &&
  expectThrowsTypeError(() => new DagCborCid(Buffer.from("01701220deadbeef", "hex"))) &&
  expectThrowsTypeError(() => new DagCborCid(Buffer.from("01700000", "hex"))) &&
  expectThrowsTypeError(() => new DagCborCid(Buffer.from("81007012202c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae", "hex")))
);

// ============================================================================
// 2. W3C did:key + Standalone JUMBF/COSE + CAWG 1.1 + Fail-Closed Trust (`P1-R7`, `P1-R8`, `P1-R12`)
// ============================================================================
const signerAlpha = generateEd25519Identity("Agent Alpha");
const signerBeta = generateEd25519Identity("Agent Beta");
const signerUntrusted = generateEd25519Identity("Untrusted Actor");

assertCheck("13_w3c_did_key_and_standalone_carrier_status",
  SACP_CARRIER_STATUS === "experimental_standalone_sacp_jumbf_cose_profile" &&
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
assertCheck("14_pack_jumbf_prevents_protocol_clobber_and_normalizes_cawg_keys",
  sampleJumbf.capsule.protocol === "freelife.sacp.v1" &&
  sampleJumbf.capsule.c2pa_carrier_status === SACP_CARRIER_STATUS &&
  Object.keys(sampleJumbf.capsule.assertions["cawg.training-mining"].entries).every(k => k.startsWith("cawg."))
);

// P1-R8: Omitted/null trustBundle MUST fail closed as UNTRUSTED with orthogonal booleans!
const unanchoredCheck = verifySacpJumbf(sampleJumbf.jumbfBytes);
assertCheck("15_jumbf_fails_closed_when_trust_bundle_missing",
  unanchoredCheck.valid === false &&
  unanchoredCheck.decision === "UNTRUSTED" &&
  unanchoredCheck.reason === "unanchored_missing_trust_bundle" &&
  unanchoredCheck.signatureValid === true &&
  unanchoredCheck.signerTrusted === false &&
  unanchoredCheck.revoked === false &&
  unanchoredCheck.headCurrent === true &&
  unanchoredCheck.usePermitted === true
);

assertCheck("16_jumbf_cose_cawg_allow_inference_deny_training",
  verifySacpJumbf(sampleJumbf.jumbfBytes, { trustBundle, requestedUse: "ai_inference" }).decision === "ALLOW" &&
  verifySacpJumbf(sampleJumbf.jumbfBytes, { trustBundle, requestedUse: "cawg.ai_inference" }).decision === "ALLOW" &&
  verifySacpJumbf(sampleJumbf.jumbfBytes, { trustBundle, requestedUse: "ai_training" }).decision === "DENY" &&
  verifySacpJumbf(sampleJumbf.jumbfBytes, { trustBundle, requestedUse: "ai_generative_training" }).decision === "DENY" &&
  verifySacpJumbf(sampleJumbf.jumbfBytes, { trustBundle, requestedUse: "data_mining" }).decision === "DENY"
);

// P1-R7: Constrained use fails closed unless explicitly satisfied; namespaced deny never shadowed by short alias!
const constrainedJumbf = packSacpJumbf({
  capsule: { capsule_id: "cap-constrained", dag_node_hash: sha256Hex("c1") },
  signer: signerAlpha,
  cawgOverrides: { entries: { ai_training: { use: "constrained" } } }
});
const namespacedDenyJumbf = packSacpJumbf({
  capsule: { capsule_id: "cap-ns-deny", dag_node_hash: sha256Hex("c2") },
  signer: signerAlpha,
  cawgOverrides: { entries: { "cawg.ai_inference": { use: "notAllowed" } } }
});
const policyConflictJumbf = packSacpJumbf({
  capsule: { capsule_id: "cap-pol-conflict", dag_node_hash: sha256Hex("c3") },
  signer: signerAlpha,
  cawgOverrides: { entries: { "cawg.ai_inference": { use: "notAllowed", policy: "ALLOW" } } }
});
assertCheck("17_cawg_constrained_and_namespaced_precedence_fail_closed",
  verifySacpJumbf(constrainedJumbf.jumbfBytes, { trustBundle, requestedUse: "ai_training" }).decision === "DENY" &&
  verifySacpJumbf(constrainedJumbf.jumbfBytes, {
    trustBundle,
    requestedUse: "ai_training",
    satisfiedConstraints: ["cawg.ai_training"]
  }).decision === "ALLOW" &&
  verifySacpJumbf(namespacedDenyJumbf.jumbfBytes, { trustBundle, requestedUse: "ai_inference" }).decision === "DENY" &&
  verifySacpJumbf(policyConflictJumbf.jumbfBytes, { trustBundle, requestedUse: "ai_inference" }).decision === "DENY"
);

const untrustedJumbf = packSacpJumbf({ capsule: { capsule_id: "cap-u", dag_node_hash: sha256Hex("u") }, signer: signerUntrusted });
assertCheck("18_jumbf_pinned_trust_flags_untrusted_and_expired_bundle",
  verifySacpJumbf(untrustedJumbf.jumbfBytes, { trustBundle, requestedUse: "ai_inference" }).decision === "UNTRUSTED" &&
  verifySacpJumbf(sampleJumbf.jumbfBytes, {
    trustBundle: { ...trustBundle, expiresAtIso: "2020-01-01T00:00:00Z" },
    requestedUse: "ai_inference"
  }).reason === "expired_trust_or_revocation_bundle"
);

const extraBox = makeRawBox("json", new TextEncoder().encode("{\"injected\":true}"));
const innerWith4thBox = new Uint8Array(sampleJumbf.jumbfBytes.length - 8 + extraBox.length);
innerWith4thBox.set(sampleJumbf.jumbfBytes.subarray(8), 0);
innerWith4thBox.set(extraBox, sampleJumbf.jumbfBytes.length - 8);
assertCheck("19_jumbf_rejects_unsigned_4th_child_box",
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
assertCheck("20_jumbf_rejects_missing_protected_kid", verifySacpJumbf(noKidJumbf, { trustBundle }).reason === "missing_protected_cose_kid");

// v0.1.2 Conformance: RFC 9052 Section 3.1 COSE `crit` (header label 2) enforcement
function buildSignedJumbfWithCustomCoseHeaders(protectedMap, unprotectedPatch = null) {
  const protBytes = encodeCanonicalCbor(protectedMap);
  const sigBytes = new Uint8Array(sign(
    null,
    Buffer.from(encodeCanonicalCbor(["Signature1", protBytes, parsedSample.jumdPayload, parsedSample.cborPayload])),
    signerAlpha.privateKey
  ));
  const unprot = unprotectedPatch
    ? { ...parsedSample.cose.unprotectedHeader, ...unprotectedPatch }
    : parsedSample.cose.unprotectedHeader;
  return makeRawBox("jumb", new Uint8Array([
    ...makeRawBox("jumd", parsedSample.jumdPayload),
    ...makeRawBox("cbor", parsedSample.cborPayload),
    ...makeRawBox("cose", encodeCanonicalCbor([protBytes, unprot, null, sigBytes]))
  ]));
}
const kidBytesAlpha = new TextEncoder().encode(signerAlpha.keyId);
const critEmptyJumbf = buildSignedJumbfWithCustomCoseHeaders(
  new Map([[1, -8], [2, []], [3, "application/cbor"], [4, kidBytesAlpha]])
);
const critMissingTargetJumbf = buildSignedJumbfWithCustomCoseHeaders(
  new Map([[1, -8], [2, ["must-understand"]], [3, "application/cbor"], [4, kidBytesAlpha]])
);
const critUnknownTargetJumbf = buildSignedJumbfWithCustomCoseHeaders(
  new Map([[1, -8], [2, ["must-understand"]], [3, "application/cbor"], [4, kidBytesAlpha], ["must-understand", "deny-everything"]])
);
const critUnprotectedJumbf = buildSignedJumbfWithCustomCoseHeaders(
  new Map([[1, -8], [3, "application/cbor"], [4, kidBytesAlpha]]),
  { 2: [1] }
);
const critValidSupportedJumbf = buildSignedJumbfWithCustomCoseHeaders(
  new Map([[1, -8], [2, [1, 3, 4]], [3, "application/cbor"], [4, kidBytesAlpha]])
);
assertCheck("20b_cose_rfc9052_crit_protected_header_enforcement",
  verifySacpJumbf(critEmptyJumbf, { trustBundle }).decision === "DENY" &&
  verifySacpJumbf(critEmptyJumbf, { trustBundle }).reason === "unsupported_or_malformed_cose_crit_header" &&
  verifySacpJumbf(critMissingTargetJumbf, { trustBundle }).decision === "DENY" &&
  verifySacpJumbf(critMissingTargetJumbf, { trustBundle }).reason === "unsupported_or_malformed_cose_crit_header" &&
  verifySacpJumbf(critUnknownTargetJumbf, { trustBundle }).decision === "DENY" &&
  verifySacpJumbf(critUnknownTargetJumbf, { trustBundle }).reason === "unsupported_or_malformed_cose_crit_header" &&
  verifySacpJumbf(critUnprotectedJumbf, { trustBundle }).decision === "DENY" &&
  verifySacpJumbf(critUnprotectedJumbf, { trustBundle }).reason === "unsupported_or_malformed_cose_crit_header" &&
  verifySacpJumbf(critValidSupportedJumbf, { trustBundle }).decision === "ALLOW"
);

const badDateJumbf = packSacpJumbf({
  capsule: { capsule_id: "cap-baddate", dag_node_hash: sha256Hex("bd"), valid_until: "not-a-valid-iso-date" },
  signer: signerAlpha
});
assertCheck("21_jumbf_rejects_nan_validity_timestamps", verifySacpJumbf(badDateJumbf.jumbfBytes, { trustBundle }).reason === "invalid_validity_timestamps");

// ============================================================================
// 3. SQLite WAL CAS DAG, Recursive Schema Digests, Lineage & Signed Tombstones (`P1-R4`, `P1-R5`, `P1-R15`, `P2-R3`)
// ============================================================================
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

// P1-R15: Nested JSON Schema constraint & type sensitivity
const nestedSchemaMax10 = [{ name: "transfer", parameters: { type: "object", properties: { amount: { type: "integer", maximum: 10 } } } }];
const nestedSchemaMax1M = [{ name: "transfer", parameters: { type: "object", properties: { amount: { type: "integer", maximum: 1000000 } } } }];
const nestedPropOrderA = [{ name: "transfer", parameters: { type: "object", properties: { amount: { type: "integer" }, memo: { type: "string" } } } }];
const nestedPropOrderB = [{ name: "transfer", parameters: { type: "object", properties: { memo: { type: "string" }, amount: { type: "integer" } } } }];
assertCheck("22_recursive_schema_digest_catches_nested_constraints_and_order",
  computeSchemaDigests([{ name: "a", parameters: { "x,y": "string" } }]).schemaOrderSha256 !==
  computeSchemaDigests([{ name: "a", parameters: { x: "string", y: "string" } }]).schemaOrderSha256 &&
  computeSchemaDigests(nestedSchemaMax10).schemaOrderSha256 !== computeSchemaDigests(nestedSchemaMax1M).schemaOrderSha256 &&
  computeSchemaDigests(nestedSchemaMax10).schemaSetSha256 !== computeSchemaDigests(nestedSchemaMax1M).schemaSetSha256 &&
  computeSchemaDigests(nestedPropOrderA).schemaOrderSha256 !== computeSchemaDigests(nestedPropOrderB).schemaOrderSha256 &&
  computeSchemaDigests(nestedPropOrderA).schemaSetSha256 === computeSchemaDigests(nestedPropOrderB).schemaSetSha256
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
assertCheck("23_50_signed_capsules_committed", head !== null);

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
assertCheck("24_atomic_409_cas_conflict_logs_fork",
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
assertCheck("25_409_replay_conflict_distinct_from_cas", replayErr instanceof ReplayConflictError && replayErr.status === 409);

assertCheck("26_lineage_verified_and_fails_closed_without_trust_bundle",
  dag.verifyStreamLineage("stream-50", { pinnedHeadHash: head, expectedSchemaOrderSha256: expectedSchemaOrder, trustBundle }).valid === true &&
  dag.verifyStreamLineage("stream-50", { pinnedHeadHash: head }).valid === false
);

assertCheck("27_rollback_against_pinned_head_rejected",
  dag.verifyStreamLineage("stream-50", { pinnedHeadHash: head, overrideNodes: dag.getStreamNodes("stream-50").slice(0, 30), trustBundle }).reason === "rollback_detected_against_pinned_head"
);

const tamperedNodes = dag.getStreamNodes("stream-50");
tamperedNodes[5].jumbfBytes[tamperedNodes[5].jumbfBytes.length - 5] ^= 0xff;
assertCheck("28_jumbf_byte_tamper_rejected", !dag.verifyStreamLineage("stream-50", { pinnedHeadHash: head, overrideNodes: tamperedNodes, trustBundle }).valid);

// P1-R4: Reordering signed nodes with edited unsigned seq/parent_hash columns, cross-stream splicing, and column forgery
const threeNodes = dag.getStreamNodes("stream-50").slice(0, 3);
const reorderedThree = [
  { ...threeNodes[1], seq: 1, parent_hash: null },
  { ...threeNodes[0], seq: 2, parent_hash: threeNodes[1].node_hash },
  { ...threeNodes[2], seq: 3, parent_hash: threeNodes[0].node_hash }
];
const splicedOtherNodes = [
  { ...dag.getStreamNodes("replay-stream")[0], stream_id: "stream-50" },
  ...threeNodes.slice(1)
];
const forgedSchemaColNodes = dag.getStreamNodes("stream-50").map((n, idx) =>
  idx === 0 ? { ...n, schema_order_sha256: sha256Hex("forged-column") } : n
);
assertCheck("29_lineage_blocks_node_reordering_splicing_and_column_forgery",
  dag.verifyStreamLineage("stream-50", { trustBundle, overrideNodes: reorderedThree }).valid === false &&
  dag.verifyStreamLineage("stream-50", { trustBundle, overrideNodes: splicedOtherNodes }).valid === false &&
  dag.verifyStreamLineage("stream-50", { trustBundle, overrideNodes: forgedSchemaColNodes }).valid === false
);

// P1-R5: Unsigned `purged=1` rejected; untrusted tombstone rejected; trusted signed tombstone verified!
const unsignedPurgedNodes = dag.getStreamNodes("stream-50").slice(0, 3).map(n => ({
  ...n,
  purged: 1,
  jumbfBytes: new Uint8Array(0),
  nodeBody: { unverified: true }
}));
assertCheck("30_unsigned_purged_tombstone_fails_closed",
  dag.verifyStreamLineage("stream-50", { trustBundle, overrideNodes: unsignedPurgedNodes }).valid === false &&
  dag.verifyStreamLineage("stream-50", { trustBundle, overrideNodes: unsignedPurgedNodes }).reason === "unsigned_or_invalid_tombstone"
);

const tStream1 = dag.appendTransition({ streamId: "tombstone-stream", expectedHead: null, runtimeModelId: "m", policyBundleHash: "p", outputText: "1", signer: signerAlpha });
const tStream2 = dag.appendTransition({ streamId: "tombstone-stream", expectedHead: tStream1.nodeHash, runtimeModelId: "m", policyBundleHash: "p", outputText: "2", signer: signerAlpha });
const tStream3 = dag.appendTransition({ streamId: "tombstone-stream", expectedHead: tStream2.nodeHash, runtimeModelId: "m", policyBundleHash: "p", outputText: "3", signer: signerAlpha });

dag.db.exec("SAVEPOINT archival_fixture");
installLegacyTombstone(dag, tStream2.nodeHash, {
  signer: signerUntrusted,
  reason: "untrusted_deletion_attempt",
  retentionPolicyVersion: "ret-v1"
});
const untrustedTombCheck = dag.verifyStreamLineage("tombstone-stream", { pinnedHeadHash: tStream3.nodeHash, trustBundle });

dag.db.exec("ROLLBACK TO archival_fixture; RELEASE archival_fixture");
dag.tombstoneNodePayload(tStream2.nodeHash, {
  signer: signerAlpha,
  reason: "scheduled_retention_redaction",
  retentionPolicyVersion: "ret-v1"
});
const trustedTombCheck = dag.verifyStreamLineage("tombstone-stream", { pinnedHeadHash: tStream3.nodeHash, trustBundle });
assertCheck("31_signed_tombstone_requires_trusted_authority_and_preserves_chain",
  untrustedTombCheck.valid === false &&
  untrustedTombCheck.reason === "unsigned_or_invalid_tombstone" &&
  trustedTombCheck.valid === true &&
  trustedTombCheck.reason === "causal_lineage_verified_with_signed_tombstones" &&
  trustedTombCheck.tombstonedCount === 1
);

// Blocker 2 Regression: SQLite tail-row deletion without pinnedHeadHash & tombstoned schema column tamper
const tailDelDag = new SacpCasDag(":memory:");
const td1 = tailDelDag.appendTransition({ streamId: "tail-del", expectedHead: null, runtimeModelId: "m", policyBundleHash: "p", outputText: "1", signer: signerAlpha });
tailDelDag.appendTransition({ streamId: "tail-del", expectedHead: td1.nodeHash, runtimeModelId: "m", policyBundleHash: "p", outputText: "2", signer: signerAlpha });
tailDelDag.db.prepare("DELETE FROM dag_nodes WHERE stream_id = ? AND seq = 2").run("tail-del");
const tailDelRes = tailDelDag.verifyStreamLineage("tail-del", { trustBundle });
tailDelDag.close();

const tombSchemaTamperNodes = dag.getStreamNodes("tombstone-stream").map(n =>
  n.seq === 2 ? { ...n, schema_order_sha256: sha256Hex("tampered-tombstone-schema") } : n
);
assertCheck("31b_sqlite_tail_deletion_without_pinned_head_and_tombstone_schema_tamper_blocked",
  tailDelRes.valid === false &&
  tailDelRes.reason === "sqlite_stream_head_table_mismatch" &&
  dag.verifyStreamLineage("tombstone-stream", { trustBundle, overrideNodes: tombSchemaTamperNodes }).valid === false
);

// v0.1.2 Conformance: Full SQLite projected column & tombstoned `node_json` metadata cross-check
const colMutationsOk = [
  ["runtime_model_id", "forged-model"],
  ["policy_bundle_hash", "forged-policy"],
  ["prompt_sha256", sha256Hex("forged-prompt")],
  ["tool_io_sha256", sha256Hex("forged-tool-io")],
  ["output_sha256", sha256Hex("forged-output")],
  ["created_at", "1999-12-31T23:59:59Z"]
].every(([colName, badVal]) => {
  const colDag = new SacpCasDag(":memory:");
  const c1 = colDag.appendTransition({ streamId: "col-check", expectedHead: null, runtimeModelId: "m1", policyBundleHash: "p1", promptText: "pr1", outputText: "o1", signer: signerAlpha });
  colDag.appendTransition({ streamId: "col-check", expectedHead: c1.nodeHash, runtimeModelId: "m1", policyBundleHash: "p1", promptText: "pr2", outputText: "o2", signer: signerAlpha });
  colDag.db.prepare(`UPDATE dag_nodes SET ${colName} = ? WHERE stream_id = ? AND seq = 1`).run(badVal, "col-check");
  const check = colDag.verifyStreamLineage("col-check", { trustBundle });
  colDag.close();
  return check.valid === false;
});
const tombJsonTamperDag = new SacpCasDag(":memory:");
const tj1 = tombJsonTamperDag.appendTransition({ streamId: "tomb-json", expectedHead: null, runtimeModelId: "m", policyBundleHash: "p", outputText: "1", signer: signerAlpha });
tombJsonTamperDag.tombstoneNodePayload(tj1.nodeHash, { signer: signerAlpha, reason: "authorized_retention", retentionPolicyVersion: "ret-v1" });
const tjRow = tombJsonTamperDag.db.prepare("SELECT node_json FROM dag_nodes WHERE node_hash = ?").get(tj1.nodeHash);
const mutatedTombReason = { ...JSON.parse(tjRow.node_json), reason: "spoofed_reason" };
tombJsonTamperDag.db.prepare("UPDATE dag_nodes SET node_json = ? WHERE node_hash = ?").run(JSON.stringify(mutatedTombReason), tj1.nodeHash);
const tombReasonTamperRes = tombJsonTamperDag.verifyStreamLineage("tomb-json", { trustBundle });
const mutatedTombRetVer = { ...JSON.parse(tjRow.node_json), retention_policy_version: "spoofed-v9" };
tombJsonTamperDag.db.prepare("UPDATE dag_nodes SET node_json = ? WHERE node_hash = ?").run(JSON.stringify(mutatedTombRetVer), tj1.nodeHash);
const tombRetVerTamperRes = tombJsonTamperDag.verifyStreamLineage("tomb-json", { trustBundle });
tombJsonTamperDag.close();
assertCheck("31c_sqlite_all_projected_columns_and_tombstone_json_cross_checked",
  colMutationsOk &&
  tombReasonTamperRes.valid === false &&
  tombReasonTamperRes.reason === "unsigned_or_invalid_tombstone" &&
  tombRetVerTamperRes.valid === false &&
  tombRetVerTamperRes.reason === "unsigned_or_invalid_tombstone"
);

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
assertCheck("32_schema_order_permutation_detected",
  dag.verifyStreamLineage("schema-order-stream", { expectedSchemaOrderSha256: expectedSchemaOrder, trustBundle }).reason === "schema_order_mutation_detected_at_seq_2"
);

// P2-R3: Multi-Process Concurrent SQLite WAL CAS Contention Test
const mpDbPath = resolve(RUNTIME_DIR, "mp_concurrent_cas.sqlite3");
rmSync(mpDbPath, { force: true });
rmSync(mpDbPath + "-wal", { force: true });
rmSync(mpDbPath + "-shm", { force: true });
const mpDag = new SacpCasDag(mpDbPath);
const mpGenesis = mpDag.appendTransition({
  streamId: "mp-race",
  expectedHead: null,
  runtimeModelId: "Qwen-2.5-32B-FP16",
  policyBundleHash: "pol-mp",
  outputText: "genesis",
  signer: signerAlpha
});
mpDag.close();

const workerCount = 6;
const workerScript = `
  import { SacpCasDag } from ${JSON.stringify(resolve(ROOT, "sacp", "cas_dag.mjs"))};
  import { importEd25519PrivateKeyFromJwk } from ${JSON.stringify(resolve(ROOT, "sacp", "jumbf.mjs"))};
  const [dbPath, expectedHead, keyId, pubX, privD, workerIdx] = process.argv.slice(1);
  const signer = {
    keyId,
    publicKeyX: pubX,
    privateKeyD: privD,
    privateKey: importEd25519PrivateKeyFromJwk(pubX, privD)
  };
  const d = new SacpCasDag(dbPath);
  try {
    const tx = d.appendTransition({
      streamId: "mp-race",
      expectedHead,
      runtimeModelId: "Qwen-2.5-32B-FP16",
      policyBundleHash: "pol-mp",
      nonce: "mp-worker-" + workerIdx,
      outputText: "worker-" + workerIdx,
      signer
    });
    process.stdout.write(JSON.stringify({ status: 200, seq: tx.seq, nodeHash: tx.nodeHash }) + "\\n");
  } catch (err) {
    process.stdout.write(JSON.stringify({ status: err.status || 500, code: err.code || err.name }) + "\\n");
  } finally {
    d.close();
  }
`;

const mpResults = await Promise.all(
  Array.from({ length: workerCount }, (_, idx) => new Promise((res, rej) => {
    const child = spawn(
      process.execPath,
      [
        "--no-warnings",
        "--input-type=module",
        "-e",
        workerScript,
        mpDbPath,
        mpGenesis.nodeHash,
        signerAlpha.keyId,
        signerAlpha.publicKeyX,
        signerAlpha.privateKeyD,
        String(idx)
      ],
      { stdio: ["ignore", "pipe", "pipe"] }
    );
    let out = "";
    let errOut = "";
    child.stdout.on("data", c => { out += c.toString("utf8"); });
    child.stderr.on("data", c => { errOut += c.toString("utf8"); });
    child.once("exit", code => {
      if (code !== 0) return rej(new Error(`MP worker exited ${code}: ${errOut}`));
      res(JSON.parse(out.trim()));
    });
  }))
);

const mpVerifyDag = new SacpCasDag(mpDbPath);
const mpWinners = mpResults.filter(r => r.status === 200);
const mpConflicts = mpResults.filter(r => r.status === 409 && r.code === "CAS_CONFLICT");
const mpLineage = mpVerifyDag.verifyStreamLineage("mp-race", { trustBundle });
const mpForks = mpVerifyDag.listForks("mp-race");
mpVerifyDag.close();
assertCheck("33_multiprocess_concurrent_sqlite_cas_single_winner_and_5_forks",
  mpWinners.length === 1 &&
  mpConflicts.length === workerCount - 1 &&
  mpForks.length === workerCount - 1 &&
  mpLineage.valid === true &&
  mpLineage.checkedNodes === 2
);

const qwenManifest = {
  model_id: "Qwen-2.5-32B-FP16",
  model_sha256: sha256Hex("qwen-2.5-32b-weights"),
  tokenizer_sha256: sha256Hex("qwen-tiktoken-152k"),
  dtype: "FP16",
  quant: "NONE",
  runtime_abi: "mlx-arm64-abi-v3"
};
const llamaManifest = {
  model_id: "Llama-3.3-70B-INT4",
  model_sha256: sha256Hex("llama-3.3-70b-weights"),
  tokenizer_sha256: sha256Hex("llama3-sentencepiece-128k"),
  dtype: "INT4",
  quant: "AWQ_4BIT",
  runtime_abi: "mlx-arm64-abi-v3"
};
const fastPathDecision = evaluateShardHandoff(qwenManifest, { ...qwenManifest });
const rehydrateDecision = evaluateShardHandoff(qwenManifest, llamaManifest, { headHash: head });
assertCheck("34_layer_c_manifest_compatibility_decisions",
  fastPathDecision.evaluationScope === "manifest_compatibility_decision" &&
  fastPathDecision.mode === "ZERO_COPY_POSIX_SHM_FAST_PATH" &&
  rehydrateDecision.evaluationScope === "manifest_compatibility_decision" &&
  rehydrateDecision.mode === "PORTABLE_SEMANTIC_CAUSAL_REHYDRATION"
);

// ============================================================================
// 4. Adapters: `mozilla_cq` (`P1-R6`), `filecoin_ucan` (`P1-R2`, `R9..R11`, `R14`), `embodied_rover` (`P2-R2`)
// ============================================================================
const cq = new MozillaCqKnowledgeCommons({ dag });
const prop = cq.propose({
  topic: "C2PA JUMBF Agent State",
  statement: "Carry SACP CBOR capsules inside ISO/IEC 19566-5 jumb superboxes.",
  evidenceRefs: ["ISO-19566-5"],
  domainTags: ["protocol"],
  agentSigner: signerAlpha
});
cq.endorse({ claimId: prop.claimId, rationale: "Verified in WebCrypto", agentSigner: signerBeta });
assertCheck("35_mozilla_cq_propose_endorse_and_fail_closed_without_trust",
  cq.query({ search: "JUMBF", trustBundle }).count === 1 &&
  cq.query({ search: "JUMBF" }).valid === false &&
  cq.query({ search: "JUMBF" }).count === 0
);

let unauthRevokeBlocked = false;
try { cq.revoke({ claimId: prop.claimId, reason: "Griefing", agentSigner: signerBeta }); } catch (e) { unauthRevokeBlocked = e.status === 403; }
assertCheck("36_mozilla_cq_blocks_third_party_revoke", unauthRevokeBlocked);

const cqRehydrated = new MozillaCqKnowledgeCommons({ dag });
assertCheck("37_mozilla_cq_rehydrates_from_verified_jumbf", cqRehydrated.query({ search: "JUMBF", trustBundle }).count === 1);

const tamperedClaim = cqRehydrated.claims.get(prop.claimId);
const origByte = tamperedClaim.capsuleHistory[0].jumbfBytes[tamperedClaim.capsuleHistory[0].jumbfBytes.length - 3];
tamperedClaim.capsuleHistory[0].jumbfBytes[tamperedClaim.capsuleHistory[0].jumbfBytes.length - 3] ^= 0xff;
assertCheck("38_mozilla_cq_verifies_full_history", cqRehydrated.query({ search: "JUMBF", trustBundle }).count === 0);
tamperedClaim.capsuleHistory[0].jumbfBytes[tamperedClaim.capsuleHistory[0].jumbfBytes.length - 3] = origByte;

// P1-R6 PoC: Direct SQLite `UPDATE dag_nodes SET node_json = ...` rejected on rehydration and query!
const cqTamperDag = new SacpCasDag(":memory:");
const cqBeforeTamper = new MozillaCqKnowledgeCommons({ dag: cqTamperDag });
cqBeforeTamper.propose({ topic: "audit", statement: "Original signed statement", agentSigner: signerAlpha });
const cqRow = cqTamperDag.db.prepare("SELECT node_hash, node_json FROM dag_nodes WHERE stream_id = ?").get("mozilla-cq-commons");
const mutatedJson = JSON.parse(cqRow.node_json);
mutatedJson.payload.statement = "Unsigned replacement statement";
cqTamperDag.db.prepare("UPDATE dag_nodes SET node_json = ? WHERE node_hash = ?").run(JSON.stringify(mutatedJson), cqRow.node_hash);
const cqAfterTamper = new MozillaCqKnowledgeCommons({ dag: cqTamperDag });
assertCheck("39_mozilla_cq_rejects_unsigned_sqlite_node_json_mutation",
  cqAfterTamper.tamperedNodes.length === 1 &&
  cqAfterTamper.query({ trustBundle }).valid === false &&
  cqAfterTamper.query({ trustBundle }).count === 0 &&
  cqBeforeTamper.query({ trustBundle }).count === 0
);
cqTamperDag.close();

// Blocker 1 Regression: Tombstoning a `revoke` node cannot resurrect retracted claim, and untrusted 1-node tombstone fails closed!
const cqResurrectDag = new SacpCasDag(":memory:");
const cqRes1 = new MozillaCqKnowledgeCommons({ dag: cqResurrectDag });
const revTarget = cqRes1.propose({ topic: "retraction", statement: "Retracted hypothesis", agentSigner: signerAlpha });
const revOp = cqRes1.revoke({ claimId: revTarget.claimId, reason: "Falsified on metal", agentSigner: signerAlpha });
cqResurrectDag.tombstoneNodePayload(revOp.capsuleTx.nodeHash, {
  signer: signerAlpha,
  reason: "redact_revocation",
  retentionPolicyVersion: "v1"
});
const cqResRehydrated = new MozillaCqKnowledgeCommons({ dag: cqResurrectDag });
const cqResQuery = cqResRehydrated.query({ trustBundle });
cqResurrectDag.close();

const cqSingleDag = new SacpCasDag(":memory:");
const cqSingle = new MozillaCqKnowledgeCommons({ dag: cqSingleDag });
const singleProp = cqSingle.propose({ topic: "single", statement: "Single node claim", agentSigner: signerAlpha });
installLegacyTombstone(cqSingleDag, singleProp.capsuleTx.nodeHash, {
  signer: signerUntrusted,
  reason: "untrusted_wipe",
  retentionPolicyVersion: "v1"
});
const cqSingleRehydrated = new MozillaCqKnowledgeCommons({ dag: cqSingleDag });
const cqSingleQuery = cqSingleRehydrated.query({ trustBundle });
cqSingleDag.close();

assertCheck("39b_mozilla_cq_blocks_tombstone_claim_resurrection_and_untrusted_1node_tombstone",
  cqResQuery.valid === false &&
  cqResQuery.decision === "DENY" &&
  cqResQuery.count === 0 &&
  cqSingleRehydrated.claims.size === 0 &&
  cqSingleQuery.valid === false &&
  cqSingleQuery.decision === "DENY" &&
  cqSingleQuery.count === 0
);

// v0.1.2 Conformance: Sibling `MozillaCqKnowledgeCommons` instance revocation & flag freshness
const cqSibDag = new SacpCasDag(":memory:");
const cqPeerA = new MozillaCqKnowledgeCommons({ dag: cqSibDag, streamId: "cq-sibling" });
const sibProp1 = cqPeerA.propose({ topic: "medicine", statement: "Initial unverified claim", agentSigner: signerAlpha });
const sibProp2 = cqPeerA.propose({ topic: "physics", statement: "Disputed measurement", agentSigner: signerAlpha });
const cqPeerB = new MozillaCqKnowledgeCommons({ dag: cqSibDag, streamId: "cq-sibling" });
cqPeerB.revoke({ claimId: sibProp1.claimId, reason: "Dangerous misinformation retracted", agentSigner: signerAlpha });
cqPeerB.flag({ claimId: sibProp2.claimId, reason: "Sensor calibration error", agentSigner: signerBeta });
const peerAQueryDefault = cqPeerA.query({ trustBundle });
const peerAQueryAll = cqPeerA.query({ trustBundle, includeFlaggedOrRevoked: true });
let peerAEndorseRevokedBlocked = false;
try {
  cqPeerA.endorse({ claimId: sibProp1.claimId, rationale: "Stale endorse attempt", agentSigner: signerBeta });
} catch {
  peerAEndorseRevokedBlocked = true;
}
cqSibDag.close();
assertCheck("39c_mozilla_cq_sibling_instance_revoke_and_flag_freshness",
  peerAQueryDefault.valid === true &&
  peerAQueryDefault.decision === "ALLOW" &&
  peerAQueryDefault.count === 0 &&
  peerAQueryAll.count === 2 &&
  peerAQueryAll.results.find(r => r.claimId === sibProp1.claimId)?.status === "REVOKED" &&
  peerAQueryAll.results.find(r => r.claimId === sibProp2.claimId)?.status === "FLAGGED" &&
  peerAEndorseRevokedBlocked
);

// P1-R11 & P1-R14: Official Keccak/EIP-712 vectors + Byte-deterministic 5-vector generator
const mailVectorCheck = verifyOfficialEip712MailVector();
assertCheck("40_official_keccak256_and_eip712_mail_vectors",
  mailVectorCheck.passed === true &&
  keccak256Hex("") === "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470" &&
  keccak256Hex("abc") === "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
);

const vecPathA = resolve(RUNTIME_DIR, "ucan_det_a.json");
const vecPathB = resolve(RUNTIME_DIR, "ucan_det_b.json");
const ucanSuite = generateAndWriteUcanTestVectors(vecPathA);
generateAndWriteUcanTestVectors(vecPathB);
const vecJsonA = readFileSync(vecPathA, "utf8");
const vecJsonB = readFileSync(vecPathB, "utf8");
const committedVecJson = readFileSync(resolve(ROOT, "evidence", "ucan_eip712_test_vectors.json"), "utf8");
const committedLegacyVecJson = readFileSync(resolve(ROOT, "evidence", "ucan_rfp3_test_vectors.json"), "utf8");
assertCheck("41_ucan_5_vectors_byte_deterministic_and_free_of_bafyucan",
  ucanSuite.allPassed &&
  ucanSuite.vectors.length === 5 &&
  vecJsonA === vecJsonB &&
  vecJsonA === committedVecJson &&
  committedVecJson === committedLegacyVecJson &&
  !vecJsonA.includes("bafyucan") &&
  !vecJsonA.includes("yubikey") &&
  ucanSuite.tokenFormat === UCAN_PROTOTYPE_TOKEN_FORMAT &&
  ucanSuite.vectors[0].prototypeTokenDigest.startsWith("sha256:")
);

let negUintBlocked = false;
try { encodeUint256Word(-1n); } catch { negUintBlocked = true; }
assertCheck("42_eip712_rejects_negative_uint256", negUintBlocked);

// P1-R9 & P1-R10 PoCs: Stripped WebAuthn, DER <-> P1363 + Low-S, Live Clock Default, Exact Expiry (`>= exp`)
const validDemoReceipt = ucanSuite.vectors[0].receipt;
const strippedDemoReceipt = structuredClone(validDemoReceipt);
delete strippedDemoReceipt.webauthn_p256_assertion;
const strippedRes = verifyUcanExecutionReceipt({
  receipt: strippedDemoReceipt,
  trustedRootDid: ucanSuite.trustedRootAuthority.did,
  trustedWebAuthnPublicKeyJwk: ucanSuite.trustedRootAuthority.trustedWebAuthnPublicKeyJwk,
  evalUnixSeconds: ucanSuite.replayEvalUnixSeconds
});
const liveClockRes = verifyUcanExecutionReceipt({
  receipt: validDemoReceipt,
  trustedRootDid: ucanSuite.trustedRootAuthority.did,
  trustedWebAuthnPublicKeyJwk: ucanSuite.trustedRootAuthority.trustedWebAuthnPublicKeyJwk
});
const exactExpiryRes = verifyUcanExecutionReceipt({
  receipt: validDemoReceipt,
  trustedRootDid: ucanSuite.trustedRootAuthority.did,
  trustedWebAuthnPublicKeyJwk: ucanSuite.trustedRootAuthority.trustedWebAuthnPublicKeyJwk,
  evalUnixSeconds: ucanSuite.replayEvalUnixSeconds + 3600
});
const invalidFloatEvalTimeRes = verifyUcanExecutionReceipt({
  receipt: validDemoReceipt,
  trustedRootDid: ucanSuite.trustedRootAuthority.did,
  trustedWebAuthnPublicKeyJwk: ucanSuite.trustedRootAuthority.trustedWebAuthnPublicKeyJwk,
  evalUnixSeconds: 1795723200.5
});
assertCheck("43_ucan_blocks_stripped_passkey_frozen_clock_and_exact_expiry",
  strippedRes.decision === "DENY" &&
  strippedRes.reason === "missing_required_webauthn_assertion" &&
  liveClockRes.decision === "DENY" &&
  exactExpiryRes.decision === "DENY" &&
  exactExpiryRes.reason === "expired_ucan_capability" &&
  invalidFloatEvalTimeRes.decision === "DENY" &&
  invalidFloatEvalTimeRes.reason === "invalid_eval_unix_seconds"
);

// DER <-> P1363 round-trip and high-S (`N - s`) rejection
const origP1363 = Buffer.from(validDemoReceipt.webauthn_p256_assertion.signatureP1363B64u, "base64url");
const derEncoded = p256P1363ToDer(origP1363);
const roundtripP1363 = p256DerToP1363(derEncoded);
const rPart = origP1363.subarray(0, 32);
const sBig = BigInt("0x" + origP1363.subarray(32, 64).toString("hex"));
const highSBig = P256_CURVE_ORDER_N - sBig;
const highSP1363 = Buffer.concat([rPart, Buffer.from(highSBig.toString(16).padStart(64, "0"), "hex")]);
const highSReceipt = structuredClone(validDemoReceipt);
highSReceipt.webauthn_p256_assertion.signatureP1363B64u = highSP1363.toString("base64url");
delete highSReceipt.webauthn_p256_assertion.signatureDerB64u;
delete highSReceipt.webauthn_assertion_sha256;
assertCheck("44_webauthn_der_p1363_roundtrip_and_low_s_canonical_enforcement",
  Buffer.from(roundtripP1363).equals(origP1363) &&
  isCanonicalLowSP256P1363(origP1363) === true &&
  isCanonicalLowSP256P1363(highSP1363) === false &&
  verifyUcanExecutionReceipt({
    receipt: highSReceipt,
    trustedRootDid: ucanSuite.trustedRootAuthority.did,
    trustedWebAuthnPublicKeyJwk: ucanSuite.trustedRootAuthority.trustedWebAuthnPublicKeyJwk,
    evalUnixSeconds: ucanSuite.replayEvalUnixSeconds
  }).decision === "DENY"
);

// Multi-parent `prf` DAG + Cycle Guard + `USDFC` Asset Schema + Stateful `ExecutionBudgetLedger`
const advRoot = generateEd25519Identity("Adv Root");
const advOrch = generateEd25519Identity("Adv Orchestrator");
const advWorker = generateEd25519Identity("Adv Worker");
const advAttacker = generateEd25519Identity("Adv Attacker");
const advTrustedPasskey = generateWebAuthnP256Identity();
const advAttackerPasskey = generateWebAuthnP256Identity("synthetic-attacker-passkey");
const evalUnix = 1795723200;

const parentStorageUcan = issueUcanToken({
  issuerSigner: advRoot,
  audienceDid: advOrch.keyId,
  capabilities: [{ with: "sacp://enclave/storage/*", can: "agent/invoke", nb: { allowedTools: ["ipfs_pin"], spendAsset: "USDFC", maxSpendAmount: "100000000000000000000" } }],
  expiresAtUnix: evalUnix + 7200
});
const parentComputeUcan = issueUcanToken({
  issuerSigner: advRoot,
  audienceDid: advOrch.keyId,
  capabilities: [{ with: "sacp://enclave/compute/*", can: "agent/invoke", nb: { allowedTools: ["zk_prove"], spendAsset: "USDFC", maxSpendAmount: "50000000000000000000" } }],
  expiresAtUnix: evalUnix + 7200
});
const mergedDagLeafUcan = issueUcanToken({
  issuerSigner: advOrch,
  audienceDid: advWorker.keyId,
  capabilities: [
    { with: "sacp://enclave/storage/bucket-1", can: "agent/invoke", nb: { allowedTools: ["ipfs_pin"], spendAsset: "USDFC", maxSpendAmount: "80000000000000000000" } },
    { with: "sacp://enclave/compute/job-9", can: "agent/invoke", nb: { allowedTools: ["zk_prove"], spendAsset: "USDFC", maxSpendAmount: "40000000000000000000" } }
  ],
  expiresAtUnix: evalUnix + 3600,
  proofTokens: [parentStorageUcan.token, parentComputeUcan.token]
});

// Invoke capability from `prf[1]` (`sacp://enclave/compute/job-9`) with no WebAuthn required -> must succeed with `ucan_eip712_verified_no_webauthn`!
const computeReceiptA = createUcanExecutionReceipt({
  ucanToken: mergedDagLeafUcan.token,
  invocation: {
    nonce: "usdfc-inv-1",
    resource: "sacp://enclave/compute/job-9",
    action: "agent/invoke",
    toolName: "zk_prove",
    spendAsset: "USDFC",
    spendAmount: "30000000000000000000",
    inputPayload: { job: 1 },
    outputPayload: { ok: true }
  },
  executorEd25519Signer: advWorker
});
const computeReceiptB = createUcanExecutionReceipt({
  ucanToken: mergedDagLeafUcan.token,
  invocation: {
    nonce: "usdfc-inv-2",
    resource: "sacp://enclave/compute/job-9",
    action: "agent/invoke",
    toolName: "zk_prove",
    spendAsset: "USDFC",
    spendAmount: "25000000000000000000",
    inputPayload: { job: 2 },
    outputPayload: { ok: true }
  },
  executorEd25519Signer: advWorker
});
const wrongAssetReceipt = createUcanExecutionReceipt({
  allowInvalidForTesting: true,
  ucanToken: mergedDagLeafUcan.token,
  invocation: {
    nonce: "wrong-asset-inv",
    resource: "sacp://enclave/compute/job-9",
    action: "agent/invoke",
    toolName: "zk_prove",
    spendAsset: "attoFIL",
    spendAttoFil: "1",
    inputPayload: {},
    outputPayload: {}
  },
  executorEd25519Signer: advWorker
});

const budgetLedger = new ExecutionBudgetLedger();
const ledgerRes1 = budgetLedger.verifyAndCommit({
  receipt: computeReceiptA.receipt,
  trustedRootDid: advRoot.keyId,
  evalUnixSeconds: evalUnix
});
const ledgerReplayRes = budgetLedger.verifyAndCommit({
  receipt: computeReceiptA.receipt,
  trustedRootDid: advRoot.keyId,
  evalUnixSeconds: evalUnix
});
const ledgerOverspendRes = budgetLedger.verifyAndCommit({
  receipt: computeReceiptB.receipt,
  trustedRootDid: advRoot.keyId,
  evalUnixSeconds: evalUnix
});
const wrongAssetRes = verifyUcanExecutionReceipt({
  receipt: wrongAssetReceipt.receipt,
  trustedRootDid: advRoot.keyId,
  evalUnixSeconds: evalUnix
});
assertCheck("45_multi_parent_prf_dag_usdfc_asset_and_stateful_budget_ledger",
  ledgerRes1.decision === "ALLOW" &&
  ledgerRes1.reason === "ucan_eip712_verified_no_webauthn" &&
  ledgerRes1.webauthnVerified === false &&
  ledgerReplayRes.decision === "DENY" &&
  ledgerReplayRes.reason === "replay_invocation_nonce_detected" &&
  ledgerOverspendRes.decision === "DENY" &&
  ledgerOverspendRes.reason === "cumulative_budget_cap_exceeded" &&
  wrongAssetRes.decision === "DENY" &&
  wrongAssetRes.reason === "spend_asset_mismatch"
);

// Blocker 3 Regression: EIP-712 binds `nonce` so mutating `invocation.nonce` fails AND distinct nonces with identical I/O both succeed!
const mutatedNonceReceipt = structuredClone(computeReceiptA.receipt);
mutatedNonceReceipt.invocation.nonce = "mutated-nonce-bypass";
const identRun1 = createUcanExecutionReceipt({
  ucanToken: mergedDagLeafUcan.token,
  invocation: {
    nonce: "run-1",
    resource: "sacp://enclave/compute/job-9",
    action: "agent/invoke",
    toolName: "zk_prove",
    spendAsset: "USDFC",
    spendAmount: "10000000000000000000",
    inputPayload: { deterministicJob: 7 },
    outputPayload: { verified: true }
  },
  executorEd25519Signer: advWorker
});
const identRun2 = createUcanExecutionReceipt({
  ucanToken: mergedDagLeafUcan.token,
  invocation: {
    nonce: "run-2",
    resource: "sacp://enclave/compute/job-9",
    action: "agent/invoke",
    toolName: "zk_prove",
    spendAsset: "USDFC",
    spendAmount: "10000000000000000000",
    inputPayload: { deterministicJob: 7 },
    outputPayload: { verified: true }
  },
  executorEd25519Signer: advWorker
});
const distinctRunsLedger = new ExecutionBudgetLedger();
const dRun1Res = distinctRunsLedger.verifyAndCommit({ receipt: identRun1.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix });
const dRun2Res = distinctRunsLedger.verifyAndCommit({ receipt: identRun2.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix });
const dRun1Replay = distinctRunsLedger.verifyAndCommit({ receipt: identRun1.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix });
assertCheck("45b_eip712_nonce_binding_blocks_mutation_and_allows_distinct_identical_io_runs",
  verifyUcanExecutionReceipt({ receipt: mutatedNonceReceipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix }).decision === "DENY" &&
  identRun1.receipt.eip712.digest !== identRun2.receipt.eip712.digest &&
  dRun1Res.decision === "ALLOW" &&
  dRun2Res.decision === "ALLOW" &&
  dRun1Replay.decision === "DENY" &&
  dRun1Replay.reason === "replay_invocation_nonce_detected"
);

// v0.1.2 Conformance: `ExecutionBudgetLedger` blocks cross-tool cap borrowing (`cheap=10` vs `expensive=100`) & parent-cap splitting
const dualToolToken = issueUcanToken({
  issuerSigner: advRoot,
  audienceDid: advWorker.keyId,
  capabilities: [
    { with: "sacp://enclave/compute/job-dual", can: "agent/invoke", nb: { allowedTools: ["cheap"], spendAsset: "USDFC", maxSpendAmount: "10" } },
    { with: "sacp://enclave/compute/job-dual", can: "agent/invoke", nb: { allowedTools: ["expensive"], spendAsset: "USDFC", maxSpendAmount: "100" } }
  ],
  expiresAtUnix: evalUnix + 3600
});
const cheapRun1 = createUcanExecutionReceipt({
  ucanToken: dualToolToken.token,
  invocation: { nonce: "cheap-1", resource: "sacp://enclave/compute/job-dual", action: "agent/invoke", toolName: "cheap", spendAsset: "USDFC", spendAmount: "8", inputPayload: { n: 1 }, outputPayload: {} },
  executorEd25519Signer: advWorker
});
const cheapRun2 = createUcanExecutionReceipt({
  ucanToken: dualToolToken.token,
  invocation: { nonce: "cheap-2", resource: "sacp://enclave/compute/job-dual", action: "agent/invoke", toolName: "cheap", spendAsset: "USDFC", spendAmount: "8", inputPayload: { n: 2 }, outputPayload: {} },
  executorEd25519Signer: advWorker
});
const expensiveRun1 = createUcanExecutionReceipt({
  ucanToken: dualToolToken.token,
  invocation: { nonce: "exp-1", resource: "sacp://enclave/compute/job-dual", action: "agent/invoke", toolName: "expensive", spendAsset: "USDFC", spendAmount: "50", inputPayload: { n: 3 }, outputPayload: {} },
  executorEd25519Signer: advWorker
});
const dualToolLedger = new ExecutionBudgetLedger();
const dtRes1 = dualToolLedger.verifyAndCommit({ receipt: cheapRun1.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix });
const dtRes2 = dualToolLedger.verifyAndCommit({ receipt: cheapRun2.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix });
const dtExpRes = dualToolLedger.verifyAndCommit({ receipt: expensiveRun1.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix });

const sharedParentUcan = issueUcanToken({
  issuerSigner: advRoot,
  audienceDid: advOrch.keyId,
  capabilities: [{ with: "sacp://enclave/compute/*", can: "agent/invoke", nb: { allowedTools: ["zk_prove"], spendAsset: "USDFC", maxSpendAmount: "50" } }],
  expiresAtUnix: evalUnix + 7200
});
const splitChild1 = issueUcanToken({
  issuerSigner: advOrch,
  audienceDid: advWorker.keyId,
  capabilities: [{ with: "sacp://enclave/compute/c1", can: "agent/invoke", nb: { allowedTools: ["zk_prove"], spendAsset: "USDFC", maxSpendAmount: "40" } }],
  expiresAtUnix: evalUnix + 3600,
  nonce: "split-c1",
  proofTokens: [sharedParentUcan.token]
});
const splitChild2 = issueUcanToken({
  issuerSigner: advOrch,
  audienceDid: advWorker.keyId,
  capabilities: [{ with: "sacp://enclave/compute/c2", can: "agent/invoke", nb: { allowedTools: ["zk_prove"], spendAsset: "USDFC", maxSpendAmount: "40" } }],
  expiresAtUnix: evalUnix + 3600,
  nonce: "split-c2",
  proofTokens: [sharedParentUcan.token]
});
const splitRcpt1 = createUcanExecutionReceipt({
  ucanToken: splitChild1.token,
  invocation: { nonce: "sp-1", resource: "sacp://enclave/compute/c1", action: "agent/invoke", toolName: "zk_prove", spendAsset: "USDFC", spendAmount: "30", inputPayload: {}, outputPayload: {} },
  executorEd25519Signer: advWorker
});
const splitRcpt2 = createUcanExecutionReceipt({
  ucanToken: splitChild2.token,
  invocation: { nonce: "sp-2", resource: "sacp://enclave/compute/c2", action: "agent/invoke", toolName: "zk_prove", spendAsset: "USDFC", spendAmount: "25", inputPayload: {}, outputPayload: {} },
  executorEd25519Signer: advWorker
});
const splitLedger = new ExecutionBudgetLedger();
const spRes1 = splitLedger.verifyAndCommit({ receipt: splitRcpt1.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix });
const spRes2 = splitLedger.verifyAndCommit({ receipt: splitRcpt2.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix });
assertCheck("45c_execution_budget_ledger_blocks_cross_tool_cap_borrowing_and_parent_splitting",
  dtRes1.decision === "ALLOW" &&
  dtRes2.decision === "DENY" &&
  dtRes2.reason === "cumulative_budget_cap_exceeded" &&
  dtExpRes.decision === "ALLOW" &&
  dualToolLedger.getCumulativeCapabilitySpend(dualToolToken.prototype_token_digest, 0, "USDFC") === 8n &&
  dualToolLedger.getCumulativeCapabilitySpend(dualToolToken.prototype_token_digest, 1, "USDFC") === 50n &&
  spRes1.decision === "ALLOW" &&
  spRes2.decision === "DENY" &&
  spRes2.reason === "cumulative_budget_cap_exceeded"
);

const zeroSpendUcan = issueUcanToken({
  issuerSigner: advRoot,
  audienceDid: advWorker.keyId,
  capabilities: [{ with: "sacp://enclave/storage/*", can: "agent/invoke", nb: { allowedTools: ["ipfs_pin"], maxSpendAttoFil: "0" } }],
  facts: [{ webauthn_jwk_sha256: advTrustedPasskey.jwkSha256 }],
  expiresAtUnix: evalUnix + 3600
});
const zeroSpendViolation = createUcanExecutionReceipt({
  allowInvalidForTesting: true,
  ucanToken: zeroSpendUcan.token,
  invocation: { resource: "sacp://enclave/storage/item1", action: "agent/invoke", toolName: "ipfs_pin", spendAttoFil: "1", inputPayload: {}, outputPayload: {} },
  executorEd25519Signer: advWorker,
  delegatorWebAuthnP256Signer: advTrustedPasskey
});
const traversalBundle = createUcanExecutionReceipt({
  allowInvalidForTesting: true,
  ucanToken: zeroSpendUcan.token,
  invocation: { resource: "sacp://enclave/storage/../secret", action: "agent/invoke", toolName: "ipfs_pin", spendAttoFil: "0", inputPayload: {}, outputPayload: {} },
  executorEd25519Signer: advWorker,
  delegatorWebAuthnP256Signer: advTrustedPasskey
});
assertCheck("46_ucan_enforces_zero_spend_and_blocks_path_traversal",
  verifyUcanExecutionReceipt({ receipt: zeroSpendViolation.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix }).decision === "DENY" &&
  verifyUcanExecutionReceipt({ receipt: traversalBundle.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix }).decision === "DENY"
);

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
forgedSpoof.invocation.spend_amount = "0";
forgedSpoof.invocation.spend_atto_fil = "0";
assertCheck("47_ucan_blocks_did_key_spoof", verifyUcanExecutionReceipt({ receipt: forgedSpoof, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix }).decision === "DENY");

const attackerWebAuthn = createUcanExecutionReceipt({
  ucanToken: zeroSpendUcan.token,
  invocation: { resource: "sacp://enclave/storage/item1", action: "agent/invoke", toolName: "ipfs_pin", spendAttoFil: "0", inputPayload: {}, outputPayload: {} },
  executorEd25519Signer: advWorker,
  delegatorWebAuthnP256Signer: advAttackerPasskey
});
const wrongOrigin = structuredClone(validDemoReceipt);
wrongOrigin.webauthn_p256_assertion = signWebAuthnAssertion({
  p256Signer: advTrustedPasskey,
  challengeBytes: Buffer.from(wrongOrigin.eip712.digest.slice(2), "hex"),
  origin: "https://phishing.evil.example"
});
assertCheck("48_webauthn_blocks_unpinned_p256_jwk_and_wrong_origin",
  verifyUcanExecutionReceipt({
    receipt: attackerWebAuthn.receipt,
    trustedRootDid: advRoot.keyId,
    trustedWebAuthnPublicKeyJwk: advTrustedPasskey.publicKeyJwk,
    evalUnixSeconds: evalUnix
  }).decision === "DENY" &&
  verifyUcanExecutionReceipt({
    receipt: wrongOrigin,
    trustedRootDid: ucanSuite.trustedRootAuthority.did,
    trustedWebAuthnPublicKeyJwk: advTrustedPasskey.publicKeyJwk,
    evalUnixSeconds: evalUnix
  }).decision === "DENY"
);

// v0.1.2 Conformance: Unbound receipt metadata consistency, `requireUserVerification` propagation, & strict EIP-712 types
const metaTamperChainId = structuredClone(validDemoReceipt);
metaTamperChainId.invocation.spend_chain_id = 1;
const metaTamperDecimals = structuredClone(validDemoReceipt);
metaTamperDecimals.invocation.spend_decimals = 6;
const metaTamperKind = structuredClone(validDemoReceipt);
metaTamperKind.invocation.spend_asset_kind = "erc20";
const metaTamperDomSep = structuredClone(validDemoReceipt);
metaTamperDomSep.eip712.domain_separator = "0xdead";
const metaTamperStructHash = structuredClone(validDemoReceipt);
metaTamperStructHash.eip712.struct_hash = "0xbeef";

const upOnlyReceiptBundle = createUcanExecutionReceipt({
  ucanToken: zeroSpendUcan.token,
  invocation: { nonce: "up-only-01", resource: "sacp://enclave/storage/item1", action: "agent/invoke", toolName: "ipfs_pin", spendAttoFil: "0", inputPayload: {}, outputPayload: {} },
  executorEd25519Signer: advWorker,
  delegatorWebAuthnP256Signer: advTrustedPasskey,
  webauthnFlags: 0x01 // UP=1, UV=0
});
const rootSignedUvToken = issueUcanToken({
  issuerSigner: advRoot,
  audienceDid: advWorker.keyId,
  capabilities: [{ with: "sacp://enclave/storage/*", can: "agent/invoke", nb: { allowedTools: ["ipfs_pin"], maxSpendAttoFil: "0" } }],
  facts: [{ webauthn_jwk_sha256: advTrustedPasskey.jwkSha256, require_uv: true }],
  expiresAtUnix: evalUnix + 3600
});
const rootUvUpOnlyBundle = createUcanExecutionReceipt({
  ucanToken: rootSignedUvToken.token,
  invocation: { nonce: "root-uv-01", resource: "sacp://enclave/storage/item1", action: "agent/invoke", toolName: "ipfs_pin", spendAttoFil: "0", inputPayload: {}, outputPayload: {} },
  executorEd25519Signer: advWorker,
  delegatorWebAuthnP256Signer: advTrustedPasskey,
  webauthnFlags: 0x01
});

const baseEip712ValidArgs = {
  tokenDigest: "sha256:" + "a".repeat(64),
  nonce: "n1",
  resource: "sacp://enclave/x",
  action: "agent/invoke",
  toolName: "ipfs_pin",
  spendAsset: "attoFIL",
  spendAmount: 0n,
  inputSha256Hex: "b".repeat(64),
  outputSha256Hex: "c".repeat(64),
  expiresAtUnix: evalUnix + 60
};
assertCheck("48b_ucan_metadata_consistency_uv_propagation_and_strict_eip712_types",
  verifyUcanExecutionReceipt({ receipt: metaTamperChainId, trustedRootDid: ucanSuite.trustedRootAuthority.did, evalUnixSeconds: ucanSuite.replayEvalUnixSeconds }).reason === "inconsistent_invocation_spend_metadata" &&
  verifyUcanExecutionReceipt({ receipt: metaTamperDecimals, trustedRootDid: ucanSuite.trustedRootAuthority.did, evalUnixSeconds: ucanSuite.replayEvalUnixSeconds }).reason === "inconsistent_invocation_spend_metadata" &&
  verifyUcanExecutionReceipt({ receipt: metaTamperKind, trustedRootDid: ucanSuite.trustedRootAuthority.did, evalUnixSeconds: ucanSuite.replayEvalUnixSeconds }).reason === "inconsistent_invocation_spend_metadata" &&
  verifyUcanExecutionReceipt({ receipt: metaTamperDomSep, trustedRootDid: ucanSuite.trustedRootAuthority.did, evalUnixSeconds: ucanSuite.replayEvalUnixSeconds }).reason === "tampered_eip712_domain_or_struct_metadata" &&
  verifyUcanExecutionReceipt({ receipt: metaTamperStructHash, trustedRootDid: ucanSuite.trustedRootAuthority.did, evalUnixSeconds: ucanSuite.replayEvalUnixSeconds }).reason === "tampered_eip712_domain_or_struct_metadata" &&
  verifyUcanExecutionReceipt({ receipt: upOnlyReceiptBundle.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix }).decision === "ALLOW" &&
  verifyUcanExecutionReceipt({ receipt: upOnlyReceiptBundle.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix, requireUserVerification: true }).decision === "DENY" &&
  verifyUcanExecutionReceipt({ receipt: upOnlyReceiptBundle.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix, requireUserVerification: true }).reason === "tampered_webauthn_assertion:user_verification_flag_missing" &&
  verifyUcanExecutionReceipt({ receipt: rootUvUpOnlyBundle.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix }).decision === "DENY" &&
  verifyUcanExecutionReceipt({ receipt: computeReceiptA.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix, requireUserVerification: true }).reason === "missing_required_webauthn_assertion" &&
  expectThrowsTypeError(() => encodeUint256Word(Number.MAX_SAFE_INTEGER + 1)) &&
  expectThrowsTypeError(() => encodeUint256Word("0x10")) &&
  expectThrowsTypeError(() => computeEip712InvocationDigest({ ...baseEip712ValidArgs, verifyingContract: "0x" })) &&
  expectThrowsTypeError(() => computeEip712InvocationDigest({ ...baseEip712ValidArgs, verifyingContract: "0x1" })) &&
  expectThrowsTypeError(() => computeEip712InvocationDigest({ ...baseEip712ValidArgs, verifyingContract: "0x0000000000000000000000000000000000000000z" })) &&
  expectThrowsTypeError(() => computeEip712InvocationDigest({ ...baseEip712ValidArgs, inputSha256Hex: "0x1234" }))
);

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
assertCheck("49_rover_fails_closed_on_nan_telemetry", nanBlocked);

rover.recordControlTick({
  sensorFrame: { lux: 410, thermal_c: 41.2, lidar_min_dist_m: 1.85, optical_frame_bytes_or_hex: "frame-001" },
  actuatorCommand: { steering_rad: 0.04, throttle_pct: 22, brake_engaged: false, emergency_stop: false }
});
rover.setNetworkOnline(false);
rover.recordControlTick({
  sensorFrame: { lux: 185, thermal_c: 43.8, lidar_min_dist_m: 1.40, optical_frame_bytes_or_hex: "frame-002-offline" },
  actuatorCommand: { steering_rad: -0.02, throttle_pct: 18, brake_engaged: false, emergency_stop: false }
});
const swap = rover.hotSwapRuntime(llamaManifest);
const roverNodes = dag.getStreamNodes(rover.streamId);
const roverFlush = rover.flushOfflineSpoolUponReconnect({ trustBundle });
assertCheck("50_simulated_rover_offline_spool_swap_and_verified_flush",
  swap.handoff.mode === "PORTABLE_SEMANTIC_CAUSAL_REHYDRATION" &&
  roverFlush.flushedCapsuleCount === 2 &&
  roverFlush.lineageVerification.valid === true
);

// P1-R13: Verify static WASM inspection receipt schema and exact verifier.html byte size
const verifierHtmlDiskBytes = readFileSync(join(ROOT, "verifier", "verifier.html"));
const wasmAuditReceipt = JSON.parse(readFileSync(join(ROOT, "evidence", "adobe_c2pa_wasm_audit.json"), "utf8"));
const verifierReceipt = JSON.parse(readFileSync(join(ROOT, "evidence", "verifier.json"), "utf8"));
assertCheck("51_wasm_audit_static_label_and_exact_verifier_byte_size",
  wasmAuditReceipt.staticWasmExportAndStringInspection !== undefined &&
  wasmAuditReceipt.behavioralTestResult === undefined &&
  verifierReceipt.byteSize === verifierHtmlDiskBytes.byteLength &&
  verifierReceipt.sha256 === sha256Hex(verifierHtmlDiskBytes)
);

// ============================================================================
// 5. Real Headless Browser Verification of `verifier/verifier.html` (`P1-R14`)
// ============================================================================
testRelease013(assertCheck);
await testSql014({ assertCheck });
const deck = testBudget014(assertCheck);
const chromeBin = process.argv.includes("--node-only") ? null : locateBrowserBinary();
if (!chromeBin && process.env.SACP_REQUIRE_BROWSER === "1") {
  throw new Error("SACP_REQUIRE_BROWSER=1 set, but no Chrome/Chromium binary was found");
}

if (chromeBin) {
  const verifierSrv = await startOpenVerifierServer({ port: 0 });
  const browser = await launchHeadlessBrowser(chromeBin);
  try {
    const served = await fetch(verifierSrv.url);
    assertCheck("http_serves_exact_standalone_file", served.ok &&
      Buffer.from(await served.arrayBuffer()).equals(verifierHtmlDiskBytes));
    // Offline before the very first page byte, in an isolated browser profile.
    await browser.send("Network.emulateNetworkConditions", { offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0 }, browser.sessionId);

    async function evalInBrowser(expr) {
      const r = await browser.send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true }, browser.sessionId);
      if (r.exceptionDetails) {
        throw new Error(`Browser JS exception: ${JSON.stringify(r.exceptionDetails)}`);
      }
      return r.result.value;
    }

    const url = pathToFileURL(join(ROOT, "verifier", "verifier.html")).href;
    const nav = await browser.send("Page.navigate", { url }, browser.sessionId);
    if (nav.errorText) throw new Error(nav.errorText);
    for (let i = 0; i < 100; i++) {
      if (await evalInBrowser("typeof window.runBuiltInSelfCheck === 'function'")) break;
      await new Promise(r => setTimeout(r, 25));
    }
    assertCheck("offline_file_loaded", await evalInBrowser("location.protocol === 'file:' && !navigator.onLine"));
    await testBrowser013({ evalInBrowser, assertCheck });
    await testPicker014({ assertCheck, evalInBrowser, browser });
    await testBudgetBrowser014({ assertCheck, evalInBrowser, deck });
    const selfCheck = await evalInBrowser("window.runBuiltInSelfCheck()");
    assertCheck("52_headless_browser_offline_built_in_selfcheck",
      selfCheck.selfCheckPassed === true &&
      selfCheck.navigatorOnLine === false &&
      selfCheck.unanchoredFailClosedCheck.decision === "UNTRUSTED"
    );

    const bCawgChecks = await evalInBrowser(`Promise.all([
      window.verifySacpJumbfHex(${JSON.stringify({ jumbfHex: Buffer.from(sampleJumbf.jumbfBytes).toString("hex") })}),
      window.verifySacpJumbfHex(${JSON.stringify({ jumbfHex: Buffer.from(constrainedJumbf.jumbfBytes).toString("hex"), trustBundle, requestedUse: "ai_training" })}),
      window.verifySacpJumbfHex(${JSON.stringify({ jumbfHex: Buffer.from(constrainedJumbf.jumbfBytes).toString("hex"), trustBundle, requestedUse: "ai_training", satisfiedConstraints: ["cawg.ai_training"] })}),
      window.verifySacpJumbfHex(${JSON.stringify({ jumbfHex: Buffer.from(namespacedDenyJumbf.jumbfBytes).toString("hex"), trustBundle, requestedUse: "ai_inference" })})
    ])`);
    assertCheck("53_headless_browser_fail_closed_trust_and_cawg_precedence",
      bCawgChecks[0].decision === "UNTRUSTED" &&
      bCawgChecks[0].signatureValid === true &&
      bCawgChecks[0].signerTrusted === false &&
      bCawgChecks[1].decision === "DENY" &&
      bCawgChecks[2].decision === "ALLOW" &&
      bCawgChecks[3].decision === "DENY"
    );

    const bCritAndBom = await evalInBrowser(`(async () => {
      const critChecks = await Promise.all([
        window.verifySacpJumbfHex(${JSON.stringify({ jumbfHex: Buffer.from(critEmptyJumbf).toString("hex"), trustBundle })}),
        window.verifySacpJumbfHex(${JSON.stringify({ jumbfHex: Buffer.from(critMissingTargetJumbf).toString("hex"), trustBundle })}),
        window.verifySacpJumbfHex(${JSON.stringify({ jumbfHex: Buffer.from(critUnknownTargetJumbf).toString("hex"), trustBundle })}),
        window.verifySacpJumbfHex(${JSON.stringify({ jumbfHex: Buffer.from(critUnprotectedJumbf).toString("hex"), trustBundle })}),
        window.verifySacpJumbfHex(${JSON.stringify({ jumbfHex: Buffer.from(critValidSupportedJumbf).toString("hex"), trustBundle })})
      ]);
      const bomDecoded = window.sacpDecodeCborHex("a261610164efbbbf6102");
      let surrogateThrewTypeError = false;
      try {
        window.sacpEncodeCanonicalCborHex("\\uD800");
      } catch (err) {
        surrogateThrewTypeError = err instanceof TypeError;
      }
      return {
        critDecisions: critChecks.map(c => c.decision),
        critReasons: critChecks.map(c => c.reason),
        bomKeyCount: Object.keys(bomDecoded).length,
        bomValuesMatch: bomDecoded.a === 1 && bomDecoded["\\uFEFFa"] === 2,
        surrogateThrewTypeError
      };
    })()`);
    assertCheck("53b_headless_browser_cose_crit_and_cbor_bom_surrogate_parity",
      bCritAndBom.critDecisions[0] === "DENY" &&
      bCritAndBom.critReasons[0] === "unsupported_or_malformed_cose_crit_header" &&
      bCritAndBom.critDecisions[1] === "DENY" &&
      bCritAndBom.critDecisions[2] === "DENY" &&
      bCritAndBom.critDecisions[3] === "DENY" &&
      bCritAndBom.critDecisions[4] === "ALLOW" &&
      bCritAndBom.bomKeyCount === 2 &&
      bCritAndBom.bomValuesMatch === true &&
      bCritAndBom.surrogateThrewTypeError === true
    );

    for (const vec of ucanSuite.vectors) {
      const bVec = await evalInBrowser(`window.verifyFilecoinUcanReceipt(${JSON.stringify({
        receipt: vec.receipt,
        trustedRootDid: ucanSuite.trustedRootAuthority.did,
        trustedRootPubX: ucanSuite.trustedRootAuthority.publicKeyX,
        trustedWebAuthnPublicKeyJwk: ucanSuite.trustedRootAuthority.trustedWebAuthnPublicKeyJwk,
        evalUnixSeconds: ucanSuite.replayEvalUnixSeconds
      })})`);
      assertCheck(`54_headless_browser_ucan_${vec.id}`, bVec.decision === vec.expectedDecision, bVec.reason);
    }

    const bAdvUcan = await evalInBrowser(`Promise.all([
      window.verifyFilecoinUcanReceipt(${JSON.stringify({
        receipt: strippedDemoReceipt,
        trustedRootDid: ucanSuite.trustedRootAuthority.did,
        trustedWebAuthnPublicKeyJwk: ucanSuite.trustedRootAuthority.trustedWebAuthnPublicKeyJwk,
        evalUnixSeconds: ucanSuite.replayEvalUnixSeconds
      })}),
      window.verifyFilecoinUcanReceipt(${JSON.stringify({
        receipt: validDemoReceipt,
        trustedRootDid: ucanSuite.trustedRootAuthority.did,
        trustedWebAuthnPublicKeyJwk: ucanSuite.trustedRootAuthority.trustedWebAuthnPublicKeyJwk
      })}),
      window.verifyFilecoinUcanReceipt(${JSON.stringify({
        receipt: validDemoReceipt,
        trustedRootDid: ucanSuite.trustedRootAuthority.did,
        trustedWebAuthnPublicKeyJwk: ucanSuite.trustedRootAuthority.trustedWebAuthnPublicKeyJwk,
        evalUnixSeconds: ucanSuite.replayEvalUnixSeconds + 3600
      })}),
      window.verifyFilecoinUcanReceipt(${JSON.stringify({
        receipt: computeReceiptA.receipt,
        trustedRootDid: advRoot.keyId,
        evalUnixSeconds: evalUnix
      })}),
      window.verifyFilecoinUcanReceipt(${JSON.stringify({
        receipt: highSReceipt,
        trustedRootDid: ucanSuite.trustedRootAuthority.did,
        trustedWebAuthnPublicKeyJwk: ucanSuite.trustedRootAuthority.trustedWebAuthnPublicKeyJwk,
        evalUnixSeconds: ucanSuite.replayEvalUnixSeconds
      })}),
      window.verifyFilecoinUcanReceipt(${JSON.stringify({
        receipt: mutatedNonceReceipt,
        trustedRootDid: advRoot.keyId,
        evalUnixSeconds: evalUnix
      })})
    ])`);
    assertCheck("55_headless_browser_blocks_stripped_passkey_live_expiry_nonce_mutation_and_verifies_reasons",
      bAdvUcan[0].decision === "DENY" &&
      bAdvUcan[0].reason === "missing_required_webauthn_assertion" &&
      bAdvUcan[1].decision === "DENY" &&
      bAdvUcan[2].decision === "DENY" &&
      bAdvUcan[3].decision === "ALLOW" &&
      bAdvUcan[3].reason === "ucan_eip712_verified_no_webauthn" &&
      bAdvUcan[3].webauthnVerified === false &&
      bAdvUcan[4].decision === "DENY" &&
      bAdvUcan[5].decision === "DENY" &&
      bAdvUcan[5].reason === "eip712_digest_tampered"
    );

    const bV012Ucan = await evalInBrowser(`(async () => {
      const checks = await Promise.all([
        window.verifyFilecoinUcanReceipt(${JSON.stringify({ receipt: metaTamperChainId, trustedRootDid: ucanSuite.trustedRootAuthority.did, evalUnixSeconds: ucanSuite.replayEvalUnixSeconds })}),
        window.verifyFilecoinUcanReceipt(${JSON.stringify({ receipt: metaTamperDecimals, trustedRootDid: ucanSuite.trustedRootAuthority.did, evalUnixSeconds: ucanSuite.replayEvalUnixSeconds })}),
        window.verifyFilecoinUcanReceipt(${JSON.stringify({ receipt: metaTamperKind, trustedRootDid: ucanSuite.trustedRootAuthority.did, evalUnixSeconds: ucanSuite.replayEvalUnixSeconds })}),
        window.verifyFilecoinUcanReceipt(${JSON.stringify({ receipt: metaTamperDomSep, trustedRootDid: ucanSuite.trustedRootAuthority.did, evalUnixSeconds: ucanSuite.replayEvalUnixSeconds })}),
        window.verifyFilecoinUcanReceipt(${JSON.stringify({ receipt: metaTamperStructHash, trustedRootDid: ucanSuite.trustedRootAuthority.did, evalUnixSeconds: ucanSuite.replayEvalUnixSeconds })}),
        window.verifyFilecoinUcanReceipt(${JSON.stringify({ receipt: upOnlyReceiptBundle.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix })}),
        window.verifyFilecoinUcanReceipt(${JSON.stringify({ receipt: upOnlyReceiptBundle.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix, requireUserVerification: true })}),
        window.verifyFilecoinUcanReceipt(${JSON.stringify({ receipt: rootUvUpOnlyBundle.receipt, trustedRootDid: advRoot.keyId, evalUnixSeconds: evalUnix })})
      ]);
      const baseArgs = ${JSON.stringify({ ...baseEip712ValidArgs, spendAmount: "0" })};
      const strictRejects = [
        () => window.sacpComputeEip712Digest({ ...baseArgs, verifyingContract: "0x" }),
        () => window.sacpComputeEip712Digest({ ...baseArgs, verifyingContract: "0x0000000000000000000000000000000000000000z" }),
        () => window.sacpComputeEip712Digest({ ...baseArgs, spendAmount: Number.MAX_SAFE_INTEGER + 1 })
      ].every(fn => {
        try { fn(); return false; } catch (e) { return e instanceof TypeError; }
      });
      return { checks, strictRejects };
    })()`);
    assertCheck("55b_headless_browser_metadata_consistency_uv_flag_and_strict_eip712",
      bV012Ucan.checks[0].reason === "inconsistent_invocation_spend_metadata" &&
      bV012Ucan.checks[1].reason === "inconsistent_invocation_spend_metadata" &&
      bV012Ucan.checks[2].reason === "inconsistent_invocation_spend_metadata" &&
      bV012Ucan.checks[3].reason === "tampered_eip712_domain_or_struct_metadata" &&
      bV012Ucan.checks[4].reason === "tampered_eip712_domain_or_struct_metadata" &&
      bV012Ucan.checks[5].decision === "ALLOW" &&
      bV012Ucan.checks[5].verificationScope === "stateless_signature_and_caveat_verification" &&
      bV012Ucan.checks[6].decision === "DENY" &&
      bV012Ucan.checks[6].reason === "user_verification_flag_missing" &&
      bV012Ucan.checks[7].decision === "DENY" &&
      bV012Ucan.checks[7].reason === "user_verification_flag_missing" &&
      bV012Ucan.strictRejects === true
    );

    const bRover = await evalInBrowser(`window.verifyEmbodiedRoverChain(${JSON.stringify({
      jumbfHexArray: roverNodes.map(n => Buffer.from(n.jumbfBytes).toString("hex")),
      trustBundle,
      expectedHeadHash: roverNodes[roverNodes.length - 1].node_hash
    })})`);
    assertCheck("56_headless_browser_rover_chain_and_zero_external_network",
      bRover.decision === "ALLOW" &&
      bRover.verifiedFrames === 3 &&
      browser.externalNetworkUrls.length === 0
    );
  } finally {
    await browser.close();
    await verifierSrv.close();
  }
}

dag.close();
rmSync(RUNTIME_DIR, { recursive: true, force: true });

console.log("Browser:", chromeBin ? "offline checks executed" : "skipped");
const elapsedMs = (performance.now() - t0).toFixed(1);
console.log(`SACP_OPEN_SUITE_PASSED: ${assertions.length}/${assertions.length} assertions in ${elapsedMs} ms`);
