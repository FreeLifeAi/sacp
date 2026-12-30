// SPDX-License-Identifier: Apache-2.0
// Experimental SACP companion. No changes to COSE, JUMBF or the transition hash.
import { createHash, createPublicKey, sign, verify } from "node:crypto";
import { encodeCanonicalCbor, cborSha256Hex } from "./cbor.mjs";
import { SacpCasDag } from "./cas_dag.mjs";
import { importEd25519PublicKeyFromX } from "./jumbf.mjs";
import { timestampMs } from "./time.mjs";

const TYPE = "freelife.sacp.witness.v1";
const FIELDS = ["type", "stream_id", "seq", "head", "root", "observed_from",
  "witness_key", "witnessed_at", "tolerance_ms"];

function requireThat(ok, reason) {
  if (!ok) throw new Error(reason);
}

function exactFields(o, keys) {
  return o !== null && typeof o === "object" && !Array.isArray(o) &&
    Object.keys(o).length === keys.length && keys.every(k => Object.hasOwn(o, k));
}

function decode(s, bytes) {
  requireThat(typeof s === "string" && s.length === Math.ceil(4 * bytes / 3), "invalid_base64url");
  const b = Buffer.from(s, "base64url");
  requireThat(b.length === bytes && b.toString("base64url") === s, "invalid_base64url");
  return b;
}

// RFC 6962 §2.1 MTH. At most one complete subtree per height.
// Bag the smaller right subtrees first. Never duplicate an odd leaf.
function branch(left, right) {
  return createHash("sha256").update(Buffer.of(1)).update(left).update(right).digest();
}

function roots(records, sizes) {
  const peaks = [], result = new Map();
  if (!sizes.size) return result;
  for (const record of records) {
    const { seq, node_hash, parent_hash, schema_order_sha256, schema_set_sha256, origin } = record;
    const leaf = encodeCanonicalCbor([TYPE + "/origin", seq, node_hash, parent_hash,
      schema_order_sha256, schema_set_sha256, origin]);
    let tree = createHash("sha256").update(Buffer.of(0)).update(leaf).digest();
    let level = 0;
    while (peaks[level]) {
      tree = branch(peaks[level], tree);
      peaks[level++] = null;
    }
    peaks[level] = tree;
    if (sizes.has(seq)) {
      let root = null;
      for (const peak of peaks) if (peak) root = root ? branch(peak, root) : peak;
      result.set(seq, root.toString("hex"));
      if (result.size === sizes.size) break;
    }
  }
  return result;
}

function read(streamId, capsules, trustBundle, evaluationTimeIso) {
  requireThat(typeof streamId === "string" && streamId.length > 0, "stream_required");
  const r = SacpCasDag.verifyCapsuleLineage(streamId, capsules, { trustBundle, evaluationTimeIso });
  requireThat(r.valid, "lineage:" + r.reason);
  for (const { origin } of r.records) {
    requireThat(origin, "legacy_tombstone_origin_unknown");
    decode(origin.signer_pub_x, 32);
  }
  return r;
}

function interval(body) {
  const t = timestampMs(body.witnessed_at), d = body.tolerance_ms;
  requireThat(Number.isFinite(t) && Number.isSafeInteger(d) && d >= 0 &&
    Math.abs(t) + d <= 8640000000000000, "invalid_witness_time");
  return { lower: t - d, upper: t + d };
}

export function checkpointDigest(checkpoint) {
  return cborSha256Hex(checkpoint);
}

// Only claim direct observation of a continuous live suffix. A new checkpoint
// after a purge can still cover later appends without backdating the missing bytes.
export function createWitnessCheckpoint({ streamId, capsules, trustBundle, witness, toleranceMs }) {
  const { records, activeHeadHash } = read(streamId, capsules, trustBundle);
  const key = witness.publicKeyX;
  decode(key, 32);
  const pub = createPublicKey(witness.privateKey).export({ format: "jwk" });
  requireThat(pub.crv === "Ed25519" && pub.x === key, "witness_key_pair_mismatch");
  requireThat(!records.some(r => r.origin.signer_pub_x === key), "witness_must_differ_from_chain_signers");
  const observedFrom = records.findLastIndex(r => r.redacted) + 2;
  const seq = records.length;
  requireThat(observedFrom <= seq, "no_live_suffix");
  const body = {
    type: TYPE, stream_id: streamId, seq, head: activeHeadHash,
    root: roots(records, new Set([seq])).get(seq), observed_from: observedFrom,
    witness_key: key, witnessed_at: new Date().toISOString(), tolerance_ms: toleranceMs
  };
  interval(body);
  return { body, signature: sign(null, encodeCanonicalCbor(body), witness.privateKey).toString("base64url") };
}

// Inputs defining trust, T, target and any saved pin belong to the relying party.
// A successful chain check with no covering witness has time=not_established.
export function verifyWitnessedChain({
  streamId, capsules, trustBundle, checkpoints = [], trustedWitnessKeys = [],
  requiredCheckpoint = null, targetSeq = 1, at, evaluationTimeIso
} = {}) {
  try {
    const t = timestampMs(at);
    requireThat(Number.isFinite(t), "invalid_query_time");
    requireThat(Array.isArray(checkpoints) && Array.isArray(trustedWitnessKeys), "invalid_witness_inputs");
    const { records, warnings } = read(streamId, capsules, trustBundle, evaluationTimeIso);
    requireThat(Number.isSafeInteger(targetSeq) && targetSeq >= 1 && targetSeq <= records.length, "target_not_in_chain");
    const bySize = roots(records, new Set(checkpoints.map(cp => cp?.body?.seq)));
    const firstUse = new Map();
    for (const r of records) if (!firstUse.has(r.origin.signer_pub_x)) firstUse.set(r.origin.signer_pub_x, r.seq);

    let found = requiredCheckpoint === null;
    let earliest = null, straddling = null;
    const coverage = [];
    for (const cp of checkpoints) {
      requireThat(exactFields(cp, ["body", "signature"]) && exactFields(cp.body, FIELDS), "invalid_checkpoint_fields");
      const b = cp.body;
      requireThat(b.type === TYPE && b.stream_id === streamId, "checkpoint_context_mismatch");
      decode(b.witness_key, 32);
      requireThat(trustedWitnessKeys.includes(b.witness_key), "untrusted_witness");
      requireThat(Number.isSafeInteger(b.seq) && b.seq >= 1 && b.seq <= records.length &&
        Number.isSafeInteger(b.observed_from) && b.observed_from >= 1 && b.observed_from <= b.seq,
        "invalid_checkpoint_range");
      const usedAt = firstUse.get(b.witness_key);
      requireThat(usedAt === undefined || usedAt > b.seq, "witness_must_differ_from_chain_signers");
      const { lower, upper } = interval(b);
      requireThat(verify(null, encodeCanonicalCbor(b), importEd25519PublicKeyFromX(b.witness_key),
        decode(cp.signature, 64)), "invalid_witness_signature");
      requireThat(records[b.seq - 1].node_hash === b.head && bySize.get(b.seq) === b.root, "checkpoint_history_mismatch");
      const digest = checkpointDigest(cp);
      if (digest === requiredCheckpoint) found = true;
      coverage.push({ digest, from: b.observed_from, through: b.seq });
      if (targetSeq < b.observed_from || targetSeq > b.seq) continue;
      const observation = { digest, upper };
      if (!earliest || upper < earliest.upper || (upper === earliest.upper && digest < earliest.digest)) earliest = observation;
      if (lower <= t && t < upper && (!straddling || upper < straddling.upper)) straddling = observation;
    }
    requireThat(found, "required_checkpoint_missing");
    const result = { valid: true, time: "not_established", targetSeq, chainLength: records.length, warnings, coverage };
    if (!earliest) return result;
    const target = records[targetSeq - 1];
    if (timestampMs(target.origin.timestamp_iso) > earliest.upper) {
      warnings.push({ seq: targetSeq, code: "claimed_timestamp_after_witness" });
    }
    if (earliest.upper <= t) result.time = "existed_by";
    else if (straddling) {
      result.time = "undecidable";
      result.straddlingCheckpoint = straddling.digest;
    }
    return {
      ...result, binding: target.redacted ? "original_commitment_after_redaction" : "exact_capsule",
      originalEnvelopeSha256: target.origin.jumbf_sha256,
      upperBound: new Date(earliest.upper).toISOString(), checkpoint: earliest.digest
    };
  } catch (err) {
    return { valid: false, time: "not_established", reason: err.message };
  }
}
