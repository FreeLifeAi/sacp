// SPDX-License-Identifier: Apache-2.0
import { createHash, sign } from "node:crypto";
import { SacpCasDag, extractSignedTransitionBodyFromCapsule as transition } from "../sacp/cas_dag.mjs";
import { encodeCanonicalCbor, cborSha256Hex } from "../sacp/cbor.mjs";
import { generateEd25519Identity, packSacpJumbf, parseSacpJumbf, verifySacpJumbf } from "../sacp/jumbf.mjs";
import { createWitnessCheckpoint, verifyWitnessedChain, checkpointDigest } from "../sacp/witness.mjs";
import { EmbodiedRoverCustodyChain } from "../sacp/adapters/embodied_rover.mjs";
import { installLegacyTombstone } from "./legacy.mjs";

function rejects(fn, code) {
  try { fn(); } catch (err) { return err.message === code || err.code === code; }
  return false;
}

// Independent recursive split at the largest power of two strictly below n.
function referenceRoot(rows) {
  const hash = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest();
  if (rows.length === 1) {
    const r = rows[0], c = parseSacpJumbf(r.jumbfBytes).capsule;
    return hash(Buffer.of(0), encodeCanonicalCbor(["freelife.sacp.witness.v1/origin",
      r.seq, r.node_hash, r.parent_hash, r.schema_order_sha256, r.schema_set_sha256,
      { signer_pub_x: c.signer_pub_x, signer_kid: c.signer_kid, timestamp_iso: r.created_at,
        nonce_sha256: cborSha256Hex(r.nonce), jumbf_sha256: hash(r.jumbfBytes).toString("hex") }]));
  }
  const split = 2 ** Math.floor(Math.log2(rows.length - 1));
  return hash(Buffer.of(1), referenceRoot(rows.slice(0, split)), referenceRoot(rows.slice(split)));
}

export function testRelease013(check) {
  const signer = generateEd25519Identity(), other = generateEd25519Identity(), witness = generateEd25519Identity();
  const trustBundle = { trustedSigners: [signer, other].map(({ keyId, publicKeyX }) => ({ keyId, publicKeyX })) };
  const streamId = "test-013", dag = new SacpCasDag();
  const time = "2026-02-28T23:59:59.999Z", early = "2026-02-28T23:59:59.998Z";
  const rows = () => dag.getStreamNodes(streamId);
  const bytes = () => rows().map(r => r.jumbfBytes);
  const append = (timestampIso = time, extra = {}) => dag.appendTransition({
    streamId, expectedHead: dag.getStreamHead(streamId).headHash, signer, timestampIso,
    runtimeModelId: "m", policyBundleHash: "p", ...extra
  });
  const lineage = (options = {}) => dag.verifyStreamLineage(streamId, { trustBundle, ...options });
  const portable = (capsules, extra) => SacpCasDag.verifyCapsuleLineage(streamId, capsules, { trustBundle, ...extra });
  const repack = (capsule, key = signer) => packSacpJumbf({ capsule, signer: key }).jumbfBytes;

  check("clock_calendar_and_precision", [
    "2026-02-29T12:00:00Z", "2026-04-31T00:00:00Z", "2026-00-10T00:00:00Z",
    "2026-01-01T24:00:00Z", "2026-01-01T00:00:60Z", "2026-01-01T00:00:01.0009Z",
    "2026-01-01T00:00:00-00:00", "2026-01-01T00:00:00+13:74", "2026-01-01T00:00:00",
    "not-a-date", "2020", "", null, 0
  ].every(t => rejects(() => append(t), "invalid_timestamp_iso")) && rows().length === 0);
  const first = append();
  check("clock_reverse_atomic", rejects(() => append(early), "timestamp_regression") && rows().length === 1);
  check("clock_conflict_precedence", rejects(() => append(early, { nonce: first.nonce }), "REPLAY_CONFLICT") &&
    rejects(() => append(early, { expectedHead: null }), "CAS_CONFLICT") && dag.listForks(streamId).length === 1);
  const second = append("2026-03-01T00:59:59.999+01:00");
  check("clock_equal_preserves_signed_text", second.capsule.timestamp_iso.endsWith("+01:00") &&
    lineage({ timestampPolicy: "strict" }).valid);
  const pin = { pinnedHeadHash: first.nodeHash, pinnedHeadSeq: 1, pinMode: "ancestor" };
  check("pin_live_extension", lineage(pin).valid && lineage(pin).pinnedSeq === 1);
  check("pin_exact_stays_exact", !lineage({ pinnedHeadHash: first.nodeHash }).valid &&
    !lineage({ ...pin, pinMode: "exact" }).valid && lineage({ pinnedHeadHash: second.nodeHash }).valid);
  check("pin_seq_and_mode", !lineage({ ...pin, pinnedHeadSeq: 2 }).valid && !lineage({ pinMode: "ancestor" }).valid &&
    !lineage({ pinMode: "typo" }).valid && !lineage({ pinnedHeadHash: "" }).valid);
  check("pin_truncated_and_replaced", !portable([first.jumbfBytes], {
    pinMode: "ancestor", pinnedHeadHash: second.nodeHash }).valid &&
    !lineage({ ...pin, pinnedHeadHash: "a".repeat(64) }).valid);
  check("pin_checks_tail", !portable([first.jumbfBytes, first.jumbfBytes], pin).valid);
  check("standalone_pin_never_ancestry", !verifySacpJumbf(second.jumbfBytes, {
    trustBundle, expectedHeadHash: first.nodeHash }).valid &&
    !verifySacpJumbf(first.jumbfBytes, { trustBundle, expectedHeadHash: "" }).valid &&
    verifySacpJumbf(first.jumbfBytes, { trustBundle }).headChecked === false);
  check("wrong_writer_secret", rejects(() => append(time, { signer: { ...signer, privateKey: other.privateKey } }),
    "signer_key_pair_mismatch") && rows().length === 2);

  // Replay the signed v0.1.2 clock quartet without depending on the old writer.
  let prev = null;
  const legacy = ["2020-01-01T00:00:00Z", "2030-01-01T00:00:00Z", "2019-06-01T00:00:00Z", "not-a-date",
    "2024-02-29T00:00:00Z"].map((timestamp_iso, i) => {
    const body = { ...transition(first.capsule), timestamp_iso, seq: i + 1, parent_hash: prev, nonce: "old" + i };
    prev = cborSha256Hex(body);
    return repack({ ...body, dag_node_hash: prev });
  });
  const old = portable(legacy);
  check("archive_retains_high_water", old.valid && old.warnings.map(w => w.seq + w.code).join() ===
    "3timestamp_regression,4invalid_timestamp_iso,5timestamp_regression");
  check("archive_strict_rejects_or_invalid_policy", portable(legacy, { timestampPolicy: "strict" }).seq === 3 &&
    !portable(legacy, { timestampPolicy: "strcit" }).valid);
  check("origin_cross_signer_denied", rejects(() => dag.tombstoneNodePayload(first.nodeHash, { signer: other }),
    "original_signer_required") && !dag.getNode(first.nodeHash).purged);
  check("origin_wrong_private_key_rollback", rejects(() => dag.tombstoneNodePayload(first.nodeHash, {
    signer: { ...signer, privateKey: other.privateKey } }), "signer_key_pair_mismatch") && lineage().valid);
  const [originalFirst, originalSecond] = rows();
  function restore(row) {
    dag.db.prepare(`UPDATE dag_nodes SET purged=0, signer_kid=?, node_json=?, jumbf_blob=?, jumbf_sha256=?, created_at=?
      WHERE node_hash=?`).run(row.signer_kid, row.node_json, row.jumbfBytes, row.jumbf_sha256, row.created_at, row.node_hash);
  }
  dag.db.prepare("UPDATE dag_nodes SET created_at=? WHERE seq=2").run(early);
  check("clock_rejects_modified_parent_index", rejects(() => append(early), "stored_origin_mismatch"));
  dag.db.prepare("UPDATE dag_nodes SET jumbf_blob=? WHERE seq=1").run(Buffer.of(0));
  check("redaction_refuses_corrupt_source", rejects(() => dag.tombstoneNodePayload(first.nodeHash, { signer }),
    "invalid_stored_signature") && !rows()[0].purged);
  restore(originalFirst);
  restore(originalSecond);
  installLegacyTombstone(dag, second.nodeHash, { signer: other, reason: "old", retentionPolicyVersion: "1" });
  check("legacy_tomb_unknown_author", lineage().valid && lineage().warnings[0].code === "legacy_tombstone_origin_unknown" &&
    !lineage({ timestampPolicy: "strict" }).valid);
  check("legacy_tomb_cannot_supply_clock", rejects(() => append(), "missing_or_invalid_tombstone_origin"));
  check("legacy_tomb_cannot_supply_digest", rejects(() => createWitnessCheckpoint({
    streamId, capsules: bytes(), trustBundle, witness, toleranceMs: 0 }), "legacy_tombstone_origin_unknown"));
  restore(originalSecond);

  const issue = (opts = {}) => createWitnessCheckpoint({
    streamId, capsules: bytes(), trustBundle, witness, toleranceMs: 1000, ...opts
  });
  const cp = issue(), digest = checkpointDigest(cp);
  const observed = Date.parse(cp.body.witnessed_at);
  const at = ms => new Date(observed + ms).toISOString();
  const run = (overrides = {}) => verifyWitnessedChain({
    streamId, capsules: bytes(), trustBundle, checkpoints: [cp], trustedWitnessKeys: [witness.publicKeyX],
    targetSeq: 2, at: at(1000), ...overrides
  });
  const resign = (changes, key = witness) => {
    const body = { ...cp.body, ...changes };
    return { body, signature: sign(null, encodeCanonicalCbor(body), key.privateKey).toString("base64url") };
  };
  check("checkpoint_byte_exact", run({ requiredCheckpoint: digest }).binding === "exact_capsule" &&
    run().originalEnvelopeSha256 === second.jumbfSha256 && run().time === "existed_by");
  check("checkpoint_uncertainty_edges", run({ at: at(-1001) }).time === "not_established" &&
    [-1000, 0, 999].every(d => run({ at: at(d) }).time === "undecidable"));
  const wide = resign({ witnessed_at: at(100), tolerance_ms: 3000 });
  check("checkpoint_overlapping_intervals", run({ at: at(-1500), checkpoints: [cp, wide] }).time === "undecidable" &&
    run({ checkpoints: [wide, cp] }).checkpoint === digest);
  check("checkpoint_omission", run({ checkpoints: [] }).time === "not_established" &&
    run({ checkpoints: [wide], requiredCheckpoint: digest }).reason === "required_checkpoint_missing");
  check("checkpoint_rejects_unknown_key", !run({ trustedWitnessKeys: [] }).valid &&
    !run({ trustedWitnessKeys: witness.publicKeyX }).valid);
  check("checkpoint_key_separation", rejects(() => issue({ witness: signer }), "witness_must_differ_from_chain_signers") &&
    !run({ trustedWitnessKeys: [signer.publicKeyX], checkpoints: [resign({ witness_key: signer.publicKeyX }, signer)] }).valid);
  check("checkpoint_wrong_witness_private_key", rejects(() => issue({
    witness: { ...witness, privateKey: other.privateKey } }), "witness_key_pair_mismatch"));
  check("checkpoint_no_implicit_accuracy", [undefined, NaN, -1, 0.5, 9e15].every(d =>
    rejects(() => issue({ toleranceMs: d }), "invalid_witness_time")));
  check("checkpoint_rejects_tampering", !run({ checkpoints: [{ ...cp, body: { ...cp.body, tolerance_ms: 0 } }] }).valid &&
    !run({ checkpoints: [{ ...cp, signature: cp.signature + "=" }] }).valid &&
    !run({ checkpoints: [{ ...cp, extras: "unsigned" }] }).valid);
  check("checkpoint_strict_context_range", [
    { stream_id: "other" }, { seq: 0 }, { seq: 3 }, { observed_from: 0 }, { observed_from: 3 },
    { type: "other" }, { witnessed_at: "2026-02-30T00:00:00Z" }, { tolerance_ms: -1 }
  ].every(o => !run({ checkpoints: [resign(o)] }).valid));
  check("checkpoint_no_time_truncation", !run({ at: "2026-12-26T00:00:01.005006Z" }).valid);
  check("checkpoint_rejects_truncation", !run({ capsules: [first.jumbfBytes], targetSeq: 1 }).valid);
  check("checkpoint_rechecks_local_trust", !run({ trustBundle: { ...trustBundle, revokedKeyIds: [signer.keyId] } }).valid &&
    !run({ trustBundle: null }).valid);
  const changed = repack({ ...first.capsule, valid_until: "2028-02-01T00:00:00Z" }, other);
  check("checkpoint_same_transition_different_envelope", portable([changed, second.jumbfBytes]).valid &&
    run({ capsules: [changed, second.jumbfBytes] }).reason === "checkpoint_history_mismatch");
  const originals = bytes();
  dag.tombstoneNodePayload(second.nodeHash, { signer });
  const deleted = parseSacpJumbf(bytes()[1]).capsule;
  check("redaction_keeps_clock", rejects(() => append(early), "timestamp_regression") &&
    lineage({ timestampPolicy: "strict" }).valid && deleted.origin.signer_kid === signer.keyId);
  check("redaction_preserves_checkpoint", run().valid && run().time === "existed_by" &&
    run().binding === "original_commitment_after_redaction" && run().originalEnvelopeSha256 === second.jumbfSha256);
  check("redaction_no_overwrite", rejects(() => dag.tombstoneNodePayload(second.nodeHash, { signer }), "already_tombstoned"));
  check("redaction_no_live_suffix", rejects(() => issue(), "no_live_suffix"));
  const substituted = origin => [originals[0], repack({ ...deleted, origin })];
  check("redaction_rejects_fake_origin", !portable(substituted(null)).valid &&
    !portable(substituted({ ...deleted.origin, signer_pub_x: other.publicKeyX })).valid);
  const forged = substituted({ ...deleted.origin, jumbf_sha256: "a".repeat(64) });
  check("witness_detects_even_trusted_redactor_change", portable(forged).valid &&
    run({ capsules: forged }).reason === "checkpoint_history_mismatch");
  check("redaction_nonce_reuse", !portable(substituted({ ...deleted.origin, nonce_sha256: cborSha256Hex(first.nonce) })).valid);
  const third = append("2031-01-01T00:00:00Z");
  check("pin_extends_past_signed_tomb", lineage({ pinMode: "ancestor", pinnedHeadHash: second.nodeHash }).valid &&
    run().valid && run({ targetSeq: 3 }).time === "not_established");
  const later = issue();
  const suffix = targetSeq => run({ checkpoints: [later], targetSeq, at: "2033-01-01T00:00:00Z" });
  check("checkpoint_after_purge_conservative_coverage", later.body.observed_from === 3 &&
    suffix(2).time === "not_established" && suffix(3).binding === "exact_capsule" &&
    suffix(3).warnings[0].code === "claimed_timestamp_after_witness");
  check("checkpoint_foreign_tomb_replacement", run({ capsules: [originals[0],
    repack({ ...deleted, origin: { ...deleted.origin, signer_kid: other.keyId, signer_pub_x: other.publicKeyX } }, other),
    third.jumbfBytes] }).reason === "checkpoint_history_mismatch");

  const treeId = "tree", roots = [], batch = [];
  for (let n = 1; n <= 33; n++) {
    const tx = append(time, { streamId: treeId, expectedHead: dag.getStreamHead(treeId).headHash });
    batch.push(tx.jumbfBytes);
    if ([1, 2, 3, 4, 5, 7, 8, 9, 16, 17, 31, 32, 33].includes(n)) {
      const point = issue({ streamId: treeId, capsules: batch });
      const expected = referenceRoot(dag.getStreamNodes(treeId)).toString("hex");
      roots.push({ point, expected });
    }
  }
  check("checkpoint_merkle_odd_and_even", roots.every(r => r.point.body.root === r.expected));
  check("checkpoint_bounded_size", roots.every(r => !("entries" in r.point.body)) &&
    JSON.stringify(roots.at(-1).point).length - JSON.stringify(roots[0].point).length === 1);
  check("checkpoint_mixed_prefix_sizes", run({ streamId: treeId, capsules: batch,
    checkpoints: roots.map(r => r.point) }).coverage.length === roots.length);
  const rover = new EmbodiedRoverCustodyChain({ dag, signer, activeRuntimeManifest: { model_id: "a" }, policyBundleHash: "p" });
  rover.setNetworkOnline(false);
  const tick = timestamp_iso => rover.recordControlTick({ sensorFrame: { timestamp_iso, lux: 10, thermal_c: 24, lidar_min_dist_m: 1 },
    actuatorCommand: { emergency_stop: false } });
  check("rover_rejects_bad_clock", rejects(() => tick(""), "invalid_timestamp_iso"));
  tick("2099-01-01T00:00:00Z");
  check("rover_commit_before_swap", rejects(() => rover.hotSwapRuntime({ model_id: "b" }), "timestamp_regression") &&
    rover.activeRuntimeManifest.model_id === "a");
  check("rover_failed_verification_keeps_spool", rover.flushOfflineSpoolUponReconnect().flushedCapsuleCount === 0 &&
    rover.flushOfflineSpoolUponReconnect({ trustBundle }).flushedCapsuleCount === 1);
  dag.close();
}
