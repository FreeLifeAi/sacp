// SPDX-License-Identifier: Apache-2.0
import { SacpCasDag } from "../sacp/cas_dag.mjs";
import { cborSha256Hex } from "../sacp/cbor.mjs";
import { generateEd25519Identity, packSacpJumbf } from "../sacp/jumbf.mjs";
import { timestampMs } from "../sacp/time.mjs";

// Sign every case, including legacy clocks, independently of the stricter DAG writer.
export async function testBrowser013({ evalInBrowser, assertCheck }) {
  const signer = generateEd25519Identity();
  const { keyId, publicKeyX } = signer;
  const options = {
    trustBundle: { trustedSigners: [{ keyId, publicKeyX }] },
    evaluationTimeIso: "2026-06-01T12:00:00Z"
  };
  const digest = cborSha256Hex([]);
  function frame(parent, changes = {}) {
    const seq = (parent?.seq ?? 0) + 1;
    const body = {
      stream_id: "rover", seq, parent_hash: parent?.hash ?? null,
      runtime_model_id: "sim", policy_bundle_hash: digest,
      schema_order_sha256: digest, schema_set_sha256: digest, schema_ordered_descriptor: [],
      prompt_sha256: digest, tool_io_sha256: digest, output_sha256: digest,
      nonce: "tick-" + seq, timestamp_iso: "2026-06-01T11:00:00Z",
      payload: {
        event_type: "CONTROL_TICK",
        sensor_envelope: { lux: 12, thermal_c: 24, lidar_min_dist_m: 1 },
        actuator_command: { emergency_stop: false }
      },
      ...changes
    };
    const hash = cborSha256Hex(body);
    const { jumbfBytes } = packSacpJumbf({
      signer, capsule: { ...body, capsule_id: "sim-" + seq, dag_node_hash: hash }
    });
    return { seq, hash, hex: Buffer.from(jumbfBytes).toString("hex") };
  }
  const first = frame(null);
  const second = frame(first, { timestamp_iso: "2026-06-01T13:00:00.000+02:00" });
  const badDate = frame(first, { timestamp_iso: "2026-02-30T00:00:00Z" });
  const earlier = frame(badDate, { timestamp_iso: "2026-06-01T10:00:00Z" });
  const belowPeak = frame(earlier, { timestamp_iso: "2026-06-01T10:59:59.999Z" });
  const rover = (frames, extra = {}) => evalInBrowser(
    `window.verifyEmbodiedRoverChain(${JSON.stringify({ ...options, jumbfHexArray: frames.map(f => f.hex), ...extra })})`
  );
  const single = expectedHeadHash => evalInBrowser(
    `window.verifySacpJumbfHex(${JSON.stringify({ ...options, jumbfHex: first.hex, expectedHeadHash })})`
  );
  assertCheck("browser013_timestamp_parser_parity",
    await evalInBrowser("timestampMs.toString()") === timestampMs.toString());

  const db = new SacpCasDag();
  const tx = db.appendTransition({ streamId: "deleted", runtimeModelId: "m", policyBundleHash: "p", signer });
  db.tombstoneNodePayload(tx.nodeHash, { signer });
  const tombHex = Buffer.from(db.getNode(tx.nodeHash).jumbfBytes).toString("hex");
  db.close();
  const asHex = jumbfHex => evalInBrowser(
    `window.verifySacpJumbfHex(${JSON.stringify({ ...options, jumbfHex })})`
  );
  const tomb = await asHex(tombHex);
  assertCheck("browser013_signed_origin_in_tombstone", tomb.valid &&
    tomb.capsule.origin.jumbf_sha256 === tx.jumbfSha256 && tomb.capsule.origin.signer_kid === keyId);
  assertCheck("browser013_strict_hex", !(await asHex("0g" + first.hex.slice(2))).valid);

  const unchecked = await single();
  assertCheck("browser013_unpinned_explicitly_unchecked",
    unchecked.decision === "ALLOW" && unchecked.headChecked === false && unchecked.headCurrent === true);
  const exact = await single(first.hash);
  assertCheck("browser013_exact_pin",
    exact.decision === "ALLOW" && exact.headChecked === true && exact.headCurrent === true);
  const mismatches = await Promise.all([second.hash, "", false, 0].map(single));
  assertCheck("browser013_supplied_bad_pins_rejected",
    mismatches.every(r => r.decision === "DENY" && r.headChecked === true && r.headCurrent === false &&
      r.reason === "rollback_detected_against_pinned_head"));

  const chain = [first, second];
  const equal = await rover(chain, { expectedHeadHash: second.hash, timestampPolicy: "strict" });
  assertCheck("browser013_equal_instant_strict",
    equal.decision === "ALLOW" && equal.verifiedFrames === 2 && equal.headChecked === true &&
    equal.headHash === second.hash && equal.warnings.length === 0);
  const stale = await rover(chain, { expectedHeadHash: first.hash });
  const blank = await rover(chain, { expectedHeadHash: "" });
  assertCheck("browser013_rover_pin_is_exact",
    [stale, blank].every(r => r.decision === "DENY" && r.reason === "rover_head_rollback_detected"));
  const archive = await rover([first, badDate, earlier, belowPeak]);
  assertCheck("browser013_archive_warns_against_high_water",
    archive.decision === "ALLOW" && archive.headChecked === false && archive.verifiedFrames === 4 &&
    archive.warnings.length === 3 && archive.warnings.every(({ seq, code }, i) =>
      seq === i + 2 && code === (i === 0 ? "invalid_timestamp_iso" : "timestamp_regression")));
  const invalid = await rover([first, badDate], { timestampPolicy: "strict" });
  assertCheck("browser013_strict_calendar",
    invalid.decision === "DENY" && invalid.reason === "invalid_timestamp_iso" && invalid.seq === 2);
  const reverse = frame(first, { timestamp_iso: "2026-06-01T12:59:59.999+02:00" });
  const reversed = await rover([first, reverse], { timestampPolicy: "strict" });
  assertCheck("browser013_strict_reverse_offset",
    reversed.decision === "DENY" && reversed.reason === "timestamp_regression" && reversed.seq === 2);
  const typo = await rover(chain, { timestampPolicy: "strcit" });
  assertCheck("browser013_unknown_policy_denied",
    typo.decision === "DENY" && typo.reason === "invalid_timestamp_policy");

  const cross = await rover([first, frame(first, { stream_id: "different" })]);
  assertCheck("browser013_cross_stream_denied",
    cross.decision === "DENY" && cross.reason === "invalid_rover_stream" && cross.seq === 2);
  const replay = await rover([first, second, frame(second, { nonce: "tick-1" })]);
  assertCheck("browser013_reused_nonce_denied",
    replay.decision === "DENY" && replay.reason === "invalid_or_duplicate_rover_nonce" && replay.seq === 3);
  const malformed = await Promise.all(["", 7, null].map(nonce => rover([frame(null, { nonce })])));
  assertCheck("browser013_invalid_nonce_denied",
    malformed.every(r => r.decision === "DENY" && r.reason === "invalid_or_duplicate_rover_nonce" && r.seq === 1));
}
