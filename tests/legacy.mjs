// SPDX-License-Identifier: Apache-2.0
import { packSacpJumbf } from "../sacp/jumbf.mjs";

// Construct the original v0.1.2 record at the storage boundary. The current
// writer must never allow the cross-signer writes used to test old archives.
export function installLegacyTombstone(dag, hash, { signer, reason, retentionPolicyVersion }) {
  const row = dag.getNode(hash);
  const record = {
    capsule_kind: "sacp.tombstone.v1", purged: true, original_node_hash: hash,
    stream_id: row.stream_id, seq: row.seq, parent_hash: row.parent_hash,
    schema_order_sha256: row.schema_order_sha256, schema_set_sha256: row.schema_set_sha256,
    purged_at: "2026-12-29T21:10:00Z", retention_policy_version: retentionPolicyVersion, reason
  };
  const packed = packSacpJumbf({
    capsule: { capsule_id: "sacp-tombstone-" + hash.slice(0, 20), dag_node_hash: hash, ...record }, signer
  });
  dag.db.prepare(`UPDATE dag_nodes SET purged=1, signer_kid=?, jumbf_blob=?, jumbf_sha256=?,
    node_json=? WHERE node_hash=?`).run(signer.keyId, packed.jumbfBytes, packed.jumbfSha256, JSON.stringify(record), hash);
}
