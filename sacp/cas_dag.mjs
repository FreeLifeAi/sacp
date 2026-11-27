// SPDX-License-Identifier: Apache-2.0
// Sovereign Agent Capsule Protocol (SACP) — Atomic CAS Causal Event DAG + Layer C Shard Guard
// Backed by Node v24 built-in `node:sqlite` (WAL mode + busy_timeout), zero external dependencies.

import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { cborSha256Hex, decodeCbor, encodeCanonicalCbor } from "./cbor.mjs";
import { packSacpJumbf, parseSacpJumbf, sha256Hex, verifySacpJumbf } from "./jumbf.mjs";

export class CasConflictError extends Error {
  constructor({ streamId, expectedHead, actualHead, forkId }) {
    super(`409 CAS_CONFLICT on stream '${streamId}': expected head '${expectedHead ?? "GENESIS"}', actual head '${actualHead ?? "GENESIS"}'`);
    this.name = "CasConflictError";
    this.status = 409;
    this.code = "CAS_CONFLICT";
    this.streamId = streamId;
    this.expectedHead = expectedHead ?? null;
    this.actualHead = actualHead ?? null;
    this.forkId = forkId;
  }
}

export class ReplayConflictError extends Error {
  constructor({ streamId, nonce, nodeHash }) {
    super(`409 REPLAY_CONFLICT on stream '${streamId}': duplicate nonce '${nonce}' or transition '${nodeHash}'`);
    this.name = "ReplayConflictError";
    this.status = 409;
    this.code = "REPLAY_CONFLICT";
    this.streamId = streamId;
    this.nonce = nonce ?? null;
    this.nodeHash = nodeHash ?? null;
  }
}

/**
 * Computes collision-free canonical CBOR digests over ordered vs. unordered tool schema definitions.
 */
export function computeSchemaDigests(toolSchemas = []) {
  if (!Array.isArray(toolSchemas) || toolSchemas.length === 0) {
    const emptyHash = cborSha256Hex([]);
    return { schemaOrderSha256: emptyHash, schemaSetSha256: emptyHash, orderedDescriptor: [] };
  }
  const normalizedOrdered = toolSchemas.map(t => {
    const params = t && t.parameters && typeof t.parameters === "object"
      ? Object.keys(t.parameters).map(k => [String(k), String(t.parameters[k])])
      : [];
    return {
      name: String(t?.name || "unnamed"),
      params // Preserves exact parameter declaration order!
    };
  });
  const normalizedSortedSet = [...normalizedOrdered]
    .map(item => ({
      name: item.name,
      params: [...item.params].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    }))
    .sort((a, b) => {
      const ha = cborSha256Hex(a);
      const hb = cborSha256Hex(b);
      return ha < hb ? -1 : ha > hb ? 1 : 0;
    });

  return {
    schemaOrderSha256: cborSha256Hex(normalizedOrdered),
    schemaSetSha256: cborSha256Hex(normalizedSortedSet),
    orderedDescriptor: normalizedOrdered
  };
}

/**
 * Layer C: Acceleration-Shard Compatibility Guard
 * Strict 5-tuple check: (model_sha256, tokenizer_sha256, dtype, quant, runtime_abi)
 */
export function evaluateShardHandoff(sourceShardManifest, targetShardManifest, causalStateSummary = {}) {
  const requiredFields = ["model_sha256", "tokenizer_sha256", "dtype", "quant", "runtime_abi"];
  const rejectedFields = [];

  for (const field of requiredFields) {
    const srcVal = sourceShardManifest?.[field];
    const dstVal = targetShardManifest?.[field];
    if (!srcVal || !dstVal || srcVal !== dstVal) {
      rejectedFields.push({
        field,
        source: srcVal ?? null,
        target: dstVal ?? null
      });
    }
  }

  if (rejectedFields.length === 0) {
    return {
      compatible: true,
      mode: "ZERO_COPY_POSIX_SHM_FAST_PATH",
      action: "ATTACH_SHM_KV_SHARD",
      reason: "EXACT_5_TUPLE_ABI_MATCH",
      rejectedFields: [],
      sourceRuntime: sourceShardManifest.model_id || sourceShardManifest.runtime_abi,
      targetRuntime: targetShardManifest.model_id || targetShardManifest.runtime_abi,
      shmDescriptor: {
        transport: "darwin_posix_shm_mmap",
        zeroCopyEligible: true,
        kvShardDigest: cborSha256Hex(sourceShardManifest)
      }
    };
  }

  const rehydratedContext = {
    rehydration_protocol: "freelife.sacp.layer_c.semantic_rehydrate.v1",
    discarded_kv_shard_reason: "KV_SHARD_ABI_MISMATCH_REJECTED",
    migrated_from_model: sourceShardManifest?.model_id || "unknown_source",
    migrated_to_model: targetShardManifest?.model_id || "unknown_target",
    verified_parent_dag_head: causalStateSummary.headHash || null,
    active_policy_bundle_hash: causalStateSummary.policyBundleHash || null,
    canonical_goal: causalStateSummary.goal || "",
    verified_facts: causalStateSummary.facts || [],
    pending_constraints: causalStateSummary.constraints || []
  };

  return {
    compatible: false,
    mode: "PORTABLE_SEMANTIC_CAUSAL_REHYDRATION",
    action: "REJECT_KV_SHARD_AND_REHYDRATE_CAUSAL_STATE",
    reason: "KV_SHARD_ABI_MISMATCH_REJECTED",
    rejectedFields,
    sourceRuntime: sourceShardManifest?.model_id || sourceShardManifest?.runtime_abi || "unknown",
    targetRuntime: targetShardManifest?.model_id || targetShardManifest?.runtime_abi || "unknown",
    rehydratedStateDigest: cborSha256Hex(rehydratedContext),
    rehydratedContext
  };
}

export class SacpCasDag {
  constructor(dbPath = ":memory:") {
    this.dbPath = dbPath;
    if (dbPath && dbPath !== ":memory:") {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this._initSchema();
  }

  _initSchema() {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS streams (
        stream_id TEXT PRIMARY KEY,
        head_hash TEXT,
        seq INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS dag_nodes (
        node_hash TEXT PRIMARY KEY,
        stream_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        parent_hash TEXT,
        nonce TEXT NOT NULL,
        runtime_model_id TEXT NOT NULL,
        policy_bundle_hash TEXT NOT NULL,
        schema_order_sha256 TEXT NOT NULL,
        schema_set_sha256 TEXT NOT NULL,
        prompt_sha256 TEXT NOT NULL,
        tool_io_sha256 TEXT NOT NULL,
        output_sha256 TEXT NOT NULL,
        signer_kid TEXT NOT NULL,
        jumbf_sha256 TEXT NOT NULL,
        jumbf_blob BLOB NOT NULL,
        node_json TEXT NOT NULL,
        purged INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        UNIQUE(stream_id, seq),
        UNIQUE(stream_id, nonce)
      );

      CREATE TABLE IF NOT EXISTS dag_forks (
        fork_id TEXT PRIMARY KEY,
        stream_id TEXT NOT NULL,
        expected_head TEXT,
        actual_head TEXT,
        attempted_node_hash TEXT NOT NULL,
        signer_kid TEXT NOT NULL,
        reason TEXT NOT NULL,
        candidate_json TEXT NOT NULL,
        detected_at TEXT NOT NULL
      );
    `);
  }

  getStreamHead(streamId) {
    const row = this.db.prepare(
      "SELECT stream_id, head_hash, seq, updated_at FROM streams WHERE stream_id = ?"
    ).get(streamId);
    if (!row) {
      return { streamId, headHash: null, seq: 0, updatedAt: null };
    }
    return {
      streamId: row.stream_id,
      headHash: row.head_hash,
      seq: row.seq,
      updatedAt: row.updated_at
    };
  }

  listForks(streamId = null) {
    if (streamId) {
      return this.db.prepare(
        "SELECT * FROM dag_forks WHERE stream_id = ? ORDER BY detected_at ASC"
      ).all(streamId);
    }
    return this.db.prepare("SELECT * FROM dag_forks ORDER BY detected_at ASC").all();
  }

  appendTransition({
    streamId,
    expectedHead = null,
    runtimeModelId,
    policyBundleHash,
    toolSchemas = [],
    promptText = "",
    toolIo = {},
    outputText = "",
    extraPayload = {},
    signer,
    nonce = null,
    timestampIso = new Date().toISOString(),
    validFrom = "2026-01-01T00:00:00Z",
    validUntil = "2028-01-01T00:00:00Z",
    cawgOverrides = null
  }) {
    if (!streamId) throw new Error("streamId is required");
    if (!runtimeModelId) throw new Error("runtimeModelId is required");
    if (!policyBundleHash) throw new Error("policyBundleHash is required");
    if (!signer) throw new Error("Ed25519 signer is required");

    const { schemaOrderSha256, schemaSetSha256, orderedDescriptor } = computeSchemaDigests(toolSchemas);
    const promptSha256 = sha256Hex(String(promptText));
    const toolIoSha256 = cborSha256Hex(toolIo);
    const outputSha256 = sha256Hex(String(outputText));

    this.db.exec("BEGIN IMMEDIATE");
    try {
      const current = this.db.prepare(
        "SELECT head_hash, seq FROM streams WHERE stream_id = ?"
      ).get(streamId);
      const actualHead = current ? current.head_hash : null;
      const currentSeq = current ? current.seq : 0;
      const nextSeq = currentSeq + 1;
      const effectiveNonce = nonce !== null && nonce !== undefined ? String(nonce) : `${streamId}:${nextSeq}`;

      // 1. Genuine Replay Detection FIRST (catches replayed idempotency nonces even when expectedHead matches!)
      const existingNonceRow = this.db.prepare(
        "SELECT node_hash FROM dag_nodes WHERE stream_id = ? AND nonce = ?"
      ).get(streamId, effectiveNonce);
      if (existingNonceRow) {
        this.db.exec("ROLLBACK");
        throw new ReplayConflictError({
          streamId,
          nonce: effectiveNonce,
          nodeHash: existingNonceRow.node_hash
        });
      }

      const candidateBody = {
        stream_id: streamId,
        seq: nextSeq,
        parent_hash: expectedHead ?? null,
        runtime_model_id: runtimeModelId,
        policy_bundle_hash: policyBundleHash,
        schema_order_sha256: schemaOrderSha256,
        schema_set_sha256: schemaSetSha256,
        schema_ordered_descriptor: orderedDescriptor,
        prompt_sha256: promptSha256,
        tool_io_sha256: toolIoSha256,
        output_sha256: outputSha256,
        nonce: effectiveNonce,
        timestamp_iso: timestampIso,
        payload: extraPayload
      };
      const candidateNodeHash = cborSha256Hex(candidateBody);

      const duplicateHash = this.db.prepare(
        "SELECT node_hash FROM dag_nodes WHERE node_hash = ?"
      ).get(candidateNodeHash);
      if (duplicateHash) {
        this.db.exec("ROLLBACK");
        throw new ReplayConflictError({
          streamId,
          nonce: effectiveNonce,
          nodeHash: candidateNodeHash
        });
      }

      // 2. Atomic Compare-And-Swap (CAS) Check
      if ((expectedHead ?? null) !== actualHead) {
        const forkId = `fork-${sha256Hex(`${streamId}:${expectedHead}:${actualHead}:${candidateNodeHash}:${Date.now()}`).slice(0, 16)}`;
        this.db.prepare(`
          INSERT INTO dag_forks (
            fork_id, stream_id, expected_head, actual_head,
            attempted_node_hash, signer_kid, reason, candidate_json, detected_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          forkId,
          streamId,
          expectedHead ?? null,
          actualHead,
          candidateNodeHash,
          signer.keyId,
          "STALE_EXPECTED_HEAD_CAS_CONFLICT",
          JSON.stringify(candidateBody),
          new Date().toISOString()
        );
        this.db.exec("COMMIT");
        throw new CasConflictError({
          streamId,
          expectedHead: expectedHead ?? null,
          actualHead,
          forkId
        });
      }

      const capsuleBody = {
        capsule_id: `sacp-${candidateNodeHash.slice(0, 20)}`,
        dag_node_hash: candidateNodeHash,
        ...candidateBody,
        valid_from: validFrom,
        valid_until: validUntil
      };

      const packed = packSacpJumbf({
        capsule: capsuleBody,
        signer,
        cawgOverrides
      });

      this.db.prepare(`
        INSERT INTO dag_nodes (
          node_hash, stream_id, seq, parent_hash, nonce, runtime_model_id, policy_bundle_hash,
          schema_order_sha256, schema_set_sha256, prompt_sha256, tool_io_sha256, output_sha256,
          signer_kid, jumbf_sha256, jumbf_blob, node_json, purged, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
      `).run(
        candidateNodeHash,
        streamId,
        nextSeq,
        actualHead,
        effectiveNonce,
        runtimeModelId,
        policyBundleHash,
        schemaOrderSha256,
        schemaSetSha256,
        promptSha256,
        toolIoSha256,
        outputSha256,
        signer.keyId,
        packed.jumbfSha256,
        packed.jumbfBytes,
        JSON.stringify(candidateBody),
        timestampIso
      );

      if (current) {
        this.db.prepare(
          "UPDATE streams SET head_hash = ?, seq = ?, updated_at = ? WHERE stream_id = ?"
        ).run(candidateNodeHash, nextSeq, timestampIso, streamId);
      } else {
        this.db.prepare(
          "INSERT INTO streams (stream_id, head_hash, seq, updated_at) VALUES (?, ?, ?, ?)"
        ).run(streamId, candidateNodeHash, nextSeq, timestampIso);
      }

      this.db.exec("COMMIT");

      return {
        streamId,
        seq: nextSeq,
        nonce: effectiveNonce,
        parentHash: actualHead,
        nodeHash: candidateNodeHash,
        jumbfSha256: packed.jumbfSha256,
        cborSha256: packed.cborSha256,
        jumbfBytes: packed.jumbfBytes,
        capsule: packed.capsule
      };
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // Already committed fork log or rolled back
      }
      throw err;
    }
  }

  /**
   * Cryptographically tombstones a node's stored JUMBF & JSON payload for retention deletion
   * while keeping `node_hash`, `parent_hash`, and `seq` hash-chain continuity intact.
   */
  tombstoneNodePayload(nodeHash) {
    const info = this.db.prepare(`
      UPDATE dag_nodes
      SET jumbf_blob = ?, node_json = ?, purged = 1
      WHERE node_hash = ?
    `).run(new Uint8Array(0), JSON.stringify({ purged: true, tombstoned_at: new Date().toISOString() }), nodeHash);
    return info.changes;
  }

  getNode(nodeHash) {
    const row = this.db.prepare("SELECT * FROM dag_nodes WHERE node_hash = ?").get(nodeHash);
    if (!row) return null;
    return {
      ...row,
      jumbfBytes: new Uint8Array(row.jumbf_blob),
      nodeBody: JSON.parse(row.node_json)
    };
  }

  getStreamNodes(streamId) {
    const rows = this.db.prepare(
      "SELECT * FROM dag_nodes WHERE stream_id = ? ORDER BY seq ASC"
    ).all(streamId);
    return rows.map(r => ({
      ...r,
      jumbfBytes: new Uint8Array(r.jumbf_blob),
      nodeBody: JSON.parse(r.node_json)
    }));
  }

  verifyStreamLineage(streamId, {
    pinnedHeadHash = null,
    expectedSchemaOrderSha256 = null,
    trustBundle = null,
    evaluationTimeIso = new Date().toISOString(),
    overrideNodes = null
  } = {}) {
    const nodes = overrideNodes || this.getStreamNodes(streamId);
    if (!nodes.length) {
      return { valid: false, reason: "empty_stream", checkedNodes: 0 };
    }

    let prevHash = null;
    const seenHashes = new Set();

    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (n.seq !== i + 1) {
        return { valid: false, reason: `non_monotonic_seq_at_${i}`, checkedNodes: i };
      }
      if ((n.parent_hash ?? null) !== prevHash) {
        return { valid: false, reason: `broken_parent_link_at_seq_${n.seq}`, checkedNodes: i };
      }
      if (seenHashes.has(n.node_hash)) {
        return { valid: false, reason: `replay_duplicate_node_at_seq_${n.seq}`, checkedNodes: i };
      }
      seenHashes.add(n.node_hash);

      // Tombstoned nodes keep structural chain hash links without raw content
      if (n.purged === 1) {
        prevHash = n.node_hash;
        continue;
      }

      const recomputedNodeHash = cborSha256Hex(n.nodeBody);
      if (recomputedNodeHash !== n.node_hash) {
        return { valid: false, reason: `node_body_tamper_at_seq_${n.seq}`, checkedNodes: i };
      }

      const jumbfRes = verifySacpJumbf(n.jumbfBytes, {
        trustBundle,
        requestedUse: "ai_inference",
        evaluationTimeIso
      });
      if (!jumbfRes.valid) {
        return {
          valid: false,
          reason: `jumbf_verification_failed_at_seq_${n.seq}:${jumbfRes.reason}`,
          decision: jumbfRes.decision,
          checkedNodes: i
        };
      }
      if (jumbfRes.capsule.dag_node_hash !== n.node_hash) {
        return {
          valid: false,
          reason: `jumbf_dag_hash_mismatch_at_seq_${n.seq}`,
          checkedNodes: i
        };
      }

      if (expectedSchemaOrderSha256 && n.schema_order_sha256 !== expectedSchemaOrderSha256) {
        const sameUnorderedSet = n.nodeBody?.schema_set_sha256 &&
          nodes[0]?.nodeBody?.schema_set_sha256 === n.nodeBody.schema_set_sha256;
        return {
          valid: false,
          reason: sameUnorderedSet
            ? `schema_order_mutation_detected_at_seq_${n.seq}`
            : `unauthorized_schema_change_at_seq_${n.seq}`,
          checkedNodes: i
        };
      }

      prevHash = n.node_hash;
    }

    if (pinnedHeadHash && prevHash !== pinnedHeadHash) {
      return {
        valid: false,
        reason: "rollback_detected_against_pinned_head",
        expectedHeadHash: pinnedHeadHash,
        actualHeadHash: prevHash,
        checkedNodes: nodes.length
      };
    }

    return {
      valid: true,
      reason: "causal_lineage_verified",
      checkedNodes: nodes.length,
      activeHeadHash: prevHash,
      visibleForkCount: this.listForks(streamId).length
    };
  }

  close() {
    this.db.close();
  }
}

export { decodeCbor, encodeCanonicalCbor, parseSacpJumbf };
