// SPDX-License-Identifier: Apache-2.0
// Sovereign Agent Capsule Protocol (SACP) - Atomic CAS Causal Event DAG + Layer C Compatibility Decision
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
 * Recursively canonicalizes arbitrary nested JSON Schema values while preserving exact
 * object property declaration order, array element order, and primitive data types.
 */
export function canonicalizeOrderPreserving(value) {
  if (value === null) return ["null"];
  if (value === undefined) return ["undefined"];
  if (typeof value === "boolean") return ["bool", value];
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return ["nonfinite_num", String(value)];
    return ["num", Object.is(value, -0) ? "-0" : value];
  }
  if (typeof value === "bigint") return ["bigint", value.toString()];
  if (typeof value === "string") return ["str", value];
  if (value instanceof Uint8Array || ArrayBuffer.isView(value)) {
    const u8 = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    return ["bytes", Array.from(u8)];
  }
  if (Array.isArray(value)) {
    return ["arr", value.map(item => canonicalizeOrderPreserving(item))];
  }
  if (value instanceof Map) {
    const entries = [];
    for (const [k, v] of value.entries()) {
      if (v === undefined) continue;
      entries.push([canonicalizeOrderPreserving(k), canonicalizeOrderPreserving(v)]);
    }
    return ["map", entries];
  }
  if (typeof value === "object") {
    const entries = [];
    for (const k of Object.keys(value)) {
      if (value[k] === undefined) continue;
      entries.push([String(k), canonicalizeOrderPreserving(value[k])]);
    }
    return ["obj", entries];
  }
  return ["other", typeof value, String(value)];
}

/**
 * Recursively canonicalizes arbitrary nested JSON Schema values with object keys sorted
 * deterministically at every depth while preserving primitive types and nested constraints.
 */
export function canonicalizeSetNormalized(value) {
  if (value === null) return ["null"];
  if (value === undefined) return ["undefined"];
  if (typeof value === "boolean") return ["bool", value];
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return ["nonfinite_num", String(value)];
    return ["num", Object.is(value, -0) ? "-0" : value];
  }
  if (typeof value === "bigint") return ["bigint", value.toString()];
  if (typeof value === "string") return ["str", value];
  if (value instanceof Uint8Array || ArrayBuffer.isView(value)) {
    const u8 = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    return ["bytes", Array.from(u8)];
  }
  if (Array.isArray(value)) {
    return ["arr", value.map(item => canonicalizeSetNormalized(item))];
  }
  if (value instanceof Map) {
    const entries = [];
    for (const [k, v] of value.entries()) {
      if (v === undefined) continue;
      const ck = canonicalizeSetNormalized(k);
      const cv = canonicalizeSetNormalized(v);
      entries.push({ hk: cborSha256Hex(ck), pair: [ck, cv] });
    }
    entries.sort((a, b) => (a.hk < b.hk ? -1 : a.hk > b.hk ? 1 : 0));
    return ["map", entries.map(e => e.pair)];
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).filter(k => value[k] !== undefined).sort();
    const entries = keys.map(k => [String(k), canonicalizeSetNormalized(value[k])]);
    return ["obj", entries];
  }
  return ["other", typeof value, String(value)];
}

/**
 * Computes collision-resistant canonical CBOR digests over full recursive tool schema structures:
 * - `schemaOrderSha256`: sensitive to tool ordering, nested property insertion ordering, types, and constraints.
 * - `schemaSetSha256`: invariant to top-level tool permutation and nested object key permutation,
 *   while remaining strictly sensitive to any nested constraint, type, or field addition/removal.
 */
export function computeSchemaDigests(toolSchemas = []) {
  if (!Array.isArray(toolSchemas) || toolSchemas.length === 0) {
    const emptyHash = cborSha256Hex([]);
    return { schemaOrderSha256: emptyHash, schemaSetSha256: emptyHash, orderedDescriptor: [] };
  }
  const orderedDescriptor = toolSchemas.map(t => canonicalizeOrderPreserving(t));
  const normalizedSortedSet = toolSchemas
    .map(t => canonicalizeSetNormalized(t))
    .sort((a, b) => {
      const ha = cborSha256Hex(a);
      const hb = cborSha256Hex(b);
      return ha < hb ? -1 : ha > hb ? 1 : 0;
    });

  return {
    schemaOrderSha256: cborSha256Hex(orderedDescriptor),
    schemaSetSha256: cborSha256Hex(normalizedSortedSet),
    orderedDescriptor
  };
}

/**
 * Layer C: Manifest Compatibility Decision Function (`manifest_compatibility_decision`).
 * Evaluates strict 5-tuple equality (`model_sha256`, `tokenizer_sha256`, `dtype`, `quant`, `runtime_abi`)
 * between two runtime descriptors and emits a compatibility decision or semantic rehydration envelope.
 * Note: This function evaluates manifest metadata only; it does not allocate POSIX shared memory,
 * map `mmap` pages, or transfer live model KV tensors.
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
      evaluationScope: "manifest_compatibility_decision",
      compatible: true,
      mode: "ZERO_COPY_POSIX_SHM_FAST_PATH",
      action: "ATTACH_SHM_KV_SHARD",
      reason: "EXACT_5_TUPLE_ABI_MATCH",
      rejectedFields: [],
      sourceRuntime: sourceShardManifest.model_id || sourceShardManifest.runtime_abi,
      targetRuntime: targetShardManifest.model_id || targetShardManifest.runtime_abi,
      shmDescriptor: {
        transport: "posix_shm_mmap_descriptor_only",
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
    evaluationScope: "manifest_compatibility_decision",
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

export function extractSignedTransitionBodyFromCapsule(cap) {
  return {
    stream_id: cap.stream_id,
    seq: cap.seq,
    parent_hash: cap.parent_hash ?? null,
    runtime_model_id: cap.runtime_model_id,
    policy_bundle_hash: cap.policy_bundle_hash,
    schema_order_sha256: cap.schema_order_sha256,
    schema_set_sha256: cap.schema_set_sha256,
    schema_ordered_descriptor: cap.schema_ordered_descriptor,
    prompt_sha256: cap.prompt_sha256,
    tool_io_sha256: cap.tool_io_sha256,
    output_sha256: cap.output_sha256,
    nonce: cap.nonce,
    timestamp_iso: cap.timestamp_iso,
    payload: cap.payload
  };
}

export class SacpCasDag {
  constructor(dbPath = ":memory:") {
    this.dbPath = dbPath;
    if (dbPath && dbPath !== ":memory:") {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath, { timeout: 10000 });
    this._initSchema();
  }

  _execWithBusyRetry(sql, maxAttempts = 12) {
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        this.db.exec(sql);
        return;
      } catch (err) {
        const isBusy = err?.errcode === 5 || err?.errcode === 261 || /database is locked/i.test(String(err?.message));
        if (!isBusy || attempt === maxAttempts) throw err;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * attempt);
      }
    }
  }

  _initSchema() {
    this.db.exec("PRAGMA busy_timeout = 10000;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    const modeRow = this.db.prepare("PRAGMA journal_mode;").get();
    if (String(modeRow?.journal_mode || "").toLowerCase() !== "wal") {
      this._execWithBusyRetry("PRAGMA journal_mode = WAL;");
    }
    this._execWithBusyRetry("PRAGMA synchronous = NORMAL;");
    this._execWithBusyRetry(`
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

    this._execWithBusyRetry("BEGIN IMMEDIATE");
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
        const forkId = `fork-${sha256Hex(`${streamId}:${expectedHead}:${actualHead}:${candidateNodeHash}:${Date.now()}:${Math.random()}`).slice(0, 16)}`;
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
   * Replaces a stored node's JUMBF and JSON payload in SQLite with a cryptographically signed
   * tombstone JUMBF capsule (`sacp.tombstone.v1`) binding `original_node_hash`, `stream_id`, `seq`,
   * `parent_hash`, `purged_at`, `retention_policy_version`, and `reason`.
   *
   * Storage Scope Note: Updating SQLite rows performs logical store redaction only. It does not
   * physically sanitize SSD flash blocks, uncheckpointed WAL pages prior to checkpoint/vacuum,
   * OS swap space, filesystem snapshots, or external backups.
   */
  tombstoneNodePayload(nodeHash, {
    signer,
    reason = "retention_policy_purge",
    retentionPolicyVersion = "sacp.retention.v1",
    purgedAtIso = new Date().toISOString(),
    validFrom = "2026-01-01T00:00:00Z",
    validUntil = "2028-01-01T00:00:00Z"
  } = {}) {
    if (!signer || (!signer.privateKey && !signer.privateKeyD) || !signer.publicKeyX) {
      throw new Error("tombstoneNodePayload requires an authorized Ed25519 signer");
    }
    if (typeof reason !== "string" || !reason.trim()) {
      throw new Error("tombstoneNodePayload requires a non-empty deletion reason");
    }
    if (typeof retentionPolicyVersion !== "string" || !retentionPolicyVersion.trim()) {
      throw new Error("tombstoneNodePayload requires a non-empty retentionPolicyVersion");
    }

    const row = this.db.prepare(
      "SELECT node_hash, stream_id, seq, parent_hash, schema_order_sha256, schema_set_sha256 FROM dag_nodes WHERE node_hash = ?"
    ).get(nodeHash);
    if (!row) return 0;

    const tombstoneRecord = {
      capsule_kind: "sacp.tombstone.v1",
      purged: true,
      original_node_hash: row.node_hash,
      stream_id: row.stream_id,
      seq: row.seq,
      parent_hash: row.parent_hash ?? null,
      schema_order_sha256: row.schema_order_sha256,
      schema_set_sha256: row.schema_set_sha256,
      purged_at: String(purgedAtIso),
      retention_policy_version: retentionPolicyVersion.trim(),
      reason: reason.trim()
    };

    const packedTombstone = packSacpJumbf({
      capsule: {
        capsule_id: `sacp-tombstone-${row.node_hash.slice(0, 20)}`,
        dag_node_hash: row.node_hash,
        ...tombstoneRecord,
        valid_from: validFrom,
        valid_until: validUntil
      },
      signer
    });

    const info = this.db.prepare(`
      UPDATE dag_nodes
      SET jumbf_blob = ?, jumbf_sha256 = ?, signer_kid = ?, node_json = ?, purged = 1
      WHERE node_hash = ?
    `).run(
      packedTombstone.jumbfBytes,
      packedTombstone.jumbfSha256,
      signer.keyId,
      JSON.stringify(tombstoneRecord),
      nodeHash
    );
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

  /**
   * Verifies causal lineage strictly from signature-verified JUMBF capsules against `trustBundle`,
   * asserting full equality between signed JUMBF fields (`stream_id`, `seq`, `parent_hash`,
   * `dag_node_hash`, `schema_order_sha256`, `schema_set_sha256`), recomputed canonical CBOR hashes,
   * `nodeBody`, and SQLite index columns. Unsigned SQLite columns and unsigned `purged` flags
   * are never trusted independently.
   */
  verifyStreamLineage(streamId, {
    pinnedHeadHash = null,
    expectedSchemaOrderSha256 = null,
    trustBundle = null,
    evaluationTimeIso = new Date().toISOString(),
    overrideNodes = null
  } = {}) {
    if (!trustBundle || typeof trustBundle !== "object" || !Array.isArray(trustBundle.trustedSigners)) {
      return {
        valid: false,
        decision: "UNTRUSTED",
        reason: "unanchored_missing_trust_bundle",
        checkedNodes: 0
      };
    }

    const storedStream = !overrideNodes ? this.getStreamHead(streamId) : null;
    const nodes = overrideNodes || this.getStreamNodes(streamId);
    if (!nodes.length) {
      if (!overrideNodes && (storedStream.headHash !== null || storedStream.seq !== 0)) {
        return {
          valid: false,
          reason: "sqlite_stream_head_table_mismatch",
          expectedHeadHash: storedStream.headHash,
          actualHeadHash: null,
          checkedNodes: 0
        };
      }
      return { valid: false, reason: "empty_stream", checkedNodes: 0 };
    }

    let prevHash = null;
    let tombstonedCount = 0;
    let baselineSchemaSetSha256 = null;
    const seenHashes = new Set();
    const seenNonces = new Set();

    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      const expectedSeq = i + 1;
      const expectedParentHash = prevHash;

      if (!n || typeof n !== "object" || typeof n.node_hash !== "string" || !n.node_hash) {
        return { valid: false, reason: `malformed_node_at_${i}`, checkedNodes: i };
      }

      // Branch A: Tombstoned node - requires a valid, trustBundle-anchored signed tombstone JUMBF!
      if (Boolean(n.purged)) {
        if (!(n.jumbfBytes instanceof Uint8Array) || n.jumbfBytes.byteLength === 0) {
          return { valid: false, reason: "unsigned_or_invalid_tombstone", checkedNodes: i };
        }
        const tombRes = verifySacpJumbf(n.jumbfBytes, {
          trustBundle,
          requestedUse: "ai_inference",
          evaluationTimeIso
        });
        if (!tombRes.valid) {
          return {
            valid: false,
            reason: "unsigned_or_invalid_tombstone",
            decision: "DENY",
            detail: tombRes.reason,
            checkedNodes: i
          };
        }
        const tCap = tombRes.capsule;
        const expectedTombstoneBody = (
          tCap &&
          tCap.capsule_kind === "sacp.tombstone.v1" &&
          typeof tCap.original_node_hash === "string" &&
          typeof tCap.purged_at === "string" &&
          typeof tCap.retention_policy_version === "string" &&
          typeof tCap.reason === "string"
        )
          ? {
              capsule_kind: "sacp.tombstone.v1",
              purged: true,
              original_node_hash: tCap.original_node_hash,
              stream_id: tCap.stream_id,
              seq: tCap.seq,
              parent_hash: tCap.parent_hash ?? null,
              schema_order_sha256: tCap.schema_order_sha256,
              schema_set_sha256: tCap.schema_set_sha256,
              purged_at: tCap.purged_at,
              retention_policy_version: tCap.retention_policy_version,
              reason: tCap.reason
            }
          : null;
        const tombstoneFieldsValid = (
          expectedTombstoneBody !== null &&
          tCap.purged === true &&
          tCap.original_node_hash === n.node_hash &&
          tCap.dag_node_hash === n.node_hash &&
          tCap.stream_id === streamId &&
          n.stream_id === streamId &&
          tCap.seq === expectedSeq &&
          n.seq === expectedSeq &&
          (tCap.parent_hash ?? null) === expectedParentHash &&
          (n.parent_hash ?? null) === expectedParentHash &&
          Number.isFinite(Date.parse(tCap.purged_at)) &&
          tCap.retention_policy_version.length > 0 &&
          tCap.reason.length > 0 &&
          n.schema_order_sha256 === tCap.schema_order_sha256 &&
          n.schema_set_sha256 === tCap.schema_set_sha256 &&
          (n.jumbf_sha256 === undefined || n.jumbf_sha256 === tombRes.jumbfSha256) &&
          (n.signer_kid === undefined || n.signer_kid === tCap.signer_kid) &&
          n.nodeBody &&
          typeof n.nodeBody === "object" &&
          n.nodeBody.capsule_kind === "sacp.tombstone.v1" &&
          n.nodeBody.purged === true &&
          n.nodeBody.original_node_hash === n.node_hash &&
          n.nodeBody.stream_id === streamId &&
          n.nodeBody.seq === expectedSeq &&
          (n.nodeBody.parent_hash ?? null) === expectedParentHash &&
          n.nodeBody.schema_order_sha256 === tCap.schema_order_sha256 &&
          n.nodeBody.schema_set_sha256 === tCap.schema_set_sha256 &&
          n.nodeBody.purged_at === tCap.purged_at &&
          n.nodeBody.retention_policy_version === tCap.retention_policy_version &&
          n.nodeBody.reason === tCap.reason &&
          cborSha256Hex(n.nodeBody) === cborSha256Hex(expectedTombstoneBody)
        );
        if (!tombstoneFieldsValid) {
          return { valid: false, reason: "unsigned_or_invalid_tombstone", checkedNodes: i };
        }
        if (seenHashes.has(tCap.original_node_hash)) {
          return { valid: false, reason: `replay_duplicate_node_at_seq_${expectedSeq}`, checkedNodes: i };
        }
        seenHashes.add(tCap.original_node_hash);

        if (tCap.schema_set_sha256 && baselineSchemaSetSha256 === null) {
          baselineSchemaSetSha256 = tCap.schema_set_sha256;
        }
        if (expectedSchemaOrderSha256 && tCap.schema_order_sha256 && tCap.schema_order_sha256 !== expectedSchemaOrderSha256) {
          const sameSet = Boolean(tCap.schema_set_sha256 && baselineSchemaSetSha256 === tCap.schema_set_sha256);
          return {
            valid: false,
            reason: sameSet
              ? `schema_order_mutation_detected_at_seq_${expectedSeq}`
              : `unauthorized_schema_change_at_seq_${expectedSeq}`,
            checkedNodes: i
          };
        }

        tombstonedCount++;
        prevHash = tCap.original_node_hash;
        continue;
      }

      // Branch B: Active node - authenticate JUMBF signature + trust FIRST, then cross-check all fields
      if (!(n.jumbfBytes instanceof Uint8Array) || n.jumbfBytes.byteLength === 0) {
        return { valid: false, reason: `missing_jumbf_bytes_at_seq_${expectedSeq}`, checkedNodes: i };
      }

      const jumbfRes = verifySacpJumbf(n.jumbfBytes, {
        trustBundle,
        requestedUse: "ai_inference",
        evaluationTimeIso
      });
      if (!jumbfRes.valid) {
        return {
          valid: false,
          reason: `jumbf_verification_failed_at_seq_${expectedSeq}:${jumbfRes.reason}`,
          decision: jumbfRes.decision,
          checkedNodes: i
        };
      }

      const cap = jumbfRes.capsule;
      if (cap.capsule_kind === "sacp.tombstone.v1" || cap.purged === true) {
        return { valid: false, reason: `tombstone_capsule_in_unpurged_slot_at_seq_${expectedSeq}`, checkedNodes: i };
      }

      const signedNodeBody = extractSignedTransitionBodyFromCapsule(cap);
      const recomputedSignedHash = cborSha256Hex(signedNodeBody);
      if (recomputedSignedHash !== cap.dag_node_hash) {
        return { valid: false, reason: `signed_capsule_body_hash_mismatch_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (n.node_hash !== cap.dag_node_hash) {
        return { valid: false, reason: `jumbf_dag_hash_mismatch_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (!n.nodeBody || typeof n.nodeBody !== "object" || cborSha256Hex(n.nodeBody) !== cap.dag_node_hash) {
        return { valid: false, reason: `node_body_tamper_at_seq_${expectedSeq}`, checkedNodes: i };
      }

      if (cap.stream_id !== streamId || n.stream_id !== streamId) {
        return { valid: false, reason: `cross_stream_splice_detected_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (cap.seq !== expectedSeq || n.seq !== expectedSeq) {
        return { valid: false, reason: `non_monotonic_or_reordered_seq_at_${i}`, checkedNodes: i };
      }
      if ((cap.parent_hash ?? null) !== expectedParentHash || (n.parent_hash ?? null) !== expectedParentHash) {
        return { valid: false, reason: `broken_parent_link_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (n.schema_order_sha256 !== cap.schema_order_sha256) {
        return { valid: false, reason: `tampered_schema_order_column_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (n.schema_set_sha256 !== undefined && n.schema_set_sha256 !== cap.schema_set_sha256) {
        return { valid: false, reason: `tampered_schema_set_column_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (n.signer_kid !== undefined && n.signer_kid !== cap.signer_kid) {
        return { valid: false, reason: `tampered_signer_column_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (n.jumbf_sha256 !== undefined && n.jumbf_sha256 !== jumbfRes.jumbfSha256) {
        return { valid: false, reason: `tampered_jumbf_sha256_column_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (n.runtime_model_id !== undefined && n.runtime_model_id !== cap.runtime_model_id) {
        return { valid: false, reason: `tampered_runtime_model_column_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (n.policy_bundle_hash !== undefined && n.policy_bundle_hash !== cap.policy_bundle_hash) {
        return { valid: false, reason: `tampered_policy_bundle_column_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (n.prompt_sha256 !== undefined && n.prompt_sha256 !== cap.prompt_sha256) {
        return { valid: false, reason: `tampered_prompt_sha256_column_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (n.tool_io_sha256 !== undefined && n.tool_io_sha256 !== cap.tool_io_sha256) {
        return { valid: false, reason: `tampered_tool_io_sha256_column_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (n.output_sha256 !== undefined && n.output_sha256 !== cap.output_sha256) {
        return { valid: false, reason: `tampered_output_sha256_column_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (n.created_at !== undefined && n.created_at !== cap.timestamp_iso) {
        return { valid: false, reason: `tampered_created_at_column_at_seq_${expectedSeq}`, checkedNodes: i };
      }

      if (seenHashes.has(cap.dag_node_hash)) {
        return { valid: false, reason: `replay_duplicate_node_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      if (seenNonces.has(cap.nonce) || (n.nonce !== undefined && n.nonce !== cap.nonce)) {
        return { valid: false, reason: `replay_or_tampered_nonce_at_seq_${expectedSeq}`, checkedNodes: i };
      }
      seenHashes.add(cap.dag_node_hash);
      seenNonces.add(cap.nonce);

      if (baselineSchemaSetSha256 === null) {
        baselineSchemaSetSha256 = cap.schema_set_sha256;
      }

      if (expectedSchemaOrderSha256 && cap.schema_order_sha256 !== expectedSchemaOrderSha256) {
        const sameUnorderedSet = Boolean(
          cap.schema_set_sha256 && baselineSchemaSetSha256 === cap.schema_set_sha256
        );
        return {
          valid: false,
          reason: sameUnorderedSet
            ? `schema_order_mutation_detected_at_seq_${expectedSeq}`
            : `unauthorized_schema_change_at_seq_${expectedSeq}`,
          checkedNodes: i
        };
      }

      prevHash = cap.dag_node_hash;
    }

    if (!overrideNodes) {
      const headMatches = storedStream.headHash === null
        ? nodes.length === 0
        : (prevHash === storedStream.headHash && nodes.length === storedStream.seq);
      if (!headMatches) {
        return {
          valid: false,
          reason: "sqlite_stream_head_table_mismatch",
          expectedHeadHash: storedStream.headHash,
          actualHeadHash: prevHash,
          expectedSeq: storedStream.seq,
          actualSeq: nodes.length,
          checkedNodes: nodes.length
        };
      }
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
      reason: tombstonedCount > 0 ? "causal_lineage_verified_with_signed_tombstones" : "causal_lineage_verified",
      tombstonedCount,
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
