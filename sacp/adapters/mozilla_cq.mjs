// SPDX-License-Identifier: Apache-2.0
// `cq`-Inspired Local Knowledge-Commons Prototype Adapter over SACP (`P1-R6`)
// Seals `propose`, `endorse` (`confirm`), `flag`, and proposer/moderator-scoped `revoke` transitions
// into signed SACP JUMBF capsules. Rehydrates state strictly from signature-verified JUMBF CBOR
// capsules (rejecting unsigned SQLite `node_json` edits) and requires a pinned `trustBundle` on `query()`.
// Note: Standalone local prototype inspired by Mozilla.ai `cq` workflows, not an upstream `cq` CLI client.

import { verify } from "node:crypto";
import { cborSha256Hex, encodeCanonicalCbor } from "../cbor.mjs";
import { extractSignedTransitionBodyFromCapsule } from "../cas_dag.mjs";
import {
  COSE_ALG_EDDSA,
  decodeDidKeyEd25519,
  importEd25519PublicKeyFromX,
  parseSacpJumbf,
  SACP_JUMBF_UUID_HEX,
  SACP_PROTOCOL_ID,
  sha256Hex,
  verifySacpJumbf
} from "../jumbf.mjs";

const textDecoder = new TextDecoder("utf-8", { fatal: true });

function verifySelfConsistentJumbfAndRow(node, expectedStreamId, expectedSeq, expectedParentHash) {
  if (!node || !(node.jumbfBytes instanceof Uint8Array) || node.jumbfBytes.byteLength === 0) {
    return { ok: false, reason: "missing_jumbf_bytes" };
  }
  let parsed;
  try {
    parsed = parseSacpJumbf(node.jumbfBytes);
  } catch (err) {
    return { ok: false, reason: `jumbf_parse_failed:${err.message}` };
  }
  if (parsed.jumd.uuidHex !== SACP_JUMBF_UUID_HEX || parsed.capsule?.protocol !== SACP_PROTOCOL_ID) {
    return { ok: false, reason: "invalid_jumbf_protocol_or_uuid" };
  }
  const alg = parsed.cose.protectedHeader instanceof Map ? parsed.cose.protectedHeader.get(1) : null;
  const kidBytes = parsed.cose.protectedHeader instanceof Map ? parsed.cose.protectedHeader.get(4) : null;
  if (alg !== COSE_ALG_EDDSA || !(kidBytes instanceof Uint8Array) || kidBytes.length === 0) {
    return { ok: false, reason: "invalid_cose_protected_headers" };
  }
  let coseKid;
  try {
    coseKid = textDecoder.decode(kidBytes);
  } catch {
    return { ok: false, reason: "invalid_cose_kid_utf8" };
  }
  if (coseKid !== parsed.capsule.signer_kid) {
    return { ok: false, reason: "cose_kid_mismatch" };
  }
  let didDecoded;
  try {
    didDecoded = decodeDidKeyEd25519(coseKid);
  } catch (err) {
    return { ok: false, reason: `invalid_did_key:${err.message}` };
  }
  if (didDecoded.publicKeyX !== parsed.capsule.signer_pub_x) {
    return { ok: false, reason: "did_key_pubkey_mismatch" };
  }
  const sigStruct = encodeCanonicalCbor([
    "Signature1",
    parsed.cose.protectedBytes,
    parsed.jumdPayload,
    parsed.cborPayload
  ]);
  let sigOk = false;
  try {
    const pubKey = importEd25519PublicKeyFromX(didDecoded.publicKeyX);
    sigOk = verify(null, Buffer.from(sigStruct), pubKey, Buffer.from(parsed.cose.signatureBytes));
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    return { ok: false, reason: "ed25519_signature_invalid" };
  }

  const cap = parsed.capsule;
  const signedBody = extractSignedTransitionBodyFromCapsule(cap);
  const recomputedHash = cborSha256Hex(signedBody);
  if (recomputedHash !== cap.dag_node_hash || node.node_hash !== cap.dag_node_hash) {
    return { ok: false, reason: "dag_node_hash_mismatch" };
  }
  // Critical P1-R6 check: verify SQLite `node_json` (`node.nodeBody`) matches signed JUMBF CBOR!
  if (!node.nodeBody || typeof node.nodeBody !== "object" || cborSha256Hex(node.nodeBody) !== cap.dag_node_hash) {
    return { ok: false, reason: "sqlite_node_json_tampered_against_signed_jumbf" };
  }
  if (
    cap.stream_id !== expectedStreamId ||
    node.stream_id !== expectedStreamId ||
    cap.seq !== expectedSeq ||
    node.seq !== expectedSeq ||
    (cap.parent_hash ?? null) !== expectedParentHash ||
    (node.parent_hash ?? null) !== expectedParentHash
  ) {
    return { ok: false, reason: "sqlite_lineage_columns_tampered" };
  }
  return { ok: true, capsule: cap, signerKid: coseKid, jumbfSha256: parsed.jumbfSha256 };
}

export class MozillaCqKnowledgeCommons {
  constructor({
    dag,
    streamId = "mozilla-cq-commons",
    policyBundleHash = "cq-policy-v1",
    moderatorDids = [],
    strictRehydrate = false
  }) {
    if (!dag) throw new Error("MozillaCqKnowledgeCommons requires a SacpCasDag instance");
    this.dag = dag;
    this.streamId = streamId;
    this.policyBundleHash = policyBundleHash;
    this.moderatorDids = new Set(moderatorDids);
    this.claims = new Map();
    this.tamperedNodes = [];
    this.tombstonedNodes = [];
    this.tamperedClaimIds = new Set();
    this._rehydrateFromDag(strictRehydrate);
  }

  _verifyAgentIdentity(agentSigner) {
    if (!agentSigner || !agentSigner.keyId || !agentSigner.publicKeyX) {
      throw new Error("Valid W3C did:key Ed25519 agentSigner required");
    }
    const decoded = decodeDidKeyEd25519(agentSigner.keyId);
    if (decoded.publicKeyX !== agentSigner.publicKeyX) {
      throw new Error("agentSigner did:key does not match publicKeyX");
    }
  }

  _rehydrateFromDag(strictRehydrate = false) {
    const nodes = this.dag.getStreamNodes(this.streamId);
    let prevHash = null;

    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      const expectedSeq = i + 1;

      if (Boolean(n.purged)) {
        // Record any tombstoned node on a `mozilla_cq` stream: redacting any node (e.g. a revoke or flag)
        // removes full-history claim auditability and must cause `query()` to fail closed rather than resurrect!
        this.tombstonedNodes.push({ seq: expectedSeq, nodeHash: n.node_hash });
        try {
          const parsedTomb = parseSacpJumbf(n.jumbfBytes);
          if (
            parsedTomb.capsule?.capsule_kind === "sacp.tombstone.v1" &&
            parsedTomb.capsule.original_node_hash === n.node_hash &&
            parsedTomb.capsule.seq === expectedSeq &&
            (parsedTomb.capsule.parent_hash ?? null) === prevHash
          ) {
            prevHash = n.node_hash;
            continue;
          }
        } catch {
          // fall through to tamper handling
        }
        this.tamperedNodes.push({ seq: expectedSeq, nodeHash: n.node_hash, reason: "unsigned_or_invalid_tombstone" });
        if (strictRehydrate) {
          throw new Error(`Tampered tombstone in '${this.streamId}' at seq ${expectedSeq}`);
        }
        break;
      }

      const verified = verifySelfConsistentJumbfAndRow(n, this.streamId, expectedSeq, prevHash);
      if (!verified.ok) {
        const maybeClaimId = n.nodeBody?.payload?.claim_id;
        if (maybeClaimId) {
          this.tamperedClaimIds.add(maybeClaimId);
          this.claims.delete(maybeClaimId);
        }
        this.tamperedNodes.push({ seq: expectedSeq, nodeHash: n.node_hash, reason: verified.reason });
        if (strictRehydrate) {
          throw new Error(`Tampered cq node in '${this.streamId}' at seq ${expectedSeq}: ${verified.reason}`);
        }
        // Halt rehydrating subsequent chain nodes once causal or payload integrity is broken
        break;
      }

      prevHash = verified.capsule.dag_node_hash;
      // Populate exclusively from the verified JUMBF CBOR capsule (`verified.capsule.payload`), NEVER unsigned `n.nodeBody`!
      const p = verified.capsule.payload;
      if (!p || p.adapter !== "mozilla.ai/cq.v1") continue;
      const op = p.cq_operation;
      const claimId = p.claim_id;
      if (!claimId || this.tamperedClaimIds.has(claimId)) continue;

      const signerKid = verified.signerKid;
      const historyEntry = {
        op,
        claimId,
        signerKid,
        nodeHash: verified.capsule.dag_node_hash,
        jumbfSha256: verified.jumbfSha256,
        jumbfBytes: n.jumbfBytes
      };

      if (op === "propose") {
        if (p.proposer_kid && p.proposer_kid !== signerKid) {
          this.tamperedClaimIds.add(claimId);
          continue;
        }
        this.claims.set(claimId, {
          claimId,
          topic: String(p.topic || ""),
          statement: String(p.statement || ""),
          evidenceRefs: Array.isArray(p.evidence_refs) ? [...p.evidence_refs] : [],
          domainTags: Array.isArray(p.domain_tags) ? [...p.domain_tags] : [],
          proposerKid: signerKid,
          status: "PROPOSED",
          endorsements: [],
          flags: [],
          revocation: null,
          capsuleHistory: [historyEntry]
        });
      } else {
        const rec = this.claims.get(claimId);
        if (!rec) continue;
        if (op === "endorse" && rec.status !== "REVOKED") {
          if (p.endorser_kid && p.endorser_kid !== signerKid) {
            this.tamperedClaimIds.add(claimId);
            this.claims.delete(claimId);
            continue;
          }
          rec.endorsements.push({
            endorserKid: signerKid,
            rationale: String(p.rationale || ""),
            nodeHash: verified.capsule.dag_node_hash
          });
          if (rec.status === "PROPOSED") rec.status = "ENDORSED";
          rec.capsuleHistory.push(historyEntry);
        } else if (op === "flag" && rec.status !== "REVOKED") {
          if (p.flagger_kid && p.flagger_kid !== signerKid) {
            this.tamperedClaimIds.add(claimId);
            this.claims.delete(claimId);
            continue;
          }
          rec.flags.push({
            flaggerKid: signerKid,
            reason: String(p.flag_reason || ""),
            nodeHash: verified.capsule.dag_node_hash
          });
          rec.status = "FLAGGED";
          rec.capsuleHistory.push(historyEntry);
        } else if (op === "revoke") {
          if (p.revoker_kid && p.revoker_kid !== signerKid) {
            this.tamperedClaimIds.add(claimId);
            this.claims.delete(claimId);
            continue;
          }
          if (signerKid === rec.proposerKid || this.moderatorDids.has(signerKid)) {
            rec.status = "REVOKED";
            rec.revocation = {
              revokerKid: signerKid,
              reason: String(p.revocation_reason || ""),
              nodeHash: verified.capsule.dag_node_hash
            };
            rec.capsuleHistory.push(historyEntry);
          }
        }
      }
    }
  }

  _commitOp({ op, claimId, agentSigner, runtimeModelId, payload }) {
    this._verifyAgentIdentity(agentSigner);
    const head = this.dag.getStreamHead(this.streamId).headHash;
    return this.dag.appendTransition({
      streamId: this.streamId,
      expectedHead: head,
      runtimeModelId: runtimeModelId || "cq-local-prototype/v1",
      policyBundleHash: this.policyBundleHash,
      promptText: `cq:${op}:${claimId}`,
      toolIo: { cq_op: op, claim_id: claimId },
      outputText: JSON.stringify(payload),
      extraPayload: {
        adapter: "mozilla.ai/cq.v1",
        cq_operation: op,
        claim_id: claimId,
        ...payload
      },
      signer: agentSigner
    });
  }

  propose({ topic, statement, evidenceRefs = [], domainTags = [], agentSigner, runtimeModelId }) {
    this._verifyAgentIdentity(agentSigner);
    const claimId = `cq-${sha256Hex(`${topic}:${statement}:${agentSigner.keyId}`).slice(0, 16)}`;
    if (this.claims.has(claimId)) {
      throw new Error(`Knowledge claim '${claimId}' already exists`);
    }
    const payload = {
      topic,
      statement,
      evidence_refs: evidenceRefs,
      domain_tags: domainTags,
      proposer_kid: agentSigner.keyId,
      status: "PROPOSED"
    };
    const tx = this._commitOp({ op: "propose", claimId, agentSigner, runtimeModelId, payload });
    const record = {
      claimId,
      topic,
      statement,
      evidenceRefs,
      domainTags,
      proposerKid: agentSigner.keyId,
      status: "PROPOSED",
      endorsements: [],
      flags: [],
      revocation: null,
      capsuleHistory: [{
        op: "propose",
        claimId,
        signerKid: agentSigner.keyId,
        nodeHash: tx.nodeHash,
        jumbfSha256: tx.jumbfSha256,
        jumbfBytes: tx.jumbfBytes
      }]
    };
    this.claims.set(claimId, record);
    return { claimId, status: record.status, capsuleTx: tx };
  }

  endorse({ claimId, rationale, verificationDigest, agentSigner, runtimeModelId }) {
    this._verifyAgentIdentity(agentSigner);
    const rec = this.claims.get(claimId);
    if (!rec) throw new Error(`Unknown cq claimId '${claimId}'`);
    if (rec.status === "REVOKED") throw new Error(`Cannot endorse revoked claim '${claimId}'`);

    const payload = {
      rationale,
      verification_digest: verificationDigest || sha256Hex(rationale),
      endorser_kid: agentSigner.keyId,
      status: "ENDORSED"
    };
    const tx = this._commitOp({ op: "endorse", claimId, agentSigner, runtimeModelId, payload });
    rec.endorsements.push({
      endorserKid: agentSigner.keyId,
      rationale,
      nodeHash: tx.nodeHash
    });
    if (rec.status === "PROPOSED") {
      rec.status = "ENDORSED";
    }
    rec.capsuleHistory.push({
      op: "endorse",
      claimId,
      signerKid: agentSigner.keyId,
      nodeHash: tx.nodeHash,
      jumbfSha256: tx.jumbfSha256,
      jumbfBytes: tx.jumbfBytes
    });
    return { claimId, status: rec.status, endorsementCount: rec.endorsements.length, capsuleTx: tx };
  }

  confirm(args) {
    return this.endorse(args);
  }

  flag({ claimId, reason, contradictionEvidence, agentSigner, runtimeModelId }) {
    this._verifyAgentIdentity(agentSigner);
    const rec = this.claims.get(claimId);
    if (!rec) throw new Error(`Unknown cq claimId '${claimId}'`);
    if (rec.status === "REVOKED") throw new Error(`Claim '${claimId}' is already revoked`);

    const payload = {
      flag_reason: reason,
      contradiction_evidence: contradictionEvidence || null,
      flagger_kid: agentSigner.keyId,
      status: "FLAGGED"
    };
    const tx = this._commitOp({ op: "flag", claimId, agentSigner, runtimeModelId, payload });
    rec.flags.push({
      flaggerKid: agentSigner.keyId,
      reason,
      nodeHash: tx.nodeHash
    });
    rec.status = "FLAGGED";
    rec.capsuleHistory.push({
      op: "flag",
      claimId,
      signerKid: agentSigner.keyId,
      nodeHash: tx.nodeHash,
      jumbfSha256: tx.jumbfSha256,
      jumbfBytes: tx.jumbfBytes
    });
    return { claimId, status: rec.status, flagCount: rec.flags.length, capsuleTx: tx };
  }

  revoke({ claimId, reason, agentSigner, runtimeModelId }) {
    this._verifyAgentIdentity(agentSigner);
    const rec = this.claims.get(claimId);
    if (!rec) throw new Error(`Unknown cq claimId '${claimId}'`);

    // Only original proposer `did:key` or an explicitly configured moderator `did:key` may revoke!
    if (agentSigner.keyId !== rec.proposerKid && !this.moderatorDids.has(agentSigner.keyId)) {
      const err = new Error(`403 UNAUTHORIZED_CQ_REVOKE: '${agentSigner.keyId}' is neither proposer '${rec.proposerKid}' nor moderator`);
      err.status = 403;
      err.code = "UNAUTHORIZED_CQ_REVOKE";
      throw err;
    }

    const payload = {
      revocation_reason: reason,
      revoker_kid: agentSigner.keyId,
      status: "REVOKED"
    };
    const tx = this._commitOp({ op: "revoke", claimId, agentSigner, runtimeModelId, payload });
    rec.status = "REVOKED";
    rec.revocation = {
      revokerKid: agentSigner.keyId,
      reason,
      nodeHash: tx.nodeHash
    };
    rec.capsuleHistory.push({
      op: "revoke",
      claimId,
      signerKid: agentSigner.keyId,
      nodeHash: tx.nodeHash,
      jumbfSha256: tx.jumbfSha256,
      jumbfBytes: tx.jumbfBytes
    });
    return { claimId, status: rec.status, capsuleTx: tx };
  }

  /**
   * Queries verified knowledge claims. Fails closed (`UNTRUSTED`) if `trustBundle` is missing,
   * verifies full stream lineage and every JUMBF capsule in a claim's history against `trustBundle`,
   * and derives returned `topic`, `statement`, `status`, and counts directly from verified JUMBF payloads.
   */
  query({
    topic = null,
    search = "",
    tag = null,
    includeFlaggedOrRevoked = false,
    trustBundle = null,
    evaluationTimeIso = new Date().toISOString()
  } = {}) {
    if (!trustBundle || typeof trustBundle !== "object" || !Array.isArray(trustBundle.trustedSigners)) {
      return {
        valid: false,
        decision: "UNTRUSTED",
        reason: "unanchored_missing_trust_bundle",
        streamHeadHash: this.dag.getStreamHead(this.streamId).headHash,
        count: 0,
        results: []
      };
    }

    if (this.tamperedNodes.length > 0) {
      // Also verify current SQLite stream lineage so any post-load SQLite tampering is caught
      return {
        valid: false,
        decision: "DENY",
        reason: "tampered_cq_dag_lineage_detected",
        streamHeadHash: this.dag.getStreamHead(this.streamId).headHash,
        count: 0,
        results: []
      };
    }

    const hasRows = this.dag.getStreamNodes(this.streamId).length > 0;
    const lineageCheck = this.dag.verifyStreamLineage(this.streamId, {
      trustBundle,
      evaluationTimeIso
    });
    if (hasRows && (!lineageCheck.valid || lineageCheck.tombstonedCount > 0 || this.tombstonedNodes.length > 0)) {
      return {
        valid: false,
        decision: "DENY",
        reason: !lineageCheck.valid
          ? `cq_stream_lineage_invalid:${lineageCheck.reason}`
          : "cq_stream_redacted_by_tombstone",
        streamHeadHash: this.dag.getStreamHead(this.streamId).headHash,
        count: 0,
        results: []
      };
    }

    const q = search.trim().toLowerCase();
    const topicFilter = topic !== null && topic !== undefined ? String(topic).trim().toLowerCase() : null;
    const out = [];

    for (const rec of this.claims.values()) {
      if (this.tamperedClaimIds.has(rec.claimId) || rec.capsuleHistory.length === 0) {
        continue;
      }

      // Reconstruct authoritative state directly from verified JUMBF capsules on every query
      let allHistoryValid = true;
      let verifiedTopic = null;
      let verifiedStatement = null;
      let verifiedProposerKid = null;
      let verifiedTags = [];
      let verifiedStatus = "PROPOSED";
      let verifiedEndorsementCount = 0;
      let verifiedFlagCount = 0;

      for (let i = 0; i < rec.capsuleHistory.length; i++) {
        const h = rec.capsuleHistory[i];
        const v = verifySacpJumbf(h.jumbfBytes, {
          trustBundle,
          requestedUse: "ai_inference",
          evaluationTimeIso
        });
        if (!v.valid) {
          allHistoryValid = false;
          break;
        }
        const liveRow = this.dag.getNode(h.nodeHash);
        if (
          !liveRow ||
          Boolean(liveRow.purged) ||
          liveRow.node_hash !== v.capsule.dag_node_hash ||
          cborSha256Hex(liveRow.nodeBody) !== v.capsule.dag_node_hash
        ) {
          allHistoryValid = false;
          break;
        }

        const p = v.capsule.payload;
        if (!p || p.adapter !== "mozilla.ai/cq.v1" || p.claim_id !== rec.claimId || p.cq_operation !== h.op) {
          allHistoryValid = false;
          break;
        }

        if (i === 0) {
          if (p.cq_operation !== "propose") {
            allHistoryValid = false;
            break;
          }
          verifiedTopic = String(p.topic || "");
          verifiedStatement = String(p.statement || "");
          verifiedProposerKid = v.signerKid;
          verifiedTags = Array.isArray(p.domain_tags) ? p.domain_tags : [];
          if (verifiedTopic !== rec.topic || verifiedStatement !== rec.statement || verifiedProposerKid !== rec.proposerKid) {
            allHistoryValid = false;
            break;
          }
        } else if (p.cq_operation === "endorse") {
          if (verifiedStatus === "REVOKED") {
            allHistoryValid = false;
            break;
          }
          verifiedEndorsementCount++;
          if (verifiedStatus === "PROPOSED") verifiedStatus = "ENDORSED";
        } else if (p.cq_operation === "flag") {
          if (verifiedStatus === "REVOKED") {
            allHistoryValid = false;
            break;
          }
          verifiedFlagCount++;
          verifiedStatus = "FLAGGED";
        } else if (p.cq_operation === "revoke") {
          if (v.signerKid !== verifiedProposerKid && !this.moderatorDids.has(v.signerKid)) {
            allHistoryValid = false;
            break;
          }
          verifiedStatus = "REVOKED";
        } else {
          allHistoryValid = false;
          break;
        }
      }

      if (!allHistoryValid) continue;

      if (!includeFlaggedOrRevoked && (verifiedStatus === "FLAGGED" || verifiedStatus === "REVOKED")) {
        continue;
      }
      if (topicFilter && verifiedTopic.toLowerCase() !== topicFilter) {
        continue;
      }
      if (tag && !verifiedTags.includes(tag)) {
        continue;
      }
      if (q && !verifiedTopic.toLowerCase().includes(q) && !verifiedStatement.toLowerCase().includes(q)) {
        continue;
      }

      const latestCapsule = rec.capsuleHistory[rec.capsuleHistory.length - 1];
      out.push({
        claimId: rec.claimId,
        topic: verifiedTopic,
        statement: verifiedStatement,
        status: verifiedStatus,
        proposerKid: verifiedProposerKid,
        endorsementCount: verifiedEndorsementCount,
        flagCount: verifiedFlagCount,
        verifiedHistoryLength: rec.capsuleHistory.length,
        latestNodeHash: latestCapsule.nodeHash,
        latestJumbfSha256: latestCapsule.jumbfSha256
      });
    }

    return {
      valid: true,
      decision: "ALLOW",
      streamHeadHash: this.dag.getStreamHead(this.streamId).headHash,
      count: out.length,
      results: out
    };
  }
}
