// SPDX-License-Identifier: Apache-2.0
// Mozilla.ai `cq` Shared-Agent-Knowledge Adapter over SACP
// Seals `propose`, `query`, `endorse`, `flag`, and `revoke` epistemic transitions into signed JUMBF capsules.
// Rehydrates state from SQLite on startup, enforces proposer/moderator authorization on `revoke()`,
// and verifies full capsule lineage on `query()`.

import { decodeDidKeyEd25519, sha256Hex, verifySacpJumbf } from "../jumbf.mjs";

export class MozillaCqKnowledgeCommons {
  constructor({
    dag,
    streamId = "mozilla-cq-commons",
    policyBundleHash = "cq-policy-v1",
    moderatorDids = []
  }) {
    if (!dag) throw new Error("MozillaCqKnowledgeCommons requires a SacpCasDag instance");
    this.dag = dag;
    this.streamId = streamId;
    this.policyBundleHash = policyBundleHash;
    this.moderatorDids = new Set(moderatorDids);
    this.claims = new Map();
    this._rehydrateFromDag();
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

  _rehydrateFromDag() {
    const nodes = this.dag.getStreamNodes(this.streamId);
    for (const n of nodes) {
      if (n.purged === 1) continue;
      const p = n.nodeBody?.payload;
      if (!p || p.adapter !== "mozilla.ai/cq.v1") continue;
      const op = p.cq_operation;
      const claimId = p.claim_id;
      const historyEntry = {
        op,
        nodeHash: n.node_hash,
        jumbfSha256: n.jumbf_sha256,
        jumbfBytes: n.jumbfBytes
      };

      if (op === "propose") {
        this.claims.set(claimId, {
          claimId,
          topic: p.topic,
          statement: p.statement,
          evidenceRefs: p.evidence_refs || [],
          domainTags: p.domain_tags || [],
          proposerKid: p.proposer_kid || n.signer_kid,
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
          rec.endorsements.push({
            endorserKid: p.endorser_kid || n.signer_kid,
            rationale: p.rationale,
            nodeHash: n.node_hash
          });
          if (rec.status === "PROPOSED") rec.status = "ENDORSED";
          rec.capsuleHistory.push(historyEntry);
        } else if (op === "flag" && rec.status !== "REVOKED") {
          rec.flags.push({
            flaggerKid: p.flagger_kid || n.signer_kid,
            reason: p.flag_reason,
            nodeHash: n.node_hash
          });
          rec.status = "FLAGGED";
          rec.capsuleHistory.push(historyEntry);
        } else if (op === "revoke") {
          const actor = p.revoker_kid || n.signer_kid;
          if (actor === rec.proposerKid || this.moderatorDids.has(actor)) {
            rec.status = "REVOKED";
            rec.revocation = {
              revokerKid: actor,
              reason: p.revocation_reason,
              nodeHash: n.node_hash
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
      runtimeModelId: runtimeModelId || "mozilla-cq-agent/local-v1",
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
      capsuleHistory: [{ op: "propose", nodeHash: tx.nodeHash, jumbfSha256: tx.jumbfSha256, jumbfBytes: tx.jumbfBytes }]
    };
    this.claims.set(claimId, record);
    return { claimId, status: record.status, capsuleTx: tx };
  }

  endorse({ claimId, rationale, verificationDigest, agentSigner, runtimeModelId }) {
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
    rec.capsuleHistory.push({ op: "endorse", nodeHash: tx.nodeHash, jumbfSha256: tx.jumbfSha256, jumbfBytes: tx.jumbfBytes });
    return { claimId, status: rec.status, endorsementCount: rec.endorsements.length, capsuleTx: tx };
  }

  flag({ claimId, reason, contradictionEvidence, agentSigner, runtimeModelId }) {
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
    rec.capsuleHistory.push({ op: "flag", nodeHash: tx.nodeHash, jumbfSha256: tx.jumbfSha256, jumbfBytes: tx.jumbfBytes });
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
    rec.capsuleHistory.push({ op: "revoke", nodeHash: tx.nodeHash, jumbfSha256: tx.jumbfSha256, jumbfBytes: tx.jumbfBytes });
    return { claimId, status: rec.status, capsuleTx: tx };
  }

  query({ search = "", tag = null, includeFlaggedOrRevoked = false, trustBundle = null, evaluationTimeIso = new Date().toISOString() } = {}) {
    const q = search.trim().toLowerCase();
    const out = [];

    for (const rec of this.claims.values()) {
      if (!includeFlaggedOrRevoked && (rec.status === "FLAGGED" || rec.status === "REVOKED")) {
        continue;
      }
      if (tag && !rec.domainTags.includes(tag)) {
        continue;
      }
      if (q && !rec.topic.toLowerCase().includes(q) && !rec.statement.toLowerCase().includes(q)) {
        continue;
      }

      // Verify FULL claim history when trustBundle is supplied (preventing unverified genesis/endorsement tampering)
      if (trustBundle) {
        let allHistoryValid = rec.capsuleHistory.length > 0;
        for (const h of rec.capsuleHistory) {
          const v = verifySacpJumbf(h.jumbfBytes, {
            trustBundle,
            requestedUse: "ai_inference",
            evaluationTimeIso
          });
          if (!v.valid) {
            allHistoryValid = false;
            break;
          }
        }
        if (!allHistoryValid) continue;
      }

      const latestCapsule = rec.capsuleHistory[rec.capsuleHistory.length - 1];
      out.push({
        claimId: rec.claimId,
        topic: rec.topic,
        statement: rec.statement,
        status: rec.status,
        proposerKid: rec.proposerKid,
        endorsementCount: rec.endorsements.length,
        flagCount: rec.flags.length,
        verifiedHistoryLength: rec.capsuleHistory.length,
        latestNodeHash: latestCapsule.nodeHash,
        latestJumbfSha256: latestCapsule.jumbfSha256
      });
    }

    return {
      streamHeadHash: this.dag.getStreamHead(this.streamId).headHash,
      count: out.length,
      results: out
    };
  }
}
