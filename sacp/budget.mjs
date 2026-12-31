// SPDX-License-Identifier: Apache-2.0
// Pure policy shared by Node and the standalone browser (verifier/sync.mjs).
export const MAX_UINT256 = (1n << 256n) - 1n;

export const SUPPORTED_SPEND_ASSETS = Object.freeze({
  attoFIL: Object.freeze({ asset: "attoFIL", kind: "native", chainId: 314, decimals: 18 }),
  USDFC: Object.freeze({ asset: "USDFC", kind: "erc20", chainId: 314, decimals: 18 })
});

export function hasPathTraversal(uriStr) {
  if (typeof uriStr !== "string" || uriStr.length === 0) return true;
  if (uriStr.includes("..")) return true;
  const decoded = (() => {
    try { return decodeURIComponent(uriStr); } catch { return ".."; }
  })();
  return decoded.includes("..");
}

export function checkResourceScopeMatch(grantedWith, targetWith) {
  if (hasPathTraversal(grantedWith) || hasPathTraversal(targetWith)) {
    return false;
  }
  if (grantedWith === "*") {
    return true;
  }
  if (grantedWith.endsWith("/*")) {
    const base = grantedWith.slice(0, -2);
    return targetWith === base || targetWith === grantedWith || targetWith.startsWith(base + "/");
  }
  return targetWith === grantedWith;
}

export function extractCapabilitySpendPolicy(nb = {}) {
  if (!nb || typeof nb !== "object" || Array.isArray(nb) ||
      (nb.allowedTools !== undefined && (!Array.isArray(nb.allowedTools) ||
        nb.allowedTools.some(t => typeof t !== "string"))) ||
      (nb.spendAsset !== undefined && (typeof nb.spendAsset !== "string" || !Object.hasOwn(SUPPORTED_SPEND_ASSETS, nb.spendAsset)))) {
    return { invalid: true, reason: "invalid_capability_caveat" };
  }
  const hasAttoFil = nb.maxSpendAttoFil !== undefined;
  const hasGeneric = nb.maxSpendAmount !== undefined;
  if (!hasAttoFil && !hasGeneric) {
    return { constrained: false, spendAsset: nb.spendAsset || null, maxAmount: null };
  }
  const spendAsset = nb.spendAsset || "attoFIL";
  if (!Object.hasOwn(SUPPORTED_SPEND_ASSETS, spendAsset)) {
    return { invalid: true, reason: "unsupported_capability_spend_asset" };
  }
  if (hasAttoFil && spendAsset !== "attoFIL") {
    return { invalid: true, reason: "conflicting_attofil_cap_and_spend_asset" };
  }
  let maxAmount;
  try {
    maxAmount = amount(hasGeneric ? nb.maxSpendAmount : nb.maxSpendAttoFil);
    if (hasAttoFil && hasGeneric && amount(nb.maxSpendAttoFil) !== maxAmount) {
      return { invalid: true, reason: "conflicting_capability_caps" };
    }
  } catch {
    return { invalid: true, reason: "invalid_capability_max_spend_integer" };
  }
  return { constrained: true, spendAsset, maxAmount };
}

export function checkCapabilityAttenuation(parentCap, childCap) {
  if (!parentCap || !childCap) {
    return { ok: false, reason: "missing_capability_entry" };
  }
  if (!checkResourceScopeMatch(parentCap.with, childCap.with)) {
    return { ok: false, reason: "resource_scope_or_traversal_escalation" };
  }
  if (parentCap.can !== "*" && childCap.can !== parentCap.can) {
    return { ok: false, reason: "capability_action_escalation" };
  }
  const pNb = parentCap.nb || {};
  const cNb = childCap.nb || {};
  if (Array.isArray(pNb.allowedTools)) {
    if (!Array.isArray(cNb.allowedTools) || cNb.allowedTools.some(t => !pNb.allowedTools.includes(t))) {
      return { ok: false, reason: "unauthorized_tool_escalation_in_delegation" };
    }
  }
  const pSpend = extractCapabilitySpendPolicy(pNb);
  const cSpend = extractCapabilitySpendPolicy(cNb);
  if (pSpend.invalid) return { ok: false, reason: pSpend.reason };
  if (cSpend.invalid) return { ok: false, reason: cSpend.reason };

  if (pSpend.spendAsset && pSpend.spendAsset !== cSpend.spendAsset) {
    return { ok: false, reason: "spend_asset_mismatch_in_delegation" };
  }
  if (pSpend.constrained) {
    if (!cSpend.constrained || cSpend.spendAsset !== pSpend.spendAsset) {
      return { ok: false, reason: "missing_child_spend_cap_attenuation" };
    }
    if (cSpend.maxAmount > pSpend.maxAmount) {
      return { ok: false, reason: "unauthorized_spend_escalation_in_delegation" };
    }
  }
  return { ok: true };
}

function doesCapabilityCoverInvocation(cap, { resource, action, toolName, spendAsset }) {
  if (!cap || !checkResourceScopeMatch(cap.with, resource)) {
    return { match: false, reason: "invocation_outside_granted_resource_or_action" };
  }
  if (cap.can !== "*" && cap.can !== action) {
    return { match: false, reason: "invocation_outside_granted_resource_or_action" };
  }
  const allowedTools = cap.nb?.allowedTools;
  if (Array.isArray(allowedTools) && !allowedTools.includes(toolName)) {
    return { match: false, reason: "unauthorized_tool_invocation" };
  }
  const capSpend = extractCapabilitySpendPolicy(cap.nb || {});
  if (capSpend.invalid) {
    return { match: false, reason: capSpend.reason };
  }
  if (capSpend.spendAsset && capSpend.spendAsset !== spendAsset) {
    return { match: false, reason: "spend_asset_mismatch" };
  }
  return { match: true, capSpend };
}

/**
 * Stateful replay-nonce and capability-path-scoped cumulative budget ledger.
 * Tracks spend per `(tokenDigest, capIndex, spendAsset)` along the authorizing leaf-to-root
 * capability attenuation path so narrower tool-specific capabilities (`nb.allowedTools`) cannot
 * borrow a sibling tool's larger cap, while still enforcing shared parent capability ceilings.
 */
export class SpendLedger {
  constructor(store = {}) {
    this.usedNonces = store.usedNonces ?? new Set();
    this.usedDigests = store.usedDigests ?? new Set();
    this.cumulativeSpend = store.cumulativeSpend ?? new Map();
    this.cumulativeCapSpend = store.cumulativeCapSpend ?? new Map();
    this.entries = store.entries ?? new Map();
    this.heads = store.heads ?? new Map();
    this.observed = store.observed ?? new Map();
    this.frozen = store.frozen ?? new Set();
    this.forks = [];
    this.recordFork = store.recordFork ? f => store.recordFork(f) : f => this.forks.push(f);
  }

  getCumulativeSpend(tokenDigest, spendAsset = "attoFIL") {
    return this.cumulativeSpend.get(`${tokenDigest}:${spendAsset}`) ?? 0n;
  }

  getCumulativeCapabilitySpend(tokenDigest, capIndex, spendAsset = "attoFIL") {
    return this.cumulativeCapSpend.get(`${tokenDigest}:cap:${capIndex}:${spendAsset}`) ?? 0n;
  }

  _checkAndCommitVerifiedInvocation({
    executorDid,
    invocationNonce,
    eip712DigestHex,
    spendAsset,
    spendAmountBig,
    leafNode,
    invocationResource,
    invocationAction,
    invocationToolName,
    head, countersign
  }) {
    if (head) {
      const { cap_scope_id: id, seq, receipt_hash: hash } = head;
      const key = id + ":" + seq;
      const accepted = this.entries.get(key);
      const existing = accepted ?? this.observed.get(key);
      // Even with a missing prefix, two verified heads can prove a fork.
      // A pending proposal to the witness has no such authority.
      if (existing && existing.receipt_hash !== hash) {
        if (!countersign) {
          this.recordFork({ existing, conflicting: head });
          this.frozen.add(id);
        }
        return { ok: false, reason: "budget_chain_fork", existing };
      }
      if (accepted) return { ok: false, reason: "replay_invocation_nonce_detected" };
      if (this.frozen.has(id)) return { ok: false, reason: "budget_scope_frozen" };
      if (!existing && !countersign) this.observed.set(key, structuredClone(head));
      const prior = this.heads.get(id);
      if (seq !== (prior?.seq ?? 0) + 1) {
        return { ok: false, reason: "budget_chain_gap", decision: "UNESTABLISHED" };
      }
      if (head.prev_receipt_hash !== (prior?.receipt_hash ?? null) ||
          head.prev_cum_spend !== (prior?.cumulative_spend ?? "0")) {
        return { ok: false, reason: "budget_predecessor_mismatch" };
      }
    }
    const nonceKey = `${executorDid}:${invocationNonce}`;
    if (!invocationNonce || this.usedNonces.has(nonceKey) || this.usedDigests.has(eip712DigestHex)) {
      return { ok: false, reason: "replay_invocation_nonce_detected" };
    }

    const invSpec = {
      resource: invocationResource,
      action: invocationAction,
      toolName: invocationToolName,
      spendAsset
    };

    const findAuthorizingCapPath = (node, capIdx) => {
      const cap = (node.payload.att || [])[capIdx];
      const cov = doesCapabilityCoverInvocation(cap, invSpec);
      if (!cov.match) {
        return { ok: false, reason: cov.reason };
      }
      const capKey = `${node.prototype_token_digest}:cap:${capIdx}:${spendAsset}`;
      const prevCapSpend = this.cumulativeCapSpend.get(capKey) ?? 0n;
      const nextCapSpend = prevCapSpend + spendAmountBig;
      if (cov.capSpend.constrained && nextCapSpend > cov.capSpend.maxAmount) {
        return {
          ok: false,
          reason: "cumulative_budget_cap_exceeded",
          tokenDigest: node.prototype_token_digest,
          capIndex: capIdx,
          spendAsset,
          attemptedCumulativeSpend: nextCapSpend.toString(),
          maxAllowedSpend: cov.capSpend.maxAmount.toString()
        };
      }

      const selfEntry = {
        tokenDigest: node.prototype_token_digest,
        capIdx,
        capKey,
        nextCapSpend
      };
      const parents = Array.isArray(node.verifiedParents) ? node.verifiedParents : [];
      if (parents.length === 0) {
        return { ok: true, path: [selfEntry] };
      }

      let lastBudgetFail = null;
      for (const parNode of parents) {
        const pAtt = parNode.payload.att || [];
        for (let pIdx = 0; pIdx < pAtt.length; pIdx++) {
          if (!checkCapabilityAttenuation(pAtt[pIdx], cap).ok) continue;
          const sub = findAuthorizingCapPath(parNode, pIdx);
          if (sub.ok) {
            return { ok: true, path: [selfEntry, ...sub.path] };
          }
          if (sub.reason === "cumulative_budget_cap_exceeded") {
            lastBudgetFail = sub;
          }
        }
      }
      return lastBudgetFail || { ok: false, reason: "no_authorizing_parent_capability_path" };
    };

    const leafAtt = leafNode.payload.att || [];
    let chosenPath = null;
    let lastBudgetError = null;
    for (let i = 0; i < leafAtt.length; i++) {
      const cov = doesCapabilityCoverInvocation(leafAtt[i], invSpec);
      if (!cov.match) continue;
      const candidate = findAuthorizingCapPath(leafNode, i);
      if (candidate.ok) {
        chosenPath = candidate.path;
        break;
      }
      if (candidate.reason === "cumulative_budget_cap_exceeded") {
        lastBudgetError = candidate;
      }
    }

    if (!chosenPath) {
      return lastBudgetError || { ok: false, reason: "cumulative_budget_cap_exceeded" };
    }

    // All rejection paths precede admission. The DB commits or rolls back the
    // signed head, replay keys and every ancestor debit as one unit.
    if (head) {
      if (countersign) head.checkpoint = countersign(head);
      const key = head.cap_scope_id + ":" + head.seq;
      this.entries.set(key, structuredClone(head));
      this.observed.delete(key);
      this.heads.set(head.cap_scope_id, structuredClone(head));
    }
    this.usedNonces.add(nonceKey);
    this.usedDigests.add(eip712DigestHex);
    const debitedTokens = new Set();
    for (const step of chosenPath) {
      this.cumulativeCapSpend.set(step.capKey, step.nextCapSpend);
      if (!debitedTokens.has(step.tokenDigest)) {
        debitedTokens.add(step.tokenDigest);
        const tokKey = `${step.tokenDigest}:${spendAsset}`;
        this.cumulativeSpend.set(tokKey, (this.cumulativeSpend.get(tokKey) ?? 0n) + spendAmountBig);
      }
    }
    return { ok: true, authorizedPath: chosenPath };
  }

}

function requireThat(ok, code) {
  if (!ok) throw new Error(code);
}

export function amount(raw) {
  if (typeof raw === "bigint") raw = String(raw);
  if (typeof raw === "number" && Number.isSafeInteger(raw) && !Object.is(raw, -0)) raw = String(raw);
  requireThat(typeof raw === "string" && /^(0|[1-9][0-9]{0,77})$/.test(raw) &&
    BigInt(raw) <= MAX_UINT256, "invalid_spend_integer");
  return BigInt(raw);
}

export function checkLeaf(leaf, spec, spend) {
  if (typeof spec.spendAsset !== "string" ||
      ![spec.toolName, spec.action, spec.resource].every(v => typeof v === "string" && v.isWellFormed())) {
    return "invalid_invocation_fields";
  }
  let reason = "invocation_outside_granted_resource_or_action";
  for (const cap of leaf.payload.att) {
    const cover = doesCapabilityCoverInvocation(cap, spec);
    if (!cover.match) {
      if (cover.reason !== "invocation_outside_granted_resource_or_action") reason = cover.reason;
    } else if (cover.capSpend.constrained && spend > cover.capSpend.maxAmount) {
      reason = "unauthorized_spend_escalation";
    } else return null;
  }
  return reason;
}

export function invocationPolicy(leaf, receipt, decodeDid, expectedBudgetScopeId, revokedKeyIds) {
  const inv = receipt.invocation;
  requireThat(typeof inv.nonce === "string" && inv.nonce.isWellFormed() && inv.nonce.length > 0,
    "missing_or_invalid_invocation_nonce");
  const spendAsset = inv.spend_asset === undefined ? "attoFIL" : inv.spend_asset;
  requireThat(typeof spendAsset === "string" && Object.hasOwn(SUPPORTED_SPEND_ASSETS, spendAsset),
    "unsupported_spend_asset");
  const asset = SUPPORTED_SPEND_ASSETS[spendAsset];
  requireThat((inv.spend_asset_kind === undefined || inv.spend_asset_kind === asset.kind) &&
    (inv.spend_chain_id === undefined || inv.spend_chain_id === asset.chainId) &&
    (inv.spend_decimals === undefined || inv.spend_decimals === asset.decimals) &&
    (spendAsset === "attoFIL" || inv.spend_atto_fil === undefined),
    "inconsistent_invocation_spend_metadata");
  const raw = inv.spend_amount === undefined ? inv.spend_atto_fil : inv.spend_amount;
  const spendBig = amount(raw);
  if (inv.spend_atto_fil !== undefined) {
    requireThat(amount(inv.spend_atto_fil) === spendBig, "conflicting_spend_amount_fields");
  }
  const rejection = checkLeaf(leaf, {
    resource: inv.resource, action: inv.action, toolName: inv.tool_name, spendAsset
  }, spendBig);
  if (rejection) throw new Error(rejection);
  const contract = contractFor(leaf, decodeDid);
  checkBudgetPins(leaf, contract, expectedBudgetScopeId, revokedKeyIds);
  validateChain(contract, receipt.budget_chain, spendBig);
  return { contract, spendAsset, spendBig };
}

function exact(obj, names) {
  return obj && typeof obj === "object" && !Array.isArray(obj) &&
    Object.keys(obj).length === names.length && names.every(n => Object.hasOwn(obj, n));
}

// The signed root determines whether a chain is mandatory. No receipt flag
// may opt out. A budgeted proof has exactly one debit path, at any depth for
// shared pools. Legacy DAGs retain their existing existential path search.
export function contractFor(leaf, decodeDid, issuingRoot = false) {
  const nodes = [];
  function walk(n) {
    nodes.push(n);
    for (const p of n.verifiedParents) walk(p);
  }
  walk(leaf);
  if (!nodes.some(n => n.payload.att.some(c => c.nb &&
      ("budget" in c.nb || "slice_id" in c.nb)))) return null;
  requireThat(nodes.every(n => n.payload.att.length === 1 && n.verifiedParents.length <= 1),
    "ambiguous_budget_path");
  const root = nodes.at(-1);
  const grant = root.payload.att[0].nb;
  const policy = grant?.budget;
  requireThat(policy && grant.slice_id === undefined &&
    nodes.slice(0, -1).every(n => n.payload.att[0].nb?.budget === undefined),
    "budget_must_be_root_signed");
  const caps = nodes.map(n => extractCapabilitySpendPolicy(n.payload.att[0].nb));
  requireThat(caps.every(c => c.constrained && c.spendAsset === caps.at(-1).spendAsset),
    "missing_or_invalid_budget_cap");
  const id = root.prototype_token_digest;
  if (policy.mode === "shared") {
    requireThat(exact(policy, ["mode", "budget_witness_did"]) &&
      nodes.every(n => n.payload.att[0].nb.slice_id === undefined), "invalid_shared_contract");
    decodeDid(policy.budget_witness_did);
    return { mode: "shared", id, rootToken: root.token, limit: caps.at(-1).maxAmount, witness: policy.budget_witness_did };
  }
  requireThat(policy.mode === "offline" && exact(policy, ["mode", "slices"]) &&
    Array.isArray(policy.slices) && policy.slices.length > 0, "invalid_offline_contract");
  const ids = new Set();
  let total = 0n;
  for (const s of policy.slices) {
    requireThat(exact(s, ["id", "writer_did", "maxSpendAmount"]) &&
      typeof s.id === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(s.id) && !ids.has(s.id),
      "invalid_or_duplicate_slice");
    ids.add(s.id);
    decodeDid(s.writer_did);
    total += amount(s.maxSpendAmount);
  }
  requireThat(total <= caps.at(-1).maxAmount, "offline_allocation_exceeds_parent");
  if (issuingRoot) return;
  // The parent is allocation-only. Reissuing a child never mints a new slice.
  requireThat(nodes.length === 2, "offline_requires_direct_slice");
  const slice = policy.slices.find(s => s.id === leaf.payload.att[0].nb.slice_id);
  requireThat(slice && slice.writer_did === leaf.payload.aud &&
    caps[0].maxAmount === amount(slice.maxSpendAmount), "unauthorized_slice_or_writer");
  return { mode: "offline", id: id + ":slice:" + slice.id, limit: caps[0].maxAmount };
}

// A caller migrating a signer from legacy receipts can require an exact grant.
// The pin, witness revocations and issuer trust must come from outside the file.
export function checkBudgetPins(leaf, contract, expectedBudgetScopeId, revokedKeyIds) {
  requireThat(expectedBudgetScopeId === null || (typeof expectedBudgetScopeId === "string" &&
    contract?.id === expectedBudgetScopeId), "budget_scope_pin_mismatch");
  requireThat(Array.isArray(revokedKeyIds), "invalid_revocation_list");
  if (revokedKeyIds.length) {
    function revoked(n) {
      return revokedKeyIds.includes(n.payload.iss) || revokedKeyIds.includes(n.payload.aud) ||
        n.verifiedParents.some(revoked);
    }
    requireThat(!revoked(leaf) && !revokedKeyIds.includes(contract?.witness), "signer_revoked");
  }
}

export function makeChain(contract, previous, spend, negativeVector) {
  requireThat(!previous || previous.cap_scope_id === contract.id, "budget_scope_mismatch");
  const prev = previous ? previous.cumulative_spend : "0";
  const chain = {
    cap_scope_id: contract.id, seq: previous ? previous.seq + 1 : 1,
    prev_receipt_hash: previous ? previous.receipt_hash : null,
    prev_cum_spend: prev, spend_amount: String(spend), next_cum_spend: String(amount(prev) + spend)
  };
  if (!negativeVector) validateChain(contract, chain, spend);
  return chain;
}

export function validateChain(contract, c, spend) {
  if (!contract) {
    requireThat(c === undefined, "unexpected_budget_chain");
    return;
  }
  requireThat(exact(c, ["cap_scope_id", "seq", "prev_receipt_hash", "prev_cum_spend",
    "spend_amount", "next_cum_spend"]) && c.cap_scope_id === contract.id &&
    Number.isSafeInteger(c.seq) && c.seq > 0 && typeof c.prev_cum_spend === "string" &&
    (c.seq === 1 ? c.prev_receipt_hash === null && c.prev_cum_spend === "0" :
      typeof c.prev_receipt_hash === "string" && /^[a-f0-9]{64}$/.test(c.prev_receipt_hash)) &&
    c.spend_amount === String(spend) && c.next_cum_spend === String(amount(c.prev_cum_spend) + spend),
    "invalid_budget_chain");
  requireThat(amount(c.next_cum_spend) <= contract.limit, "cumulative_budget_cap_exceeded");
}

export function signingFields(digest, wa, chain) {
  return chain === undefined
    ? ["sacp.ucan.receipt.ed25519.v1", digest, wa]
    : ["sacp.ucan.receipt.ed25519.v2", digest, wa, chain];
}

export function checkpointFields(c) {
  return ["sacp.budget.checkpoint.v1", c.cap_scope_id, c.seq, c.receipt_hash, c.cumulative_spend];
}

export function matchCheckpoint(c, id, head = null) {
  requireThat(exact(c, ["cap_scope_id", "seq", "receipt_hash", "cumulative_spend", "signature"]) &&
    c.cap_scope_id === id && Number.isSafeInteger(c.seq) && c.seq > 0 &&
    typeof c.receipt_hash === "string" && /^[0-9a-f]{64}$/.test(c.receipt_hash) &&
    typeof c.signature === "string" && typeof c.cumulative_spend === "string" &&
    (!head || (c.seq === head.seq && c.receipt_hash === head.receipt_hash &&
    c.cumulative_spend === head.cumulative_spend)), "budget_checkpoint_mismatch");
  amount(c.cumulative_spend);
}

export function isConflict(a, b) {
  return a.cap_scope_id === b.cap_scope_id && a.seq === b.seq &&
    (a.receipt_hash !== b.receipt_hash || a.cumulative_spend !== b.cumulative_spend);
}

// Called only after signature, trust, time, caveat and checkpoint checks.
export function admit({ leaf, receipt, spendAsset, spendBig, contract, hash, ledger, countersign }) {
  const c = receipt.budget_chain;
  const cp = receipt.budget_checkpoint;
  if (contract?.mode !== "shared") {
    requireThat(cp === undefined && !countersign, "unexpected_budget_checkpoint");
  } else if (cp === undefined && !countersign) {
    return { valid: false, decision: "UNESTABLISHED", reason: "missing_budget_checkpoint",
      budgetStatus: "UNESTABLISHED" };
  }
  const head = c && {
    cap_scope_id: c.cap_scope_id, seq: c.seq, receipt_hash: hash, cumulative_spend: c.next_cum_spend,
    prev_receipt_hash: c.prev_receipt_hash, prev_cum_spend: c.prev_cum_spend,
    ...(cp && { checkpoint: cp })
  };
  if (!ledger && contract?.mode === "offline" && head.seq !== 1) {
    return { valid: false, decision: "UNESTABLISHED", reason: "budget_chain_gap",
      budgetStatus: "UNESTABLISHED" };
  }
  if (ledger) {
    const inv = receipt.invocation;
    const r = ledger._checkAndCommitVerifiedInvocation({
      executorDid: receipt.executor_did, invocationNonce: inv.nonce,
      eip712DigestHex: receipt.eip712.digest, spendAsset, spendAmountBig: spendBig, leafNode: leaf,
      invocationResource: inv.resource, invocationAction: inv.action, invocationToolName: inv.tool_name,
      head, countersign
    });
    if (!r.ok) {
      const decision = r.decision ?? "DENY";
      return { valid: false, decision, budgetStatus: decision, reason: r.reason,
        ...(r.existing?.checkpoint && cp && {
          equivocation: { rootToken: contract.rootToken, checkpoints: [r.existing.checkpoint, cp] }
        }) };
    }
  }
  return {
    budgetStatus: contract?.mode === "shared" ? "WITNESSED" : contract ? "OFFLINE_SLICE" :
      ledger ? "LEGACY_LOCAL" : "LEGACY_STATELESS",
    ...(head && { budgetHead: head })
  };
}
