// SPDX-License-Identifier: Apache-2.0
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateEd25519Identity } from "../sacp/jumbf.mjs";
import { SacpCasDag } from "../sacp/cas_dag.mjs";
import {
  createUcanExecutionReceipt, ExecutionBudgetLedger, issueUcanToken,
  verifyBudgetEquivocationProof, verifyUcanExecutionReceipt
} from "../sacp/adapters/filecoin_ucan.mjs";

export function testBudget014(assertCheck) {
  const [root, manager, a, b, witness, other] = Array.from({ length: 6 }, () => generateEd25519Identity());
  const resource = "sacp://shop/orders";
  const action = "agent/invoke";
  const trustedRootDid = root.keyId;
  const pins = { trustedRootDid, evalUnixSeconds: 1790000000 };
  const cap = (limit, nb) => ({ with: resource, can: action,
    nb: { spendAsset: "USDFC", maxSpendAmount: String(limit), allowedTools: ["order"], ...nb } });
  const token = (from, to, max, proofTokens = [], nb, nonce) => issueUcanToken({
    issuerSigner: from, audienceDid: to.keyId, capabilities: [cap(max, nb)], proofTokens,
    expiresAtUnix: 1850000000, nonce
  }).token;
  function spend(ucanToken, signer, spendAmount, nonce, previousBudgetHead, changes = {}, opts = {}) {
    return createUcanExecutionReceipt({
      ucanToken, executorEd25519Signer: signer, previousBudgetHead, ...opts,
      invocation: { resource, action, toolName: "order", spendAsset: "USDFC", spendAmount, nonce, ...changes }
    }).receipt;
  }
  const verify = (receipt, opts) => verifyUcanExecutionReceipt({ ...pins, receipt, ...opts });
  function rejects(label, fn, reason) {
    let message;
    try { fn(); } catch (e) { message = e.message; }
    assertCheck("budget014_" + label, message === reason, message);
  }
  const cases = [];
  function check(label, receipt, decision, opts = {}) {
    const r = verify(receipt, opts);
    assertCheck("budget014_" + label, r.decision === decision && r.valid === (decision === "ALLOW"), r.reason);
    cases.push({ label, args: { ...pins, receipt, ...opts }, decision });
    return r;
  }

  const shared = { mode: "shared", budget_witness_did: witness.keyId };
  const pool = token(root, manager, 50, [], { budget: shared });
  const left = token(manager, a, 40, [pool]);
  const right = token(manager, b, 40, [pool]);
  const first = spend(left, a, "30", "one");
  const scope = first.budget_chain.cap_scope_id;
  const negative = { allowInvalidForTesting: true };
  const legacy = token(root, a, 40);
  const assetOnly = token(root, manager, 0, [], { maxSpendAmount: undefined });
  const droppedAsset = token(manager, a, 0, [assetOnly], { maxSpendAmount: undefined, spendAsset: undefined });
  check("asset_only_pin_survives_delegation", spend(droppedAsset, a, 1, "drop", null, { spendAsset: "attoFIL" }), "DENY");
  for (const [field, changes, reason] of [
    ["action", { action: "other" }, "invocation_outside_granted_resource_or_action"],
    ["resource", { resource: "sacp://other" }, "invocation_outside_granted_resource_or_action"],
    ["asset", { spendAsset: "attoFIL" }, "spend_asset_mismatch"],
    ["tool", { toolName: "other" }, "unauthorized_tool_invocation"],
    ["spend", { spendAmount: "41" }, "unauthorized_spend_escalation"]
  ]) rejects("preflight_" + field, () => spend(left, a, "1", "x", null, changes), reason);
  rejects("literal_true_only", () => spend(legacy, a, 41, "x", null, {}, { allowInvalidForTesting: "true" }),
    "unauthorized_spend_escalation");
  rejects("unsafe_js_input", () => spend(left, a, 2 ** 54, "y"), "invalid_spend_integer");
  rejects("conflicting_caps", () => spend(token(root, a, 20, [], {
    spendAsset: "attoFIL", maxSpendAttoFil: "1"
  }), a, 4, "z", null, { spendAsset: "attoFIL" }), "conflicting_capability_caps");
  rejects("alias_under_proof", () => spend(token(manager, a, 40, [pool + "="]), a, 1, "x"), "malformed_ucan_jwt");
  rejects("mixed_proof", () => spend(token(manager, a, 40, [pool, token(root, manager, 50)]), a, 1, "x"),
    "ambiguous_budget_path");
  rejects("child_mode_change", () => spend(token(manager, a, 40, [pool], { budget: shared }), a, 1, "x"),
    "budget_must_be_root_signed");
  check("negative_vector", spend(left, a, 41, "v", null, {}, negative), "DENY");
  check("missing_signature", first, "UNESTABLISHED");
  check("cannot_strip_chain", { ...first, budget_chain: undefined }, "DENY");
  check("reject_jwt_alias", { ...first, ucan_token: left + "=" }, "DENY");
  check("require_exact_pool", spend(legacy, a, 1, "v"), "DENY", { expectedBudgetScopeId: scope });
  const old = spend(legacy, a, 1, "v");
  check("legacy_cold_preserved", old, "ALLOW");
  check("noncanonical_sig", { ...old, ed25519_eip712_sig_b64u: old.ed25519_eip712_sig_b64u + "=" }, "DENY");
  check("no_array_coercion", { ...old, invocation: { ...old.invocation, spend_amount: ["1"] } }, "DENY");
  check("no_legacy_decoration", { ...spend(legacy, a, 1, "v"), budget_chain: first.budget_chain }, "DENY");

  const dir = mkdtempSync(join(tmpdir(), "sacp-budget-"));
  const dbs = new Set();
  function open(name) {
    const db = new SacpCasDag(join(dir, name));
    dbs.add(db);
    return db;
  }
  function close(db) { db.close(); dbs.delete(db); }
  const commit = (db, receipt, opts) => db.verifyAndCommit({ ...pins, receipt, ...opts });
  function witnessAt(db, receipt) {
    const r = commit(db, receipt, { witnessSigner: witness });
    if (!r.valid) throw new Error(r.reason);
    return { ...receipt, budget_checkpoint: r.budgetHead.checkpoint };
  }
  try {
    const authority = open("authority");
    const reader = open("reader");
    const badKey = commit(authority, first, { witnessSigner: other });
    assertCheck("budget014_invalid_witness_no_debit", !badKey.valid && !authority.getBudgetHead(scope));
    const one = witnessAt(authority, first);
    const h1 = check("valid_pinned", one, "ALLOW", { expectedBudgetScopeId: scope }).budgetHead;
    check("revoke_intermediate", one, "DENY", { revokedKeyIds: [manager.keyId] });
    check("revoke_witness", one, "DENY", { revokedKeyIds: [witness.keyId] });
    check("redacted_checkpoint", first, "UNESTABLISHED");
    const over = spend(right, b, 25, "two", h1, {}, negative);
    check("signed_55", over, "DENY");
    rejects("preflight_55", () => spend(right, b, 25, "two", h1), "cumulative_budget_cap_exceeded");
    const falsified = spend(right, b, 20, "two", { ...h1, cumulative_spend: "10" });
    const mislinked = spend(right, b, 20, "two", { ...h1, receipt_hash: "f".repeat(64) });
    for (const [key, attempt] of [["prev_total", falsified], ["prev_hash", mislinked]]) {
      const rejected = commit(authority, attempt, { witnessSigner: witness });
      assertCheck("budget014_" + key, !rejected.valid && rejected.reason === "budget_predecessor_mismatch" &&
        !rejected.budgetHead && authority.getBudgetHead(scope).seq === 1);
    }
    const two = witnessAt(authority, spend(right, b, 20, "two", h1));
    check("cold_seq_two_pinned", two, "ALLOW");
    check("wrong_witness_head", { ...one, budget_checkpoint: two.budget_checkpoint }, "DENY");
    const partition = open("split-after-1");
    witnessAt(partition, first);
    const secondRival = witnessAt(partition, spend(right, b, 19, "other-two", h1));
    const sparse = open("sparse");
    assertCheck("budget014_sparse_observation", commit(sparse, two).decision === "UNESTABLISHED" &&
      !sparse.getBudgetHead(scope));
    close(sparse);
    const resumed = open("sparse");
    const conflict = commit(resumed, secondRival);
    assertCheck("budget014_sparse_equivocation", conflict.decision === "DENY" &&
      verifyBudgetEquivocationProof({ ...conflict.equivocation, trustedRootDid }) &&
      resumed.listBudgetForks().length === 1 && !resumed.getBudgetHead(scope));
    close(resumed);
    assertCheck("budget014_quarantined_after_restart",
      commit(open("sparse"), one).reason === "budget_scope_frozen");
    const changed = structuredClone(two);
    changed.budget_chain.prev_receipt_hash = "d".repeat(64);
    check("changed_chain", changed, "DENY");
    assertCheck("budget014_strict_prefix", commit(reader, two).decision === "UNESTABLISHED" &&
      !reader.getBudgetHead(scope));
    assertCheck("budget014_full_pool", commit(reader, one).valid && commit(reader, two).valid &&
      reader.getBudgetHead(scope).cumulative_spend === "50");
    const rival = witnessAt(open("partition"), spend(right, b, 30, "rival"));
    // Same amount, same cumulative total, different executor. Both signatures
    // alone are valid. The two together refute witness consistency at slot 1.
    check("cold_rival", rival, "ALLOW");
    const fork = commit(reader, rival);
    const proof = JSON.parse(JSON.stringify(fork.equivocation));
    const prove = x => verifyBudgetEquivocationProof({ ...x, trustedRootDid });
    assertCheck("budget014_standalone_conflict", fork.reason === "budget_chain_fork" &&
      prove(proof) && !JSON.stringify(proof).includes("invocation"));
    const [x, y] = proof.checkpoints;
    for (const [label, changes] of [
      ["identical", { checkpoints: [x, x] }],
      ["adjacent", { checkpoints: [x, two.budget_checkpoint] }],
      ["wrong_pool", { rootToken: token(root, manager, 50, [], { budget: shared }, "other") }],
      ["wrong_signer", { rootToken: token(other, manager, 50, [], { budget: shared }) }],
      ["edited_sum", { checkpoints: [x, { ...y, cumulative_spend: "31" }] }],
      ["edited_hash", { checkpoints: [x, { ...y, receipt_hash: "c".repeat(64) }] }]
    ]) assertCheck("budget014_nonproof_" + label, !prove({ ...proof, ...changes }));
    commit(reader, rival);
    close(reader);
    const reopened = open("reader");
    const forks = reopened.listBudgetForks();
    assertCheck("budget014_archived_early_fork", forks.length === 1 && reopened.getBudgetHead(scope).seq === 2 &&
      prove({ rootToken: pool, checkpoints: [forks[0].existing.checkpoint, forks[0].conflicting.checkpoint] }));
    // A single shared parent can be delegated multiple times. Even though
    // the root has room, the same intermediate cap cannot be spent twice.
    const path = token(manager, other, 35, [pool]);
    const nested = open("nested");
    const child = signer => token(other, signer, 30, [path]);
    const initial = witnessAt(nested, spend(child(a), a, 25, "n1"));
    const next = nested.getBudgetHead(scope);
    assertCheck("budget014_grandchild_root_scope", next.seq === 1 && verify(initial).valid);
    const tooMuch = commit(nested, spend(child(b), b, 11, "n2", next), { witnessSigner: witness });
    assertCheck("budget014_intermediate_ceiling", tooMuch.reason === "cumulative_budget_cap_exceeded" &&
      nested.getBudgetHead(scope).seq === 1);
    const exact = witnessAt(nested, spend(child(b), b, 10, "n2", next));
    check("grandchild_exact", exact, "ALLOW");

    const slice = (id, writer, n) => ({ id, writer_did: writer.keyId, maxSpendAmount: String(n) });
    const split = slices => token(root, manager, 50, [], { budget: { mode: "offline", slices } });
    rejects("oversubscribed", () => split([slice("a", a, 40), slice("b", b, 40)]),
      "offline_allocation_exceeds_parent");
    rejects("duplicate_slice", () => split([slice("a", a, 20), slice("a", b, 20)]),
      "invalid_or_duplicate_slice");
    const rootToken = split([slice("a", a, 30), slice("b", b, 20)]);
    const sa = token(manager, a, 30, [rootToken], { slice_id: "a" });
    const sb = token(manager, b, 20, [rootToken], { slice_id: "b" });
    rejects("direct_escape", () => spend(rootToken, manager, 1, "x"), "offline_requires_direct_slice");
    rejects("resplit", () => spend(token(a, b, 20, [sa], { slice_id: "a" }), b, 1, "x"),
      "offline_requires_direct_slice");
    rejects("switch_writer", () => spend(token(manager, b, 30, [rootToken], { slice_id: "a" }), b, 1, "x"),
      "unauthorized_slice_or_writer");
    const ledger = new ExecutionBudgetLedger();
    const local = receipt => ledger.verifyAndCommit({ ...pins, receipt });
    const debit = spend(sa, a, 21, "s1");
    const h = local(debit).budgetHead;
    const rest = spend(sa, a, 9, "s2", h);
    const sibling = spend(sb, b, 20, "sb");
    check("offline_cold_first", debit, "ALLOW");
    check("offline_cold_gap", rest, "UNESTABLISHED");
    assertCheck("budget014_conserved_total", local(sibling).valid && local(rest).valid &&
      ledger.getCumulativeSpend(h.cap_scope_id.split(":slice:")[0], "USDFC") === 50n);
    const reissued = token(manager, a, 30, [rootToken], { slice_id: "a" }, "new-leaf");
    const collision = spend(reissued, a, 10, "s3");
    check("offline_isolated_fork_can_be_hidden", collision, "ALLOW");
    assertCheck("budget014_reissued_same_slice", local(collision).reason === "budget_chain_fork" &&
      ledger.forks.length === 1 && local(debit).reason === "replay_invocation_nonce_detected");
    const overSlice = spend(reissued, a, 10, "s3", h, {}, negative);
    check("offline_over_slice", overSlice, "DENY");
    return { cases, pins, sparse: [two, secondRival], chains: [[debit, sibling, rest, collision], [one, two, rival]] };
  } finally {
    for (const db of dbs) close(db);
    rmSync(dir, { recursive: true, force: true });
  }
}

export async function testBudgetBrowser014({ assertCheck, evalInBrowser, deck }) {
  for (const { label, args, decision } of deck.cases) {
    const r = await evalInBrowser(`window.verifyFilecoinUcanReceipt(${JSON.stringify(args)})`);
    assertCheck("chrome014_" + label, r.decision === decision && r.valid === (decision === "ALLOW"), r.reason);
  }
  const gap = await evalInBrowser(`(async () => {
    const ledger = new window.ExecutionBudgetLedger();
    const results = [];
    for (const receipt of ${JSON.stringify(deck.sparse)}) {
      results.push(await ledger.verifyAndCommit({ ...${JSON.stringify(deck.pins)}, receipt }));
    }
    return results;
  })()`);
  assertCheck("chrome014_equivocation_without_prefix", gap[0].decision === "UNESTABLISHED" &&
    gap[1].decision === "DENY" && verifyBudgetEquivocationProof({ ...gap[1].equivocation,
      trustedRootDid: deck.pins.trustedRootDid }));
  for (const [i, chain] of deck.chains.entries()) {
    const statuses = await evalInBrowser(`(async () => {
      const ledger = new window.ExecutionBudgetLedger();
      const decisions = [];
      for (const receipt of ${JSON.stringify(chain)}) {
        decisions.push((await ledger.verifyAndCommit({ ...${JSON.stringify(deck.pins)}, receipt })).decision);
      }
      return decisions;
    })()`);
    assertCheck("chrome014_chain_" + i, statuses.at(-1) === "DENY" &&
      statuses.slice(0, -1).every(d => d === "ALLOW"));
  }
}
