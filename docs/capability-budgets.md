# SACP 0.1.4 capability budgets

A signature can authenticate a proposed debit before anyone has reserved the funds. This experimental profile separates authorization, admission and later proof. The controller must finish admission **before** it allows the external effect. The SQLite transaction does not include a payment network or tool. Use an idempotent executor and reconcile interrupted requests.

## Try the offline verifier

Run `node examples/budget.mjs demo` with an unused directory name. The example creates ephemeral identities and outputs public test material only. Open [verifier.html](../verifier/verifier.html) directly, paste the example's `trust.json` into the trust field and enter `2026-06-01T00:00:00Z` for archived evaluation time. In real use obtain trust pins and evaluation time independently. For each row start a new selection.

| Input | Expected result | What the picker checked |
| --- | --- | --- |
| `over-leaf.jumbf` | DENY | Valid envelope, 41 USDFC on a 40 grant |
| `over-parent.json` | DENY on item 2 | Two children of 40 spend 30 and 25 against 50 |
| `pending.jumbf` | UNESTABLISHED | Valid proposal lacks the pinned witness |
| `approved.jumbf` | ALLOW | Pinned witness approved 30 |
| `at-cap.json` | ALLOW | One chain, two executors, 30 + 20 = 50 |
| `conflict.json` | DENY | Two databases using the same key signed different heads at the same slot |

The picker checks selected files in browser order. For explicit ordering use a JSON array of raw receipts or `{"receipts":[...]}`. JSON carries executor signatures but no envelope, CAWG permission or head check. A supplied envelope head pin therefore fails on JSON. For binary capsules supply `trustedSigners` for the envelope and a UCAN root DID separately or as `trustedRootDid` in the trust input. The picker never imports trust from a proof file. For the receipt adapter it checks the envelope signer against the executor, hashes the full embedded receipt, and evaluates the proof chain before returning a decision. The generic `verifySacpJumbfHex` and `verifySacpJumbf` APIs remain envelope checks only.

A selection is an audit of a sequence. Each successful item advances its temporary ledger. A later failure makes the selection fail. No browser state survives the next selection. In Node, pass the same ledger for every call or open the same SQLite file.

## Choose a root contract

Use one capability per token and a single signed path. Put the budget inside the root capability's `nb`. Each hop requires an explicit ceiling in the same asset. Amounts below use base-unit decimal strings. The [example](../examples/budget.mjs) scales whole USDFC by 10^18.

**Shared.** The root pins one Ed25519 witness. Each child can have a ceiling up to the parent's cap even if all child ceilings together exceed it.

```js
const shared = {
  spendAsset: "USDFC", maxSpendAmount: "50",
  budget: { mode: "shared", budget_witness_did: witness.keyId }
};
```

The shared scope is the signed root token digest, `sha256:` plus 64 lowercase hex digits. Any executor on that path uses the same next slot. The witness needs one authoritative store shared by all issuers, with no rollback. It checks every ancestor's balance before signing. A second proposal racing for a filled slot gets denied and must obtain the latest committed head. It is not proof of witness misconduct.

**Offline.** The signed root commits to the complete allocation and delegates distribution only. A direct child selects its own `nb.slice_id`, carries exactly the assigned cap and targets exactly that writer's DID. Reissuing that child preserves the scope. Direct parent spending, re-splitting, repeated IDs, hidden extra allocations and aggregate limits above the parent are refused. Unallocated slack is unavailable.

```js
const offline = {
  spendAsset: "USDFC", maxSpendAmount: "50",
  budget: { mode: "offline", slices: [
    { id: "a", writer_did: alice.keyId, maxSpendAmount: "30" },
    { id: "b", writer_did: bob.keyId, maxSpendAmount: "20" }
  ] }
};
const childA = { spendAsset: "USDFC", maxSpendAmount: "30", slice_id: "a" };
```

Each offline scope is the root token digest followed by `:slice:` and the case-sensitive ID. The ID consists of 1 to 64 ASCII letters, digits, underscores or hyphens. A writer needs its own durable single-writer history. An isolated reader may accept either of two hidden first spends by that writer. Conservation applies across the signed allocations given one honest history per slice. Use a shared witness if the writer may fork.

For both modes a new root token issues a **new budget** even under the same DID. Pin `expectedBudgetScopeId` independently when only one grant is acceptable. A changed grant, a legacy receipt or a different slice then fails. A JWT must have exactly three canonical unpadded base64url segments. The token text defines its digest. Rejecting alternative encodings prevents two spellings of the same signed grant from splitting the ledger.

## Mint, admit and verify

The existing `issueUcanToken` signs the grant. Use `createUcanExecutionReceipt` for a proposal. Pass the latest accepted `budgetHead` in `previousBudgetHead` or omit it for the first slot. Use a fresh invocation nonce per logical action. Reuse it for a retry of that action. The deterministic default nonce can collide for identical inputs. Creation checks leaf authority but cannot reserve funds or establish global trust. Only deliberate negative fixtures should pass `allowInvalidForTesting: true`.

```js
// Inside a trusted witness service. Reopen the same private database on restart.
const db = new SacpCasDag(dbPath);
try {
  const admission = db.verifyAndCommit({
    receipt: proposal.receipt, trustedRootDid, expectedBudgetScopeId, witnessSigner
  });
  if (!admission.valid) throw new Error(admission.reason);
  const receipt = { ...proposal.receipt, budget_checkpoint: admission.budgetHead.checkpoint };
  // Return the receipt to the executor. The executor can sign the final envelope
  // with packUcanReceipt({ receipt, executorEd25519Signer }).
} finally {
  db.close();
}
```

Keep the witness key separate from executors. Never copy it into each verifier. For an ordinary audit or offline slice writer omit `witnessSigner`. The constructor default is an in-memory database. Always give a persistent path for live accounting. Readers can use `getBudgetHead(id)` to recover a committed checkpoint after a lost response. An application can also retain `budgetHead` from each successful call.

| API | Evidence needed for a budgeted grant |
| --- | --- |
| `verifyUcanExecutionReceipt` or browser `verifyFilecoinUcanReceipt` alone | Shared checkpoint for this exact receipt, or offline genesis. A later offline entry needs a prefix. |
| `ExecutionBudgetLedger.verifyAndCommit`, file picker or `SacpCasDag.verifyAndCommit` | Verified prefix in order, including all required shared checkpoints. Only the file-backed DAG persists across restarts. |
| Witness admission with a trusted `witnessSigner` | Unsigned-by-witness proposal, full executor signature and all previous admissions in the controller's store. |

Missing evidence gives `valid: false` and `UNESTABLISHED`. Invalid evidence gives `DENY`. Missing root trust gives `UNTRUSTED`. A valid counter-signature allows an isolated shared read even at a later sequence. It attests to the witness's acceptance, without a local prefix check. Check `budgetStatus` for `WITNESSED`, `OFFLINE_SLICE`, `LEGACY_LOCAL` or `LEGACY_STATELESS`. An old, unbudgeted grant can still pass signature and caveat verification. Only a supplied ledger checks cumulative spend across legacy receipts, and only within its history. Neither legacy status establishes conservation across disconnected verifiers.

## Signed bytes and proof

Use the repository's deterministic CBOR and SHA-256. Chain quantities are canonical nonnegative uint256 decimal strings. Sequence numbers are positive safe integers. Genesis uses sequence 1, a null predecessor and previous total "0". Subsequent slots increment by one and match the preceding authenticated receipt hash and total exactly. The difference between the totals must equal the signed invocation amount. The chain has exactly these fields.

```text
{cap_scope_id, seq, prev_receipt_hash, prev_cum_spend, spend_amount, next_cum_spend}
P = CBOR(["sacp.ucan.receipt.ed25519.v2", eip712DigestHex, assertionShaOrNone, chain])
H = lowercase_hex(SHA256(CBOR(["sacp.budget.receipt.v1", bstr(P), bstr(executorSignature)])))
W = CBOR(["sacp.budget.checkpoint.v1", cap_scope_id, seq, H, next_cum_spend])
```

The executor signs P. Its EIP-712 digest commits to the leaf token and invocation. The signed token contains its parent proofs. The witness signs W. Attach `{cap_scope_id,seq,receipt_hash,cumulative_spend,signature}` under `budget_checkpoint`, with H as `receipt_hash` and the unpadded base64url Ed25519 signature. H omits the detached checkpoint and presentation metadata, avoiding a circular commitment. The outer envelope commits to the final receipt including the checkpoint. The older v1 preimage remains unchanged for legacy grants. Deleting a budget chain cannot downgrade a signed root's policy.

A ledger keeps verified observations distinct from debits. Two different authenticated heads for one slot freeze that scope in the ledger, even if a missing prefix prevents admission. Inspect `listBudgetForks()`. A shared conflict also returns `equivocation`, consisting of the signed root token and two checkpoints. The example exports this object as `proof.json`. Supply the independent root DID separately.

```js
const conflict = verifyBudgetEquivocationProof({
  trustedRootDid, rootToken: proof.rootToken, checkpoints: proof.checkpoints
});
```

The proof checks the original signed witness pin, the common slot, distinct statements and both signatures. It works without invocation bodies or current grant validity. Retain the signed root separately if rebuilding a proof from stored checkpoint pairs. A proof establishes contradictory signatures, without showing which action executed. Withholding both a conflicting head and all copies of it remains undetectable. A frozen scope needs incident review and independent reconciliation before reissuance.

Budget tables store replay digests, totals, observed and admitted coordinates, signed checkpoints and conflict evidence independently of payload retention. A payload tombstone never releases funds. The retained material can still reveal amounts, identifiers and activity. A stream-time witness and a budget witness answer different questions. Neither a spend checkpoint nor `timestamp_iso` certifies the exact time an action occurred.
