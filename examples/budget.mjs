// SPDX-License-Identifier: Apache-2.0
// Run with Node 24 and a fresh output directory. No private keys are exported.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { generateEd25519Identity } from "../sacp/jumbf.mjs";
import { SacpCasDag } from "../sacp/cas_dag.mjs";
import {
  createUcanExecutionReceipt, packUcanReceipt, issueUcanToken, verifyUcanExecutionReceipt,
  verifyBudgetEquivocationProof
} from "../sacp/adapters/filecoin_ucan.mjs";

const dir = process.argv[2];
if (!dir) throw new Error("Usage: node examples/budget.mjs NEW_DIRECTORY");
mkdirSync(dir);
const save = (file, data) => writeFileSync(join(dir, file),
  data instanceof Uint8Array ? data : JSON.stringify(data, null, 2) + "\n", { flag: "wx" });
const [root, manager, alice, bob, witness] = Array.from({ length: 5 }, () => generateEd25519Identity());
const unit = n => String(BigInt(n) * 10n ** 18n);
const resource = "sacp://example/tasks";
const action = "agent/invoke";
const pins = { trustedRootDid: root.keyId, evalUnixSeconds: Date.parse("2026-06-01T00:00:00Z") / 1000 };
save("trust.json", {
  trustedRootDid: pins.trustedRootDid,
  trustedSigners: [alice, bob].map(({ keyId, publicKeyX }) => ({ keyId, publicKeyX }))
});

function grant(issuerSigner, recipient, limit, proofTokens, nb) {
  return issueUcanToken({
    issuerSigner, audienceDid: recipient.keyId, proofTokens, expiresAtUnix: 1830297600,
    capabilities: [{ with: resource, can: action, nb: {
      allowedTools: ["render"], spendAsset: "USDFC", maxSpendAmount: unit(limit), ...nb
    } }]
  }).token;
}

const shared = grant(root, manager, 50, [], {
  budget: { mode: "shared", budget_witness_did: witness.keyId }
});
const legacy = grant(root, manager, 50, []);
function proposal(parent, writer, n, nonce, previousBudgetHead = null, allowInvalidForTesting = false) {
  return createUcanExecutionReceipt({
    ucanToken: grant(manager, writer, 40, [parent]), executorEd25519Signer: writer,
    invocation: { resource, action, toolName: "render", spendAsset: "USDFC", spendAmount: unit(n), nonce },
    previousBudgetHead, allowInvalidForTesting
  });
}

function approve(db, proposal, writer) {
  const admission = db.verifyAndCommit({ ...pins, receipt: proposal.receipt, witnessSigner: witness });
  if (!admission.valid) throw new Error(admission.reason);
  const receipt = { ...proposal.receipt, budget_checkpoint: admission.budgetHead.checkpoint };
  return packUcanReceipt({ receipt, executorEd25519Signer: writer });
}

const first = proposal(shared, alice, 30, "a");
save("pending.jumbf", first.jumbfBytes);
save("over-leaf.jumbf", proposal(legacy, alice, 41, "negative", null, true).jumbfBytes);
save("over-parent.json", [proposal(legacy, alice, 30, "x").receipt, proposal(legacy, bob, 25, "y").receipt]);
const controller = new SacpCasDag();
const auditor = new SacpCasDag();
const split = new SacpCasDag(); // Deliberately simulate an independent copy of the same authority.
try {
  const approved = approve(controller, first, alice);
  save("approved.jumbf", approved.jumbfBytes);
  const head = verifyUcanExecutionReceipt({ ...pins, receipt: approved.receipt }).budgetHead;
  const full = approve(controller, proposal(shared, bob, 20, "b", head), bob);
  save("at-cap.json", { receipts: [approved.receipt, full.receipt] });
  const rival = approve(split, proposal(shared, bob, 30, "c"), bob);
  save("conflict.json", [approved.receipt, rival.receipt]);
  auditor.verifyAndCommit({ ...pins, receipt: approved.receipt });
  const { equivocation } = auditor.verifyAndCommit({ ...pins, receipt: rival.receipt });
  if (!verifyBudgetEquivocationProof({ ...equivocation, trustedRootDid: root.keyId })) throw new Error("proof failed");
  save("proof.json", equivocation);
  console.log("Offline examples ready. Paste trust.json into the verifier and evaluate at 2026-06-01T00:00:00Z.");
} finally {
  for (const db of [controller, auditor, split]) db.close();
}
