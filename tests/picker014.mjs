// SPDX-License-Identifier: Apache-2.0
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { generateEd25519Identity, packSacpJumbf } from "../sacp/jumbf.mjs";
import { cborSha256Hex } from "../sacp/cbor.mjs";
import { SacpCasDag } from "../sacp/cas_dag.mjs";
import { issueUcanToken, createUcanExecutionReceipt, packUcanReceipt, verifyBudgetEquivocationProof } from "../sacp/adapters/filecoin_ucan.mjs";

// Exercise the actual file input with files on disk. No calls to the page's
// verification functions and no fabricated success events or network requests.
export async function testPicker014({ assertCheck, evalInBrowser, browser }) {
  const [root, manager, workerA, workerB, witness] = Array.from({ length: 5 }, () => generateEd25519Identity());
  const trust = { trustedSigners: [workerA, workerB].map(({ keyId, publicKeyX }) => ({ keyId, publicKeyX })) };
  const resource = "sacp://enclave/compute/job";
  const action = "agent/invoke";
  function grant(issuerSigner, audience, maxSpendAmount, parent, budget, slice_id) {
    return issueUcanToken({
      issuerSigner, audienceDid: audience.keyId, expiresAtUnix: 1820000000,
      proofTokens: parent ? [parent.token] : [],
      capabilities: [{ with: resource, can: action, nb: {
        maxSpendAmount, allowedTools: ["compute"], spendAsset: "USDFC", budget, slice_id
      } }]
    });
  }
  function spend(parent, executorEd25519Signer, spendAmount, sliceId) {
    return createUcanExecutionReceipt({
      ucanToken: grant(manager, executorEd25519Signer, "40", parent, undefined, sliceId).token, executorEd25519Signer,
      invocation: { resource, action, toolName: "compute", spendAsset: "USDFC", spendAmount },
      allowInvalidForTesting: spendAmount === "41"
    });
  }
  const legacy = grant(root, manager, "50");
  const first = spend(legacy, workerA, "30");
  const sibling = spend(legacy, workerB, "25");
  const over = spend(legacy, workerA, "41");
  const pool = grant(root, manager, "50", null, {
    mode: "shared", budget_witness_did: witness.keyId
  });
  const shared = spend(pool, workerA, "12");
  const recapsule = (changes, signer = workerA) => packSacpJumbf({
    signer, capsule: {
      capsule_id: "receipt", adapter: "filecoin.propgf.rfp3.v2",
      dag_node_hash: cborSha256Hex(first.receipt), receipt: first.receipt, ...changes
    }
  }).jumbfBytes;
  const dir = mkdtempSync(fileURLToPath(new URL("../evidence/runtime_state/picker-", import.meta.url)));
  try {
    const send = (method, params) => browser.send(method, params, browser.sessionId);
    const { root: doc } = await send("DOM.getDocument");
    const { nodeId } = await send("DOM.querySelector", { nodeId: doc.nodeId, selector: "#file-in" });
    const set = (id, value) => evalInBrowser(`document.getElementById("${id}").value = ${JSON.stringify(value)}`);
    await set("trust-bundle-in", JSON.stringify(trust));
    await set("trusted-root-in", root.keyId);
    await set("eval-time-in", "2026-06-01T00:00:00Z");
    async function pick(...inputs) {
      const files = inputs.map((input, i) => {
        const binary = input instanceof Uint8Array;
        const path = join(dir, i + (binary ? ".jumbf" : ".json"));
        writeFileSync(path, binary ? input : JSON.stringify(input));
        return path;
      });
      await evalInBrowser('document.getElementById("out").textContent = ""');
      await send("DOM.setFileInputFiles", { files, nodeId });
      return evalInBrowser(`(async () => {
        for (let i = 0; i < 200; i++) {
          const text = document.getElementById("out").textContent;
          if (text.startsWith("{")) return JSON.parse(text);
          await new Promise(resolve => setTimeout(resolve, 20));
        }
        throw new Error("File selection produced no verdict");
      })()`);
    }
    function expect(name, result, decision, reason) {
      assertCheck("picker014_" + name, result.decision === decision &&
        result.valid === (decision === "ALLOW") && (!reason || result.reason === reason) &&
        (result.valid || !JSON.stringify(result).includes('"ALLOW"')), JSON.stringify(result));
    }
    expect("valid_delegation", await pick(first.jumbfBytes), "ALLOW");
    expect("signed_envelope_over_leaf", await pick(over.jumbfBytes), "DENY", "unauthorized_spend_escalation");
    const multi = await pick(first.jumbfBytes, sibling.jumbfBytes);
    expect("sibling_files", multi, "DENY", "cumulative_budget_cap_exceeded");
    assertCheck("picker014_order_preserved", multi.items[0].valid && multi.failedItem === 2);
    expect("json_siblings", await pick({ receipts: [first.receipt, sibling.receipt] }),
      "DENY", "cumulative_budget_cap_exceeded");
    expect("mixed_replay", await pick(first.jumbfBytes, [first.receipt]), "DENY", "replay_invocation_nonce_detected");
    expect("new_selection", await pick([sibling.receipt]), "ALLOW");
    const missing = await pick(shared.jumbfBytes);
    expect("missing_checkpoint", missing, "UNESTABLISHED", "missing_budget_checkpoint");
    assertCheck("picker014_explicit_budget_status", missing.budgetStatus === "UNESTABLISHED");
    // Two independent stores using the same witness key can equivocate.
    function checkpointFor(receipt) {
      const db = new SacpCasDag();
      try {
        const admission = db.verifyAndCommit({
          receipt, trustedRootDid: root.keyId, witnessSigner: witness,
          evalUnixSeconds: Date.parse("2026-06-01T00:00:00Z") / 1000
        });
        return admission.budgetHead.checkpoint;
      } finally {
        db.close();
      }
    }
    const checkpoint = checkpointFor(shared.receipt);
    const pack = budget_checkpoint => packUcanReceipt({
      receipt: { ...shared.receipt, budget_checkpoint }, executorEd25519Signer: workerA
    }).jumbfBytes;
    const witnessed = pack(checkpoint);
    expect("witnessed", await pick(witnessed), "ALLOW");
    const signature = (checkpoint.signature[0] === "X" ? "Y" : "X") + checkpoint.signature.slice(1);
    expect("bad_witness", await pick(pack({ ...checkpoint, signature })), "DENY");
    const rival = spend(pool, workerB, "15").receipt;
    const conflict = await pick(witnessed, [{ ...rival, budget_checkpoint: checkpointFor(rival) }]);
    expect("fork", conflict, "DENY", "budget_chain_fork");
    assertCheck("picker014_proof_verifies_in_node", verifyBudgetEquivocationProof({
      ...conflict.equivocation, trustedRootDid: root.keyId
    }));
    const offline = grant(root, manager, "50", null, {
      mode: "offline", slices: [{ id: "a", writer_did: workerA.keyId, maxSpendAmount: "40" }]
    });
    const slice = await pick(spend(offline, workerA, "40", "a").jumbfBytes);
    expect("offline_slice", slice, "ALLOW");
    assertCheck("picker014_offline_status", slice.budgetStatus === "OFFLINE_SLICE");
    expect("missing_adapter", await pick(recapsule({ adapter: "other" })), "DENY", "invalid_or_missing_receipt_adapter");
    expect("signed_by_another", await pick(recapsule({}, workerB)), "DENY", "receipt_executor_mismatch");
    expect("wrong_hash", await pick(recapsule({ dag_node_hash: "0".repeat(64) })), "DENY", "receipt_commitment_mismatch");
    expect("empty", await pick({ receipts: [] }), "DENY");
    await set("trust-bundle-in", JSON.stringify({ ...trust, revokedKeyIds: [root.keyId] }));
    expect("revoked_root", await pick([first.receipt]), "DENY", "signer_revoked");
    await set("trust-bundle-in", JSON.stringify(trust));
    await set("trusted-root-in", "");
    expect("no_implicit_root", await pick(first.jumbfBytes), "UNTRUSTED");
    expect("bundle_cannot_pin_root", await pick({ trustedRootDid: root.keyId, receipts: [first.receipt] }), "UNTRUSTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
