// SPDX-License-Identifier: Apache-2.0
import { fork } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { SacpCasDag } from "../sacp/cas_dag.mjs";
import { generateDeterministicEd25519Identity, generateEd25519Identity } from "../sacp/jumbf.mjs";
import {
  createUcanExecutionReceipt, issueUcanToken, verifyUcanExecutionReceipt
} from "../sacp/adapters/filecoin_ucan.mjs";

function testWitness() {
  return generateDeterministicEd25519Identity("sql014-test-only");
}

if (process.argv[2] === "--admit" && process.send) {
  const dag = new SacpCasDag(process.argv[3]);
  process.once("message", args => {
    try {
      if (process.argv[4] === "shared") args.witnessSigner = testWitness();
      process.send(dag.verifyAndCommit(args));
    } finally {
      dag.close();
      process.disconnect();
    }
  });
  process.send("ready");
}

// Both processes must have their own open connection before either can submit.
async function race(dbPath, submissions, mode = "legacy") {
  const workers = submissions.map(() => fork(fileURLToPath(import.meta.url), ["--admit", dbPath, mode], {
    execArgv: ["--no-warnings"], timeout: 15000
  }));
  let ready = 0;
  return Promise.all(workers.map(child => new Promise((resolve, reject) => {
    let result;
    child.once("error", reject);
    child.on("message", message => {
      if (message !== "ready") result = message;
      else if (++ready === workers.length) workers.forEach((worker, i) => worker.send(submissions[i]));
    });
    child.once("exit", code => {
      if (code === 0 && result) resolve(result);
      else reject(new Error(`SQLite admission process failed (${code})`));
    });
  })));
}

export async function testSql014({ assertCheck }) {
  const root = generateEd25519Identity();
  const delegate = generateEd25519Identity();
  const unit = 10n ** 18n;
  const cap = limit => ({
    with: "sacp://tests/job", can: "agent/invoke",
    nb: { spendAsset: "USDFC", maxSpendAmount: String(limit * unit) }
  });
  const expiresAtUnix = 1800000000;
  function siblings(budget) {
    const grant = cap(50n);
    if (budget) grant.nb.budget = budget;
    const parent = issueUcanToken({
      issuerSigner: root, audienceDid: delegate.keyId, capabilities: [grant], expiresAtUnix
    });
    const submissions = [30n, 25n].map(amount => {
      const executor = generateEd25519Identity();
      const leaf = issueUcanToken({
        issuerSigner: delegate, audienceDid: executor.keyId, capabilities: [cap(40n)],
        proofTokens: [parent.token], expiresAtUnix
      });
      const { receipt } = createUcanExecutionReceipt({
        executorEd25519Signer: executor, ucanToken: leaf.token,
        invocation: {
          resource: "sacp://tests/job", action: "agent/invoke", toolName: "run",
          spendAsset: "USDFC", spendAmount: String(amount * unit)
        }
      });
      return { receipt, trustedRootDid: root.keyId, evalUnixSeconds: expiresAtUnix - 100 };
    });
    return { parent, submissions };
  }

  const scratch = fileURLToPath(new URL("../evidence/runtime_state/", import.meta.url));
  mkdirSync(scratch, { recursive: true });
  const dir = mkdtempSync(join(scratch, "budget-"));
  const dbPath = join(dir, "budget.sqlite");
  try {
    const { parent, submissions } = siblings();
    const shared = siblings({ mode: "shared", budget_witness_did: testWitness().keyId });
    const dag = new SacpCasDag(dbPath);
    try {
      // Force a UNIQUE failure after an earlier successful write in the transaction.
      dag.db.exec(`
        CREATE TEMP TRIGGER duplicate_row AFTER INSERT ON budget_state
        WHEN (SELECT count(*) FROM budget_state) >= 2
        BEGIN
          INSERT INTO budget_state(kind,key,value) VALUES (NEW.kind, NEW.key, NEW.value);
        END;
      `);
      const failed = dag.verifyAndCommit(submissions[0]);
      assertCheck("sql014_unique_failure_rolls_back_entire_debit",
        failed.decision === "DENY" && failed.reason.includes("UNIQUE") &&
        !dag.db.isTransaction && dag.db.prepare("SELECT count(*) AS n FROM budget_state").get().n === 0);
      const failedWitness = dag.verifyAndCommit({ ...shared.submissions[0], witnessSigner: testWitness() });
      assertCheck("sql014_rollback_releases_no_checkpoint",
        failedWitness.decision === "DENY" && failedWitness.reason.includes("UNIQUE") &&
        !failedWitness.budgetHead && !dag.db.isTransaction &&
        dag.db.prepare("SELECT count(*) AS n FROM budget_state").get().n === 0);
    } finally {
      dag.close();
    }

    const results = await race(dbPath, submissions);
    const winner = results.findIndex(r => r.decision === "ALLOW");
    assertCheck("sql014_sibling_processes_share_parent",
      winner >= 0 && results[1 - winner].decision === "DENY" &&
      results[1 - winner].reason === "cumulative_budget_cap_exceeded");
    const reopened = new SacpCasDag(dbPath);
    try {
      assertCheck("sql014_winner_nonce_survives_restart",
        reopened.verifyAndCommit(submissions[winner]).reason === "replay_invocation_nonce_detected");
      assertCheck("sql014_loser_nonce_free_parent_debit_persists",
        reopened.verifyAndCommit(submissions[1 - winner]).reason === "cumulative_budget_cap_exceeded");
      const row = reopened.db.prepare("SELECT value FROM budget_state WHERE kind = 'token' AND key = ?")
        .get(parent.prototype_token_digest + ":USDFC");
      assertCheck("sql014_exact_above_int64", row?.value === submissions[winner].receipt.invocation.spend_amount);
      const tx = reopened.appendTransition({
        streamId: "archive", runtimeModelId: "test", policyBundleHash: "test", signer: root,
        extraPayload: { receipt: submissions[winner].receipt }
      });
      reopened.tombstoneNodePayload(tx.nodeHash, { signer: root });
      assertCheck("sql014_tombstone_cannot_refund_spend_or_clear_replay",
        reopened.getNode(tx.nodeHash).purged &&
        reopened.verifyAndCommit(submissions[winner]).reason === "replay_invocation_nonce_detected" &&
        reopened.verifyAndCommit(submissions[1 - winner]).reason === "cumulative_budget_cap_exceeded");
    } finally {
      reopened.close();
    }

    // A losing proposal lacks the witness signature required for fork evidence.
    const proposals = await race(dbPath, shared.submissions, "shared");
    const accepted = proposals.findIndex(r => r.decision === "ALLOW" && r.budgetHead?.checkpoint);
    assertCheck("sql014_witness_race_exactly_one_checkpoint",
      accepted >= 0 && proposals[1 - accepted].decision === "DENY" &&
      proposals[1 - accepted].reason === "budget_chain_fork" &&
      !proposals[1 - accepted].budgetHead && !proposals[1 - accepted].equivocation);
    const acceptedHead = proposals[accepted].budgetHead;
    const submitted = shared.submissions[accepted];
    const receipt = { ...submitted.receipt, budget_checkpoint: acceptedHead.checkpoint };
    assertCheck("sql014_winner_checkpoint_verifies_cold",
      verifyUcanExecutionReceipt({ ...submitted, receipt }).decision === "ALLOW");
    const witnessDb = new SacpCasDag(dbPath);
    try {
      const head = witnessDb.getBudgetHead(acceptedHead.cap_scope_id);
      assertCheck("sql014_committed_checkpoint_survives_restart",
        head?.seq === 1 && head.receipt_hash === acceptedHead.receipt_hash &&
        head.checkpoint.signature === acceptedHead.checkpoint.signature);
      assertCheck("sql014_unsigned_proposal_is_not_equivocation", witnessDb.listBudgetForks().length === 0);
    } finally {
      witnessDb.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
