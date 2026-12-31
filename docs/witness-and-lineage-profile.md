# SACP 0.1.4 stream and witness profile

**Clock boundary.** `timestamp_iso` is solely an unverified signer claim. It never establishes wall-clock time without an independent witness checkpoint. A trusted, clocked witness can attest that it observed specific bytes by a given time. Even that cannot establish the exact instant of execution. A spend countersignature makes no time claim.

The portable unit remains a three-box SACP v1 JUMBF envelope. The optional checkpoint travels alongside a complete ordered prefix. It uses Node's built-in Ed25519 and SHA-256. The SQLite and portable readers share one lineage verifier. The browser verifies individual envelopes, capability receipts and simulated rover chains. The browser reads [budget countersignatures](capability-budgets.md). The independent stream-time checkpoint below requires the Node reader.

## What to keep outside the stream

For a snapshot retain the exact head. To follow growth retain the stream ID, sequence and node hash and select ancestor mode. A valid branch after that pin may have siblings. Keeping a newer pin shrinks the unobserved suffix. Matching a node hash says nothing about which of two differently signed envelopes carried the same transition.

For envelope evidence keep the witness public key and signed checkpoint digest separately. A verifier accepting arbitrary witness keys from a sender has no independent trust root. Archive old witness keys with their applicable trust policy. The current helper accepts a local list of allowed keys. It cannot reconstruct key status at a past date.

## Working example

Run with Node 24 from the repository root. The demonstration uses one machine for both keys. A real witness needs its own operator, clock discipline, key and trust configuration.

```js
import { SacpCasDag } from "./sacp/cas_dag.mjs";
import { generateEd25519Identity } from "./sacp/jumbf.mjs";
import { createWitnessCheckpoint, checkpointDigest, verifyWitnessedChain } from "./sacp/witness.mjs";

const dag = new SacpCasDag();
const signer = generateEd25519Identity();
const witness = generateEd25519Identity();
const { keyId, publicKeyX } = signer;
const trustBundle = { trustedSigners: [{ keyId, publicKeyX }] };
const streamId = "demo";
const capsules = () => dag.getStreamNodes(streamId).map(row => row.jumbfBytes);
const append = expectedHead => dag.appendTransition({
  streamId, expectedHead, signer, runtimeModelId: "example", policyBundleHash: "example"
});
const first = append(null);
const cp = createWitnessCheckpoint({
  streamId, capsules: capsules(), trustBundle, witness, toleranceMs: 1000
});
const retained = checkpointDigest(cp);
append(first.nodeHash);
dag.tombstoneNodePayload(first.nodeHash, { signer });

console.log(dag.verifyStreamLineage(streamId, {
  trustBundle, pinnedHeadHash: first.nodeHash, pinnedHeadSeq: 1,
  pinMode: "ancestor", timestampPolicy: "strict"
}).valid);
const result = verifyWitnessedChain({
  streamId, capsules: capsules(), trustBundle, checkpoints: [cp],
  trustedWitnessKeys: [witness.publicKeyX], requiredCheckpoint: retained,
  targetSeq: 1, at: new Date(Date.parse(cp.body.witnessed_at) + 1000).toISOString()
});
console.log(result.valid, result.time, result.binding);
dag.close();
```

Expected output includes `true existed_by original_commitment_after_redaction`. The assertion concerns the original envelope. The replacement tombstone could have been written much later.

## Write, read and migrate

* `appendTransition` accepts an explicit offset, uppercase T and Z, seconds and zero to three digits of fractional seconds. The permitted offsets include numeric offsets except unknown `-00:00`. Leap seconds, invalid dates, greater precision and timezone-free strings are rejected. This is a deliberately narrow [RFC 3339 §5.6](https://www.rfc-editor.org/rfc/rfc3339.html#section-5.6) subset. The signed text is retained. Equal instants are permitted. Replay and stale CAS checks still take precedence.
* The writer samples a missing time inside the transaction. It authenticates the immediate parent's signature and checks its projections, including the signed original time after deletion. A legacy head with no usable clock cannot be extended. Audit existing histories before resuming writes. The writer does not scan all older timestamps on every append.
* `verifyStreamLineage` and `SacpCasDag.verifyCapsuleLineage(streamId, capsules, options)` compare every usable signed time with the maximum previously seen. Archive mode returns `warnings` with `seq` and `code`. Strict mode rejects the first anomaly. Neither mode grants trust on a bad signature, untrusted key or broken link. The portable reader takes ordered Uint8Array instances from genesis and reports authenticated records without SQLite indexes. Existing expiry and validity checks are a separate authorization policy. A caller-selected replay time is never a witness.
* `tombstoneNodePayload` validates stored bytes before replacing them in a write transaction. It requires the same signer key and identifier, refuses repeats and keeps the v1 SQLite JSON projection. An additional signed `origin` map carries the original envelope SHA-256, signer ID and public key, timestamp, and SHA-256 of the canonical CBOR nonce. Version 0.1.2 readers ignore the extension. A legacy tombstone lacking it triggers `legacy_tombstone_origin_unknown` and fails strict verification. The checkpoint profile refuses histories with missing origins. Keep old archives intact and begin a new stream if provenance was already lost.
* The same-key rule governs local writes. A trusted third party could still present a newly signed story about a deleted slot. A pre-deletion checkpoint fixes the story independently. The tombstone signature authenticates its own reason, policy and deletion time. Neither the transition pin nor the origin root pins the replacement bytes. Keep a separate receipt digest if the deletion itself matters.

## Experimental wire profile

All hashes use SHA-256. Text hashes use lowercase hex. The body and signed object use SACP deterministic CBOR for signing and digesting, independent of JSON key order. The envelope is exactly `{body, signature}`. The Ed25519 signature covers the CBOR body, including its domain. Signature and raw public key are unpadded canonical base64url. `checkpointDigest` hashes the complete canonical envelope including the signature.

| Signed field | Meaning |
| --- | --- |
| `type` | `freelife.sacp.witness.v1` |
| `stream_id`, `seq`, `head` | Stream, positive prefix length and its final transition hash |
| `root` | Ordered tree commitment over slots 1 through seq |
| `observed_from` | First directly observed slot in the continuous live suffix |
| `witness_key` | Raw Ed25519 public key distinct from prefix signer keys |
| `witnessed_at`, `tolerance_ms` | Local witness reading and explicitly configured nonnegative safe integer uncertainty |

Use the [RFC 6962 §2.1 tree construction](https://www.rfc-editor.org/rfc/rfc6962.html#section-2.1) on a nonempty prefix. A leaf is SHA-256 of byte 0x00 followed by canonical CBOR of the array below. A parent is SHA-256 of 0x01 followed by its two raw child hashes. Split at the largest power of two strictly smaller than the subtree size. No leaf duplication or padding.

```text
["freelife.sacp.witness.v1/origin", seq, node_hash, parent_hash,
 schema_order_sha256, schema_set_sha256,
 {jumbf_sha256, signer_kid, signer_pub_x, timestamp_iso, nonce_sha256}]
```

For an active slot derive the origin from verified bytes. For a deleted slot use its authenticated origin commitment. Changing a redaction flag alone is insufficient. Signed tombstone checks and nonce replay checks still apply. A new checkpoint covers direct observation only after the last deletion. Issuance fails if there is no live suffix. Earlier checkpoints can cover older entries. The profile uses a bounded number of fields, with no per-entry array. Verification still authenticates the whole stream. The tree needs a logarithmic frontier and the full reader uses linear space. No consistency or inclusion path API is specified.

## Reading a result

Require `valid` before interpreting time. A target must be in the supplied stream. Each supplied checkpoint must verify, including its prefix root and head. An optional `requiredCheckpoint` must be present. A valid chain without a covering checkpoint returns `not_established`.

For an observation W and uncertainty d, a covering checkpoint establishes `existed_by` when W+d ≤ T. Otherwise any covering interval with W−d ≤ T < W+d yields `undecidable`. All other cases return `not_established`. The lower clock edge is never a lower bound on the entry's existence. The earliest upper bound and any relevant straddling checkpoint are reported separately. A target's claimed time later than the upper bound raises a warning. Never infer a negative from missing evidence.

This is an experimental SACP profile. It makes no claim of interoperability with Certificate Transparency, an RFC 3161 TSA or SCITT receipts. The [SCITT examples discussion](https://github.com/ietf-wg-scitt/examples/pull/14) illustrates why service custody needs additional evidence.
