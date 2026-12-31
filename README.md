# Sovereign Agent Capsule Protocol (`SACP` v0.1.4)

**Clock boundary.** `timestamp_iso` is solely an unverified signer claim. It never establishes wall-clock time without an independent witness checkpoint. A trusted, clocked witness can attest that it observed specific bytes by a given time. Even that cannot establish the exact instant of execution. A spend countersignature makes no time claim.

**License**: `Apache-2.0` (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE))  
**Security & Threat Model**: [`SECURITY.md`](SECURITY.md) (`Contact@freelifeai.com`)  
**Author**: Free Life AI Labs Inc. (Toronto, Ontario, Canada | https://freelifeai.com)  
**Principal Architect**: Leonid Majbits (`Leon@freelifeai.com`)  
**Runtime Floor**: Node.js `>=24.0.0` (built-in `node:crypto`, `node:sqlite`, `node:http`, `WebSocket`) and browser `WebCrypto`; `0` npm dependencies

`SACP` is an experimental open binary state, capability-delegation, and provenance baseline for sealing local agent state transitions, tool-schema digests, and execution receipts into signed `ISO/IEC 19566-5:2023` JUMBF superboxes (`jumd` + `cbor` + `cose` `COSE_Sign1` `Ed25519`) verified offline against caller-pinned trust and revocation bundles.

Static WebAssembly compilation and `.rodata` string inspection of `@contentauth/c2pa-web` (`0.17.2`, recorded in [`evidence/adobe_c2pa_wasm_audit.json`](evidence/adobe_c2pa_wasm_audit.json)) shows media/container asset handlers (`jpeg`, `png`, `bmff`, `pdf`, `gif`, `tiff`, `riff`) and zero `application/jsonl` or `application/x-ndjson` stream handlers. `SACP` v0.1.4 ships an experimental standalone JUMBF/COSE profile (`experimental_standalone_sacp_jumbf_cose_profile`) alongside a zero-network `WebCrypto` HTML verifier (`verifier/verifier.html`, [size and SHA-256](evidence/verifier.json)).

## Capability budgets in 0.1.4

A signed envelope alone says nothing about remaining spend. The offline [file picker](verifier/verifier.html) now evaluates delegated receipts and their budgets in selection order. Supply trust separately. For a quick demonstration run `node examples/budget.mjs demo` in a fresh checkout and follow the [budget profile](docs/capability-budgets.md).

* **Shared pool.** The root grant pins a witness. A missing countersignature gives `UNESTABLISHED`. An over-limit receipt, an invalid signature or conflicting heads give `DENY`.
* **Offline slices.** The signed root allocates disjoint limits up front. Each slice has one writer and one chain. A verifier cannot see a withheld fork.
* **Existing receipts.** The old signing format remains readable. A legacy `ALLOW` checks only presented evidence. Use `new SacpCasDag(path).verifyAndCommit(...)` for persistent local admission and pin `expectedBudgetScopeId` for a specific budgeted grant. A browser selection has no memory of other selections.

Receipt creation now rejects leaf caveat violations before signing. Only negative fixture builders should set `allowInvalidForTesting: true`. Verification never honors this option.

## Upgrading from 0.1.2

New transitions require an explicit-offset clock reading at millisecond resolution or coarser. The writer samples its clock when the argument is omitted. Invalid or decreasing timestamps fail before commit. Archive reads return clock warnings by default. Select `timestampPolicy: "strict"` to reject them. Validity windows govern use, independently of the time a signer claims an event happened.

An existing `pinnedHeadHash` still selects an exact snapshot. For a growing stream, supply `pinMode: "ancestor"` and optionally `pinnedHeadSeq`. Verification checks the entire chain, including every row after the pin. A single envelope can only check equality. Inspect `headChecked` to see whether an exact pin was supplied and evaluated.

New redactions require the original signer and retain a signed commitment to the original envelope. Legacy deletion receipts have unknown origin. The optional Node witness can bind the original bytes to an independently administered clock. See [profile, migration limits and worked example](docs/witness-and-lineage-profile.md).

## Protocol Version & Package Exports

- **Protocol Identifier**: `freelife.sacp.v1`
- **Carrier Classification**: `experimental_standalone_sacp_jumbf_cose_profile` (standalone ISO/IEC 19566-5 `jumb` superbox; not yet embedded inside a C2PA 2.5 Manifest Store or validated by third-party C2PA media SDKs)
- **Package Version**: `@freelifeai/sacp@0.1.4`

| Subpath Export | Backing Module | Scope |
| :--- | :--- | :--- |
| `@freelifeai/sacp/cbor` | [`sacp/cbor.mjs`](sacp/cbor.mjs) | `RFC 8949` canonical CBOR + strict `IPLD DAG-CBOR` (Tag `42` CIDs, `float64` only) |
| `@freelifeai/sacp/jumbf` | [`sacp/jumbf.mjs`](sacp/jumbf.mjs) | Standalone JUMBF packer/parser, `COSE_Sign1` `Ed25519` (`RFC 9052` `crit`), `did:key`, `CAWG 1.1` gates |
| `@freelifeai/sacp/witness` | [`sacp/witness.mjs`](sacp/witness.mjs) | Experimental signed Merkle checkpoints over complete prefixes, Node only |
| `@freelifeai/sacp/cas_dag` | [`sacp/cas_dag.mjs`](sacp/cas_dag.mjs) | SQLite WAL `CAS` causal DAG, recursive schema digests, signed tombstones, manifest guard |
| `@freelifeai/sacp/adapters/filecoin_ucan` | [`sacp/adapters/filecoin_ucan.mjs`](sacp/adapters/filecoin_ucan.mjs) | `ucan_jwt_prototype_v0` capability DAGs, `EIP-712` digests, `WebAuthn P-256`, capability-path budget ledger |
| `@freelifeai/sacp/adapters/mozilla_cq` | [`sacp/adapters/mozilla_cq.mjs`](sacp/adapters/mozilla_cq.mjs) | `cq`-inspired local knowledge-commons prototype over verified JUMBF capsules |
| `@freelifeai/sacp/adapters/embodied_rover` | [`sacp/adapters/embodied_rover.mjs`](sacp/adapters/embodied_rover.mjs) | Deterministic simulated telemetry interlock and offline spool prototype |

## Architecture & Module Details

* **`sacp/cbor.mjs`**: Dual deterministic CBOR codec (`ignoreBOM: true` UTF-8 decoding and `TypeError` rejection of ill-formed UTF-16 lone surrogates):
  1. `encodeCanonicalCbor` / `decodeCbor`: `RFC 8949` Section 4.2.1 Core Deterministic CBOR (shortest-width floats, bytewise lexicographic encoded-key sorting across major types, `__proto__` pollution immunity, duplicate key rejection, and pre-allocation bounds) for SACP/COSE structures.
  2. `encodeDagCbor` / `decodeDagCbor` / `DagCborCid`: Strict `IPLD DAG-CBOR` profile enforcing 64-bit IEEE 754 `float64` (`0xfb`) for all floats, string-only map keys sorted by UTF-8 byte length ascending then bytewise lexicographic order, binary CID Tag `42` with `0x00` multibase prefix and strict `CIDv0`/`CIDv1` minimal-varint multihash validation, and `TypeError` rejection of `-0`, `NaN`, `Infinity`, `undefined`, non-string keys, indefinite lengths, and tags `!= 42`.
* **`sacp/jumbf.mjs`**: Standalone `ISO/IEC 19566-5:2023` JUMBF superbox packer and parser (`freelife.sacp.v1`), `COSE_Sign1` `Ed25519` signing/verification with strict `RFC 9052` Section 3.1 `crit` protected header enforcement, `W3C did:key:z6Mk...` multicodec derivation, fail-closed `trustBundle` anchoring (returning `UNTRUSTED` when `trustBundle` is omitted, with orthogonal booleans `{ signatureValid, signerTrusted, revoked, headCurrent, usePermitted }`), and canonical namespaced `CAWG 1.1` permission gates (`cawg.ai_inference`, `cawg.ai_training`, `cawg.ai_generative_training`, `cawg.data_mining`, failing closed on `constrained` unless `satisfiedConstraints` explicitly matches).
* **`sacp/cas_dag.mjs`**: Atomic SQLite WAL Compare-And-Swap (`409 CAS_CONFLICT` with visible fork logging, tested across concurrent multi-process writers) and idempotent nonce replay detection (`409 REPLAY_CONFLICT`), recursive typed JSON Schema order vs. set digests (`computeSchemaDigests`), JUMBF-authenticated lineage verification (`verifyStreamLineage`, cross-checking active SQLite projections and signed tombstone metadata), signed tombstone capsules (`tombstoneNodePayload`, logical SQLite redaction), and `evaluateShardHandoff()` (5-tuple manifest compatibility decision function).
* **`sacp/adapters/filecoin_ucan.mjs`**: Custom JWT-shaped capability-delegation prototype (`ucan_jwt_prototype_v0`, `prototype_token_digest: "sha256:..."`) walking all parent proofs in `prf` recursively as a cycle-guarded DAG, single-schema `AgentInvocation` `EIP-712` typed-data digests (verified against official Keccak-256 and Ethereum `EIP-712` `Mail` vectors, with strict `0x` 20-byte address, 32-byte digest, safe-integer `uint256`, and receipt metadata consistency checks) signed by executor `Ed25519` keys (binding `webauthn_assertion_sha256`), software-synthesized `WebAuthn P-256` test assertions (`ASN.1 DER` <-> `IEEE P1363`, canonical low-S check, and `requireUserVerification` policy propagation), explicit `attoFIL` vs. `USDFC` spend schemas, capability-path spending in memory or persistent SQLite, and 5 deterministic demo vectors in [`evidence/ucan_eip712_test_vectors.json`](evidence/ucan_eip712_test_vectors.json). Upstream UCAN 1.0 DAG-CBOR `varsig` envelopes, EVM `secp256k1` wallet signing, and hardware FIDO2 authenticator attestation are future work.
* **`sacp/adapters/mozilla_cq.mjs`**: `cq`-inspired local knowledge-commons prototype (`propose`, `endorse`/`confirm`, `flag`, proposer/moderator-scoped `revoke`, and `trustBundle`-required `query`) synchronizing on every read/write against the latest SQLite stream snapshot, rehydrating claims strictly from signature-verified JUMBF capsules, and rejecting unsigned SQLite mutations.
* **`sacp/adapters/embodied_rover.mjs`**: Deterministic simulated sensor-to-policy telemetry gate prototype binding structured JSON telemetry frames, fail-closed `NaN`/hazard interlocks, offline capsule buffering, and Layer C manifest-compatibility swap receipts.
* **`verifier/verifier.html`**: Standalone single-file offline browser verifier (`WebCrypto` only, `0` external HTTP requests) performing cryptographic signature, caveat and ordered per-selection budget evaluation with UI inputs for pinned trust bundles, expected head hashes, CAWG 1.1 uses, satisfied constraints, and archived replay timestamps.

## Installation & Quick Verification

Requires Node.js `>=24.0.0` (zero `npm install` required):

```bash
git clone https://github.com/FreeLifeAi/sacp.git
cd sacp

# Local Node suite
npm run test:node

# Release check with an installed Chrome or Chromium
SACP_REQUIRE_BROWSER=1 npm test

# Serve the standalone offline browser verifier on http://127.0.0.1:8792/verifier.html
npm run verifier
```

Plain `npm test` discovers Chrome automatically and reports any skip. Set `CHROME_BIN` to the executable if necessary. The browser suite opens the standalone file offline in a fresh profile. The local HTTP server is also checked for byte equality.

## Minimal Programmatic Usage

```js
import { generateEd25519Identity, packSacpJumbf, verifySacpJumbf } from "./sacp/jumbf.mjs";

const signer = generateEd25519Identity("Example Agent");
const trustBundle = {
  trustedSigners: [{ keyId: signer.keyId, publicKeyX: signer.publicKeyX }],
  revokedKeyIds: []
};

const packed = packSacpJumbf({
  capsule: { capsule_id: "demo-01", dag_node_hash: "0".repeat(64) },
  signer
});

const verified = verifySacpJumbf(packed.jumbfBytes, {
  trustBundle,
  requestedUse: "cawg.ai_inference"
});
console.log(verified.decision, verified.signatureValid, verified.signerTrusted);
```

See [`SECURITY.md`](SECURITY.md) for attestation threat-model boundaries (signer key control vs. physical execution honesty, offline head/revocation freshness horizons, and logical SQLite redaction vs. physical media erasure).
