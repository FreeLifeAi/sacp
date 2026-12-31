# Security Policy and Attestation Threat Model

## Reporting a Vulnerability

Please report suspected cryptographic, parser, state-continuity, or authorization vulnerabilities privately by email to:

- **Security Contact**: `Contact@freelifeai.com`

Include a minimal reproduction script or byte fixture, the affected Node.js or browser version, and the commit SHA or release tag tested. Please allow coordinated triage and patch publication before public disclosure. We acknowledge security reports within 3 business days.

## Supported Versions

| Version | Supported | Runtime Floor |
| :--- | :--- | :--- |
| `0.1.4` | Yes | Node.js `>=24.0.0`, Evergreen Browser `WebCrypto` |
| `0.1.0` - `0.1.3` | Superseded by `0.1.4` | Upgrade required |

## Explicit Cryptographic and Operational Threat-Model Boundaries

Callers integrating `SACP` must account for the following verification boundaries:

1. **Signer Key Control vs. Physical Execution Honesty**:
   Valid `COSE_Sign1` `Ed25519`, `EIP-712` typed-data digest, or `WebAuthn` `P-256` signatures prove only that a holder of the verified private key signed the exact canonical bytes presented. Cryptographic signatures over software-constructed receipts do not by themselves prove that an untrusted host executed a specific model binary honestly, that physical sensors or actuators were un-spoofed at the hardware layer, or that no out-of-band network or filesystem side effects occurred outside the signed record.

2. **Offline Trust Roots, Stream Head Freshness, and Revocation Horizons**:
   For envelopes, both `verifySacpJumbf()` and `verifier/verifier.html` fail closed (`UNTRUSTED`) when no `trustBundle` is supplied. When running offline, signature, revocation, and rollback checks are strictly relative to the caller-supplied `trustBundle` (`trustedSigners`, `revokedKeyIds`, optional `expiresAtIso`) and `expectedHeadHash` / `pinnedHeadHash`. Without an externally anchored head hash and a fresh revocation snapshot, an offline verifier cannot detect whole-tail stream withholding (truncating the newest suffix of capsules) or key compromises occurring after the pinned trust bundle was issued.

3. **Logical SQLite Tombstone Redaction vs. Physical Media Erasure**:
   `SacpCasDag.tombstoneNodePayload()` replaces stored capsule payloads in SQLite with a signed tombstone JUMBF capsule (`sacp.tombstone.v1`) so hash-chain continuity remains verifiable after retention deletion. Updating SQLite rows performs logical store redaction only; it does not sanitize historical SSD flash pages, uncheckpointed WAL segments prior to checkpoint/vacuum, OS swap files, filesystem snapshots, or external backups.

4. **Standalone Carrier, Browser Verifier, and Capability Prototype Scope (`v0.1.4`)**:
   - `SACP_CARRIER_STATUS` is `experimental_standalone_sacp_jumbf_cose_profile`: capsules pack `jumd`, `cbor`, and `cose` boxes inside an ISO/IEC 19566-5:2023 `jumb` superbox using a project UUID, rather than a full C2PA 2.5 Manifest Store validated by third-party C2PA media SDKs.
   - `sacp/adapters/filecoin_ucan.mjs` implements `ucan_jwt_prototype_v0` capability chains, single-schema `AgentInvocation` EIP-712 digests signed by executor Ed25519 keys, ordered admission against an in-memory or file-backed store (the browser uses one fresh ledger per selection), and software-synthesized `P-256` WebAuthn test assertions in repository fixtures (not hardware-attested FIDO2 authenticators or upstream UCAN 1.0 `varsig` envelopes).
   - `sacp/cas_dag.mjs` `evaluateShardHandoff()` is a deterministic 5-tuple manifest compatibility decision function, and `sacp/adapters/embodied_rover.mjs` is a deterministic simulated telemetry and safety-policy gate prototype.


## Clock, redaction and witness boundaries

A monotonic signer can still lie. Verify the full archive with `timestampPolicy: "strict"` if clock consistency matters. The last authenticated parent is the only time comparison on append. A future claim can stall that stream. The writer never advances the clock artificially. Keep policy evaluation time, validity windows and local revocation state separate from historical existence.

A transition pin identifies a body, which omits the envelope signer, use assertions and validity window. A follow pin accepts any verified descendant of that body. To compare exact envelopes, retain the signed checkpoint digest and the witness key through a separate channel. An omitted or older checkpoint can otherwise go unnoticed.

New local redactions require the original signing key. The signed origin in a tombstone is the redactor's assertion. Only previously retained evidence can corroborate the original signer or envelope after deletion. A legacy tombstone cannot provide that evidence. Treat redacted slots as unavailable for content, authorization and replay of application decisions. Metadata and commitments remain visible and may be linkable.

The optional [witness](docs/witness-and-lineage-profile.md) trusts a separately pinned key, clock and declared uncertainty. An operator controlling two keys can control both clocks. The profile supplies no independent lower bound, proof of absence, global view, availability guarantee or key history. It cannot establish who hosted the data or at what time it was deleted. The offline browser does not verify these checkpoints.


## Capability budget operations

Use a private, durable SQLite file on one host. The witness must have one authoritative, non-rollback history. Independent replicas of a witness key can double-sign. Protect WAL and backups, coordinate restores, and retain fork evidence separately. A shared witness countersigns a validated admission. It cannot vouch for external payment or prove that no other head exists. Check the application decision and the [budget status](docs/capability-budgets.md) before authorizing any effect. The lower-level JUMBF functions verify envelopes only.

Treat pins, evaluation time, witness authority, ledger and all verification options as trusted application configuration. Never spread an untrusted input object into those options. Deny by default on any result other than a fully authorized `ALLOW`. Require an independently provisioned budget scope when accepting legacy grants from the same issuer would be unsafe. Grant reissuance creates a new accounting domain. Keep the original scope through rotation or reconcile outstanding balances externally before switching.

Signed root tokens in exported proofs disclose their grant and facts. Local tombstones cannot recall exported proofs. Budget observations, nonce digests, debits and fork history survive payload redaction. They require independent access control and retention policies.
