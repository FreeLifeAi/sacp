# Security Policy and Attestation Threat Model

## Reporting a Vulnerability

Please report suspected cryptographic, parser, state-continuity, or authorization vulnerabilities privately by email to:

- **Security Contact**: `Contact@freelifeai.com`

Include a minimal reproduction script or byte fixture, the affected Node.js or browser version, and the commit SHA or release tag tested. Please allow coordinated triage and patch publication before public disclosure. We acknowledge security reports within 3 business days.

## Supported Versions

| Version | Supported | Runtime Floor |
| :--- | :--- | :--- |
| `0.1.2` | Yes | Node.js `>=24.0.0`, Evergreen Browser `WebCrypto` |
| `0.1.0` - `0.1.1` | Superseded by `0.1.2` | Upgrade required |

## Explicit Cryptographic and Operational Threat-Model Boundaries

Callers integrating `SACP` must account for the following verification boundaries:

1. **Signer Key Control vs. Physical Execution Honesty**:
   Valid `COSE_Sign1` `Ed25519`, `EIP-712` typed-data digest, or `WebAuthn` `P-256` signatures prove only that a holder of the verified private key signed the exact canonical bytes presented. Cryptographic signatures over software-constructed receipts do not by themselves prove that an untrusted host executed a specific model binary honestly, that physical sensors or actuators were un-spoofed at the hardware layer, or that no out-of-band network or filesystem side effects occurred outside the signed record.

2. **Offline Trust Roots, Stream Head Freshness, and Revocation Horizons**:
   Both `verifySacpJumbf()` and `verifier/verifier.html` fail closed (`UNTRUSTED`) when no `trustBundle` is supplied. When running offline, signature, revocation, and rollback checks are strictly relative to the caller-supplied `trustBundle` (`trustedSigners`, `revokedKeyIds`, optional `expiresAtIso`) and `expectedHeadHash` / `pinnedHeadHash`. Without an externally anchored head hash and a fresh revocation snapshot, an offline verifier cannot detect whole-tail stream withholding (truncating the newest suffix of capsules) or key compromises occurring after the pinned trust bundle was issued.

3. **Logical SQLite Tombstone Redaction vs. Physical Media Erasure**:
   `SacpCasDag.tombstoneNodePayload()` replaces stored capsule payloads in SQLite with a signed tombstone JUMBF capsule (`sacp.tombstone.v1`) so hash-chain continuity remains verifiable after retention deletion. Updating SQLite rows performs logical store redaction only; it does not sanitize historical SSD flash pages, uncheckpointed WAL segments prior to checkpoint/vacuum, OS swap files, filesystem snapshots, or external backups.

4. **Standalone Carrier, Browser Verifier, and Capability Prototype Scope (`v0.1.2`)**:
   - `SACP_CARRIER_STATUS` is `experimental_standalone_sacp_jumbf_cose_profile`: capsules pack `jumd`, `cbor`, and `cose` boxes inside an ISO/IEC 19566-5:2023 `jumb` superbox using a project UUID, rather than a full C2PA 2.5 Manifest Store validated by third-party C2PA media SDKs.
   - `sacp/adapters/filecoin_ucan.mjs` implements `ucan_jwt_prototype_v0` capability chains, single-schema `AgentInvocation` EIP-712 digests signed by executor Ed25519 keys, stateful in-process capability-path `ExecutionBudgetLedger` tracking (in Node; `verifier/verifier.html` performs stateless cryptographic and caveat evaluation only), and software-synthesized `P-256` WebAuthn test assertions in repository fixtures (not hardware-attested FIDO2 authenticators or upstream UCAN 1.0 `varsig` envelopes).
   - `sacp/cas_dag.mjs` `evaluateShardHandoff()` is a deterministic 5-tuple manifest compatibility decision function, and `sacp/adapters/embodied_rover.mjs` is a deterministic simulated telemetry and safety-policy gate prototype.
