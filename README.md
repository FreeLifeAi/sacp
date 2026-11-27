# Sovereign Agent Capsule Protocol (`SACP`)

**License**: `Apache-2.0`  
**Author**: Free Life AI Labs Inc. (Toronto, Ontario, Canada | https://freelifeai.com)  
**Principal Architect**: Leonid Majbits (`Leon@freelifeai.com`)  
**Runtime Dependencies**: `0` (pure Node.js built-ins `node:crypto`, `node:sqlite`, `node:http` and browser `WebCrypto`)

`SACP` is an open binary state, capability-delegation, and provenance layer for moving verifiable agent causal history, execution permissions, and physical sensor-to-actuator telemetry across models, runtimes, and hardware boundaries without relying on a vendor cloud log.

Whereas existing media-provenance libraries (`@contentauth/c2pa-web` WASM, audited reproducibly in [`evidence/adobe_c2pa_wasm_audit.json`](evidence/adobe_c2pa_wasm_audit.json)) compile static media handlers (`jpeg`, `png`, `mp4`, `pdf`) with zero append-only causal stream or capability-invocation handlers, `SACP` packs canonical `RFC 8949` CBOR state transitions inside `ISO/IEC 19566-5:2023` JUMBF superboxes (`jumd` + `cbor` + `cose` `COSE_Sign1` `Ed25519`) verified completely offline against locally pinned trust and revocation bundles.

## Architecture & Modules

* **`sacp/cbor.mjs`**: Deterministic `RFC 8949` canonical CBOR encoder and hardened decoder enforcing shortest-length integer/float encoding, lexicographic bytewise map key ordering, prototype-pollution immunity (`__proto__`), duplicate key rejection, and pre-allocation DoS bounds.
* **`sacp/jumbf.mjs`**: `ISO/IEC 19566-5:2023` binary JUMBF superbox packer and parser (`freelife.sacp.v1`), `COSE_Sign1` `Ed25519` signing/verification, `W3C did:key:z6Mk...` multicodec encoding, and locally pinned `CAWG 1.1` training/mining permission gates (`ai_inference` vs `ai_training` / `ai_generative_training` / `data_mining`).
* **`sacp/cas_dag.mjs`**: Atomic SQLite WAL Compare-And-Swap (`409 CAS_CONFLICT` with visible fork logging) and idempotent nonce replay detection (`409 REPLAY_CONFLICT`), collision-free canonical CBOR tool-schema order digests, pinned-head rollback detection, and Layer C runtime-manifest compatibility gating (separating portable semantic causal state from model/tokenizer/quantization-bound KV acceleration shards).
* **`sacp/adapters/filecoin_ucan.mjs`**: Offline capability-delegation and execution receipts bridging `W3C did:key:z6Mk...` `UCAN` chains, `EIP-712` typed-data digests, `Ed25519` executor signatures, and `WebAuthn P-256` passkey hardware assertions with strict `attoFIL` spend-cap, path-traversal, and origin-binding enforcement (conformance vectors in [`evidence/ucan_rfp3_test_vectors.json`](evidence/ucan_rfp3_test_vectors.json)).
* **`sacp/adapters/mozilla_cq.mjs`**: Cryptographically signed multi-agent knowledge commons adapter compatible with `Mozilla.ai cq` workflows (`propose`, `endorse`, `flag`, proposer-scoped `revoke`, and full-lineage verification across SQLite rehydration).
* **`sacp/adapters/embodied_rover.mjs`**: Fail-closed physical robotics custody chain binding LiDAR/thermal/optical telemetry frames, actuator commands, offline buffering, and runtime model hot-swap receipts.
* **`verifier/verifier.html`**: Standalone, zero-network single-file browser verifier (`WebCrypto` only, `0` external HTTP requests) verifying JUMBF capsules, pinned trust/revocation bundles, causal DAG rollbacks, and `UCAN` + `WebAuthn P-256` receipts offline.

## Quick Verification

Requires Node.js `v22.5+` (tested on `Node v24.21.0` with built-in `node:sqlite` and `node:crypto`; zero `npm install` required):

```bash
# Run the 39-assertion protocol & adversarial regression suite
npm test

# Serve the standalone offline browser verifier on http://127.0.0.1:8792/verifier.html
npm run verifier
```
