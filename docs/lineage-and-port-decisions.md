# Why 0.1.4 orders by grant

The baseline is Free Life AI Labs Inc. SACP 0.1.3, commit `af743c05e64af1612a7ad40f5431c9298c1e9897`. The existing memory ledger already debited each capability on a verified path. Across two processes it had two different memories. In the browser a valid envelope could bypass the adapter altogether.

Romo's agentic commerce draft orders receipts by issuer and stream. That preserves each issuer's history. Two independent executors can both emit a valid first receipt against one grant. A common budget scope makes those two spends compete for a slot. The chain construction itself is familiar. The new rule couples that slot to authority, an asset, conserved allocations or a pinned witness, and an exact debit. This is a local experimental profile with no claim of interoperability or priority. [Romo draft 01, sections 12.5 and 12.6](https://www.ietf.org/archive/id/draft-romo-scitt-agentic-commerce-receipts-01.html#section-12.6)

Offline slices use the escrow principle of dividing rights before replicas operate independently. This profile fixes the allocation in one signed root. It has no rights-transfer or replica merge algorithm. [Balegas et al., Extending Eventually Consistent Cloud Databases for Enforcing Numeric Invariants](https://arxiv.org/abs/1503.09052)

A legacy proof DAG permits an existential choice of path. Two auditors could select different debit paths depending on remaining balances. Budgeted grants therefore require one capability per hop and a single parent. Shared grants allow multiple hops under the existing proof limits. Offline grants support one distribution hop. Extending offline distribution would require a conserved partition at every split.

Node and the browser share the source in [budget.mjs](../sacp/budget.mjs). After edits run `node verifier/sync.mjs --write`. The suite rejects a stale inline copy or stale verifier receipt. The browser file remains self-contained. SQLite starts a write transaction before any ledger read. This serializes writers to one database. A disconnected replica does not share that ordering. [SQLite transactions](https://www.sqlite.org/lang_transaction.html#deferred_immediate_and_exclusive_transactions)

The transport demands canonical JWT spellings because the digest addresses the exact token text. [RFC 4648 section 3.5](https://www.rfc-editor.org/rfc/rfc4648.html#section-3.5)

This release uses the existing portable Node 24 and WebCrypto paths. No platform-specific daemon, external service or Windows or Mac key store is required. The distribution belongs to Free Life AI Labs Inc. Leonid Majbits set the architecture, the Gemini Operator Lab defined the integration and verification goals, and OpenAI Codex implemented and tested this candidate.
