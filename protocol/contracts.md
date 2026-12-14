# Local custody and checkpoint interfaces

The [local contract manifest](contracts-v0.2.0-local.json) pins the provisional ABIs. No protocol addresses, reviewed verifier keys or network confirmation policy have been selected. Do not fund or deploy these experimental contracts. Foundry tests use the fixed-supply token with a controlled chain ID and clock. The base Foundry suite uses controlled verifier responses. A [separate generated package](../proof/README.md) compiles these same sources with the proof toolchain. Its bounded test runs real entry, terminal award and frozen grant proofs through a single vault starting at a synthetic predecessor. The temporary adapters and keys have no deployment authority.

Run these checks from the repository root using the pinned Cairo tools.

```sh
scarb fmt --check
scarb build
snforge test
python3 -B scripts/abi.py
python3 -B scripts/protocol_abi.py
python3 -B scripts/test_verify.py
```

A reviewed change to an experimental interface may regenerate the provisional files with `python3 -B scripts/protocol_abi.py --write`. This command never rewrites the asset ABI.

## Instance and readers

[GardenVault](../abi/v0.2.0-local/GardenVault.json) takes two address and class pairs for the token and verifier, the rules hash, initial authority root, seven distinct roles, and an initial catalog. The constructor checks the chain ID, class hashes, precision and supply. Class hashes are rechecked at use. There is no dependency setter or admin payout. The external target must separately be audited for immutable code, correct keys, absence of proxies and a strict mapping from each relation to its verification key. A hash check alone cannot establish those properties.

[CheckpointReader](../abi/v0.2.0-local/CheckpointReader.json) takes the vault address and class hash plus the expected rules hash. It checks the SRC-5 read interface, instance, policy and active sequence, then consumes checkpoints in order. Each checkpoint commits to its predecessor and statement digest using Cairo Poseidon. The first predecessor is zero. The vault has no dependency on this reader.

A public observer can call `profile`, `dependencies`, `status`, `checkpoint`, `catalog_at`, `receipt_status` and `custody`. Mode codes 0 through 3 mean ordinary, paused, freeze due and frozen. Receipt codes 0 through 3 mean absent, pending, imported and refunded. Observer agreement on a successful transaction at a common accepted block, drift limits, finality depth and reorganization handling still need a separate network policy. Never treat the clock alone as off-chain finality evidence.

## Responsibilities and deadlines

| Actor | Capability |
| --- | --- |
| Payer | Deposit from the caller only. A public receipt binds the source-scoped ID, asset, amount, day and target. |
| Funder | Fund the current known opening or an issuer-approved correction to a settled day. |
| Issuer | Finalize an eligible sealed or frozen day once after its end and authorize separately identified additive corrections. |
| Catalog authority | Publish a prospective catalog commitment once and lock the ordered inbox once. |
| Guardian | Pause new exposure. Collection, freeze, authority rotation and terminal rights remain available. No resume hook exists. |
| Three replicas | Any two distinct replicas attest the same statement digest before acceptance. |
| Any submitter | Relay a valid proof, freeze when due or refund a pending deposit after freeze to its original payer. |

Time offsets in the [local profile](local-v1.json) use UTC seconds. Intake ends at 72,000. Lock runs from 75,600 until 77,400, reserving at least 1,800 seconds for challenges. An authenticated omission can challenge a lock before 79,200. An ordinary seal can succeed from 79,200 until 82,800. All upper bounds are exclusive. A seal updates custody immediately and activates economically at the next opening. A missing seal permits only a zero-inbox, zero-ticket catch-up after midnight. An unresolved authenticated challenge blocks either close. The earliest deadline among a missed close, unresolved challenge and oldest unprocessed final decision enables irreversible freeze after the configured grace period. Delayed scores without a final decision do not reset or shorten that clock.

## Verification and conservation

The immutable verifier entry is `verify(statement: Span<felt252>, proof: Span<felt252>) -> felt252`. It must verify the relation and exact statement before returning the Cairo Poseidon hash of the supplied span. Malformed output, a different hash and empty proofs revert. The return digest checks the binding between the vault and its verifier. Computing this digest without validating the proof is unsafe. The dependency must be a reviewed verifier adapter.

Relations start with the protocol tag, schema, chain, vault, token, rules hash, proof profile and kind. Kinds 1 and 2 use the 53 limbs of the close statement. `close_statement` reconstructs them from custody, the fixed catalog, ordered receipts, the decision queue prefix, current authority and proposed outputs. The receipt prefix commitment combines deposits and funding in acceptance order. A no-order proof must enforce unchanged positions and no entry fees. Kinds 3 through 8 cover ticket, frozen spend, omission, authority rotation, terminal award and terminal correction. These use separate domain-tagged Cairo serialization. See [typed interfaces](../src/protocol.cairo) and the [statement constructors](../src/vault.cairo).

Each seal or catch-up takes the first two outstanding decisions posted strictly before the day's scheduled lock at 75,600 seconds, or all eligible decisions if fewer. Posting order breaks ties. The inbox lock snapshots the queue tail. A late posting retains its original deadline and waits for the first eligible close, even if the lock ran late or never ran. Each posting sets its deadline to the block timestamp plus the fixed grace period. Verification and replica certification bind the selected prefix before the vault marks any day settled or advances the queue. Freeze preserves the oldest outstanding decision for individual terminal completion.

For the two fields below, `H` means Cairo `poseidon_hash_span` over the listed felts. Each `Dᵢ` expands in place to three felts in order, the earning day, score commitment `rᵢ` and deadline. The head is the zero-based index of the first outstanding decision or the next insertion index when empty. Both fields use low then high u128 limbs.

| Selected decisions | `score_decisions_root` | `pending_refs_root` |
| --- | --- | --- |
| 0 | 0 | `H('PENDING', head, 0, 0, 0)` |
| 1 | `r₀` | `H('PENDING', head, D₀)` |
| 2 | `H('DECISIONS', 2, r₀, r₁)` | `H('PENDING', head, D₀, D₁)` |

A closed day with an eligible catalog can receive a score even when all backing comes from carry. The proof must constrain the actual reserved amount, including zero, and consume carry at most once. Freeze also binds the current unsealed opening. Completing an ordinary decision can import only that day’s outstanding reward receipts, including zero when the budget consists entirely of carry. Corrections remain separately authorized, funded and consumed.

A close imports every confirmed receipt through the fixed cursors. New intake is disabled during the proof window. The ledger increases by the imports and decreases by newly issued tickets. Frozen completion imports only that day's outstanding rewards or the specified outstanding correction. An original ticket and a frozen spend share a single-use marker set. A partial frozen payment binds the successor commitment and its archive digest to the same statement. Two distinct replicas must attest that exact digest before marker consumption and payment. The append-only note root also commits to the verified statement digest. Missing or mismatched attestations leave the right available for retry. Tickets and fully exhausted rights require zero for both successor fields. The proof must enforce exhaustion, correct encryption, authenticated ownership and the remaining entitlement. Payments check exact sender and recipient deltas under one reentrancy guard. Unexpected surplus remains outside liabilities. A deficit blocks new custody risk and payments. The vault has no sweep.

## Limits of this harness

The catalog presently stores aggregate commitments. Node eligibility, owner signatures, round clearance, correct allocation, score completeness, challenge evidence, authenticated encryption, note continuity, marker derivation and current-key authorization depend on the corresponding proof relations. A certificate counts distinct attesters and cannot guarantee future retrieval or organizational independence. Retention enforcement and proof of valid encrypted packages remain open. Bursts can still leave deadlines unmet. The controlled tests do not establish production capacity, economic privacy or total-outage recovery.
