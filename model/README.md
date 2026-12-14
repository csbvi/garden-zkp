# Synthetic accounting model

Run the model from this directory with Rust 1.96.0.

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo run --quiet --locked -- fixtures/inputs.json | cmp - fixtures/expected.json
```

The optional argument selects a pair of scenarios in the checked fixture format. Without it, the executable uses the embedded inputs. The executable exits unsuccessfully on invalid schema, noncanonical decimals, overflow or a scenario that cannot run the specified trace.

## Fixture encoding

All numeric values in JSON are unsigned decimal strings without redundant leading zeroes. Reference amounts have four decimal places. Rehearsal amounts are raw six-decimal token units. The same arithmetic runs separately on each set of integers.

Each input digest is SHA-256 over the ASCII prefix `vault/model/input/v1` and nine unsigned integers in order. Encode each in 16 bytes, most significant byte first.

1. Two opening positions, gross entry and budget, each bounded to 64 bits
2. Two offer fees in basis points, each bounded to 16 bits
3. Two scores, each bounded to 32 bits
4. Payback in basis points, bounded to 16 bits

The digest reproduces synthetic inputs. Its predictable preimage provides no hiding. It must never be used for confidential records. The grant identifier has a separate `vault/model/grant/v1` domain, followed by beneficiary, node, round, earning day, source (1 fee, 2 payback, 3 owner), adjustment flag and adjustment ID or zero in the same 16-byte encoding.

## Trace

The first two closes seed one position and transfer part of it. Day 2 accepts a third holder's entry. Day 3 reserves the budget, which settles using the immutable day 3 opening. Fees and positions follow holder order. Awards follow the first owner, three holders, then the second owner. Vesting observations use whole days since day 3 closed. Zero-activity days between observations are simulated and omitted from the journal.

Each row checks that custody equals pending deposits U, pending funding F, ledger L, outstanding tickets T and quarantined surplus Q combined. L separately counts cash, principal, pending budgets, carry, unpaid grants and local residue. The freeze branch diverges at the day 3 close. It redeems one fifth of gross entry, issues a ticket for three fifths of redemption and compares collection before and after freeze. The remaining cash exits separately. The model then verifies that a delayed settlement preserves the holder's full award.

## Scope

This local, in-memory oracle consumes authenticated, ordered instructions, authorized offer and key changes, an external clock and final score decisions in ascending node ID order. Funding targets the current day and locks its eligible nodes and offer terms. The lowest matching receipt ID anchors all confirmed reward funding for that day. A freeze reserves this funding on a no-order snapshot before any principal can exit. Node eligibility persists after retirement. An owner with no live offer earns the full award on an 800-day clock, with round zero reserved for that case. A correction requires a separately identified receipt bound to a settled day and adjustment. Omit settlement for a missing or disputed decision. A lost funding source or changed key cannot silently replace an earlier receipt. Receipt IDs and per-subject authorization IDs are separate namespaces.

The model checks economic effects, expiry by inclusive day, epochs, recipient acceptance, floors, replay and bounds. Its authorization inputs must be validated by the caller. Cryptographic validation, consensus, archival durability and real payments are outside the model. Transaction rollback uses cloned state, and all historical openings remain available in memory. Tests drop the current ledger and rebuild it from a fixed initial scenario and serialized order histories. A failure triggers operation deletion to shrink the reproducer. This checks replay in a single process. It does not measure production throughput or archival recovery.
