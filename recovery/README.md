# Offline recovery rehearsal

Run `python3 -B -m unittest discover -s recovery -v` from the repository root with the [integration dependencies](../integration/README.md). Use `recovery.fixture.rehearse()` for the entry fixture. Its `.public["statement"]` has the signed observation of the close containing the recovery root and digest of its actual bulletin. Keep the rest of that disposable object local. It includes test keys and witnesses.

## Recovery inputs

| Right | Surviving material | Local checks |
| --- | --- | --- |
| Cash or LP | Enrolled view key, latest bulletin, recovery root, current spending key | Restore an authenticated opening, consume its serial once and archive any change before committing payment. |
| Ticket | The same material and fixed amount and destination | One marker and one payment path across freeze. A failed transfer leaves the right available. |
| Grant | Original amount, paid counter, start and duration in the authenticated package | Cumulative whole-day vesting. Each change retains those fields, advances paid and replaces the serial. |
| Future award | Two matching successor shares of the earning opening, issuer decision and signed score paths, original budget | Verify the full eligible vector. Allocate to the historical opening regardless of current LP. Preserve global carry and local residue separately. |
| Correction | Original decision, signed additive adjustment, separately observed synthetic funding receipt | Match day, basis, amount and both unique IDs. Accept funding only before the intake cutoff against an already settled day. Import the frozen receipt once. |
| Device loss | Pre-existing recovery key and backup of old view material | Sign an epoch change. Old spending requests fail immediately. Future changes use the new view key. Historical decryptions cannot be revoked. |

## Experiment

The entry and following opening cover three holders, two owners and a dormant subject. The third holder goes offline after commissioning a redemption and withdrawal. The next package replaces 85,000 LP with 65,000 LP, 8,000 cash and a 12,000-unit payable ticket. No original processor object or plaintext account table survives in the returned outage scenario. Tests use a pinned archive descriptor, independent test roles and separate member keys.

Each complete download contains eight 1,084-byte slots. The sender re-encrypts each package against the enrolled X25519 recipient with the same ephemeral material to detect substitutions in the local test. The encrypted payload binds a blinded membership path and the core result. The archive digest binds the exact padded bytes. Two of three preselected Ed25519 replica keys must attest the same core, tree, archive and retention through the last unpaid obligation, including mature unclaimed grants. Retrieving a previously accepted archive needs one surviving valid copy and the original certificate. Replicas cannot regenerate lost packages. Successor and award bulletins are fixed-size append-only deltas. This rehearsal keeps all of them in memory.

The second opening activates at the start of day 4. In the simulated missing-close case the earliest freeze is the end of day 4 plus the [profile's grace period](../protocol/local-v1.json), day 7. The [vault](../protocol/contracts.md) separately enforces earlier deadlines for challenges and stalled decisions. Terminal time cannot move backwards. The tests compare both ticket orderings with the [checked model](../model/fixtures/expected.json), exercise a complete principal exit before a late score, claim 15,024 at day 122 from the original earning close and collect the final 34,976 at maturity after rotating keys.

The correction test uses a separate branch. Day 3 is already settled at the day 5 opening. A signed approval and a funding observation must match the exact day, decision, adjustment ID, receipt ID and amount before intake closes. After freeze, the only permitted correction draws on that preconfirmed receipt. The late-score branch has no such funding.

## Limits

This is an inspectable local oracle. It verifies signatures, encryption, commitments and custody arithmetic in Python. Payouts are simulated. It cannot authorize the Cairo verifier. The sender's recomputation is a plaintext test relation and cannot prove encrypted coverage to an outside verifier. The sample exit authority is separately enrolled in the bulletin. Rotation checks a signature from the replacement spending key and an X25519 challenge response before any state mutation. It rejects a low-order, noncanonical, duplicate or previously used view key. Initial enrollment and secure credential backups remain unverified.

The threshold experiment encrypts a degree-one sharing of the frozen opening for three predesignated successor keys. Any two can reconstruct it. No replica needs a decryption key. One process controls the test roles and reconstructs plaintext for allocation. Independent operation, confidential resharing and processor replacement, distributed score processing, authenticated key erasure and bounded witness refresh remain unverified. All surviving shares can be lost without preventing known exits, but the pending budget then remains locked. The sample exercises a single exit subject, an imported day budget and one synthetic settlement. It confers no release or confidentiality assurance.
