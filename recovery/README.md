# Offline recovery rehearsal

Run `python3 -B -m unittest discover -s recovery -v` from the repository root with the [proof toolchain](../proof/README.md#reproduce). The recovery suite uses Node, circom2, co-circom and snarkjs in addition to the [integration dependencies](../integration/README.md). Use `recovery.fixture.rehearse()` for the entry fixture. Its `.public["statement"]` has the signed observation of the close containing the recovery root and digest of its actual bulletin. Keep the rest of that disposable object local. It includes test keys and witnesses.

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

## Delayed award proof

The [entry fixture](fixture.py) commits the three day-3 positions before the redemption. Its snapshot is a BN254 Poseidon hash of tag 4, day 3, policy version 1, the ordered positions and a fresh random scalar. Each of the four private scalars has an independent random slope over the same field. The fixture encrypts evaluations at indices 1, 2 and 3 under three different X25519 keys. The archive core binds the snapshot, recipient keys and exact ciphertext digests. The [joined run](../scripts/rehearsal.py) checks that the same descriptor survives the simulated outage.

1. The driver authenticates the complete signed score vector and any correction in Python. It selects two distinct matching successor keys and ciphertexts. Each [splitter process](shares.py) decrypts one row and feeds four canonical scalars to its own co-circom split-input call in a separate temporary directory. A third call splits the private scores, fresh score salt, seven independent random output pads, the third grant serial and the opaque inner commitment from the entry. Each REP3 worker merges just its own fragments from the three sources.
2. The [circuit](award.circom) interpolates at zero for one of the three ordered pairs of indices. It recomputes the blinded snapshot. A tag-11 Poseidon hash commits to the salt and two scores. A tag-12 hash commits to the ordered pads and serial. A tag-14 hash of the inner commitment and snapshot must match the sealed entry root. The stand-alone allocation controls use an inner value of zero and cannot export a proof for custody. Tag 5 binds the snapshot, score and pad hashes, budget and two low-first 128-bit limbs of the terminal archive context. The context covers the frozen bulletin, authority epoch, signed decision digest, budget, adjustment and funding receipt IDs. The driver recomputes the expected binding from the original snapshot, authenticated scores and fresh randomness.
3. Each node takes the floor of its score-weighted budget. A zero score total carries the whole budget. The first node assigns one fifth to LP and the balance to its owner. The second has no LP. Each holder takes the floor of its historical share of the first pot. The circuit bounds scores to 32 bits and positions, budget and quotients to 64 bits. Both the remainder and its complement to the denominator minus one must be nonnegative and bounded. Products fit in 130 bits.
4. The circuit adds one private pad to each amount modulo the BN254 scalar modulus. Three loopback workers compute a shared witness and Groth16 proof. The [driver](award.py) checks agreement, the expected binding and all three proofs with snarkjs against a separate disposable power-12 setup. The circuit has 3,340 constraints. A tag-10 commitment covers subject 3, the serial, the third allocation, paid amount zero, start at day 4 and 406-day duration. Only after those checks does the driver subtract the pads, check unsigned bounds and conservation, encrypt five grant packages and request replica attestations. Failure leaves the reserve pending. No plaintext allocation fallback exists. The clear oracle in the fixture supplies test expectations and seeds the separately settled correction case.

| Public signal indices | Value |
| --- | --- |
| 0–2 | Masked holder grants in historical order |
| 3–4 | Masked owner grants in node order |
| 5–6 | Masked global carry and local residue |
| 7 | Commitment to the third grant |
| 8 | Combined binding |
| 9 | Entry successor root |
| 10–11 | Selected successor indices |
| 12 | Budget |
| 13–14 | Low and high context limbs |

The first ten signals are full BN254 scalars. The tests repeat one allocation with the same context and compare all 15 public signals. Each masked amount, the grant commitment and the binding must change while the recovered amounts stay fixed. The tests also exercise all three successor pairs, an authenticated row inconsistent with the snapshot, a substituted private score, lost or duplicated keys, swapped grants that conserve value, a final zero, a correction and nonzero carry and residue. Setup material and trial files live in disposable directories.

## Limits

This is a single-host experiment. The driver checks signatures, encryption, archive commitments and custody arithmetic in Python. The Python terminal simulates all payouts. The [Cairo test](../proof/claim_test.cairo) reuses the verified entry and delayed award, freezes without an intervening seal and pays the third grant from actual test-token funding. Its credential binds the original enrollment. Rotation and the intervening ticket remain in the Python branch, which has a separately generated spending key. The sender's recomputation is a plaintext test relation and cannot prove encrypted coverage to an outside verifier. The sample exit authority is separately enrolled in the bulletin. Rotation checks a signature from the replacement spending key and an X25519 challenge response before any state mutation. It rejects a low-order, noncanonical, duplicate or previously used view key. Initial enrollment and secure credential backups remain unverified.

**Disclosure.** The driver authenticates plaintext scores and learns every grant. The proof signals expose the budget, successor indices, shared entry root, grant commitment and archive context reference. The grant commitment links the payment to this award. A single worker receives its fragments and the masked public vector. The driver must generate independent pads and salt on every attempt. Reusing a pad exposes the difference between two amounts. Anyone with the pads and public vector can recover grants, whose ratios can reveal historical proportions or even exact positions when the total is known. This host generates the initial fixture, controls all keys and can inspect all files. Two successor keys or two colluding REP3 parties can reconstruct the opening. Replicas need no successor keys. The proof checks the opening against a pinned commitment. The joined proof constrains the snapshot to the entry positions. It cannot establish the legitimacy of the seeded predecessor, ciphertext creation, signer independence or delivery. All verification uses local test tools.

Independent operation, confidential score delivery, malicious-party security, processor replacement and share refresh, authenticated key erasure and bounded witness refresh remain unverified. Loss of all opening shares leaves known exits available and the pending budget locked. This bounded sample confers no release or confidentiality assurance.
