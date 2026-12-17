# Collaborative entry and recovery experiment

This is an isolated feasibility test for one ordinary entry per close, repeated with two different signed records. It runs a real REP3 witness computation, a collaborative BN254 Groth16 prover and two verifiers. It uses the [recovery fixture](../recovery/fixture.py) so the same entry carries a signed receipt and a retrievable, encrypted bulletin. The output is an experimental result. **Never use these keys or this relation to authorize vault payments.**

The entry command and full rehearsal always use the generated Garaga verifier directly. They accept no verifier callback or proof-fact fallback. The full rehearsal releases the two public entry proofs to the frozen-grant test only after both snarkjs and Cairo accept the matching statements and the reader imports the checkpoint.

The same compiler step checks the entry and grant R1CS fingerprints before setup. After proving, the driver checks the exported key against the digest from setup and stages only the completed proof, public signals and verification key for each trial. The private entry and grant directories are removed before their respective Garaga runs. The verifier also receives the expected public statements and any public calldata prefixes. This separation limits which files are handed to the verifier. All processes still share one host and user account.

See the [SNIP-36 benchmark](benchmark/README.md) for the single-entry cost, the upstream builtin rejection and the limits of simulated proof facts.

## Reproduce

Run from the repository root in a disposable Linux x86-64 environment. The [CI installer](../scripts/ci-tools.sh) pins native release archives by SHA-256. For a local install use equivalent binaries on PATH. Keep this generated Cairo project separate from the asset build and leave `SCARB_TARGET_DIR` unset.

```sh
python3 -m pip install garaga==2.0.0 cryptography==51.0.1 starknet-py==0.30.0 poseidon-py==0.2.0
npm ci --ignore-scripts --prefix proof
export PATH="$PWD/proof/node_modules/.bin:$PATH"
python3 -B -m unittest proof.test_entry -v
```

Use Python 3.13, Node 22 and the following dependencies. The lockfile selects bfj 7.0.2 within snarkjs's supported range. This omits an unused JSONPath dependency that pinned an [affected Underscore release](https://github.com/advisories/GHSA-qpx9-hpmf-5gmw). Recheck the dependency tree before changing the override.

| Component | Pin | Upstream license |
| --- | --- | --- |
| [coCircom](https://github.com/TaceoLabs/co-snarks/releases/tag/co-circom-v0.10.0) | 0.10.0 | MIT or Apache-2.0 |
| [Circom](https://github.com/iden3/circom) via circom2, circomlib, snarkjs | compiler 2.2.3 via 0.2.23, library 2.0.5, snarkjs 0.7.6 | GPL-3.0 |
| poseidon-lite | 0.3.0 | MIT |
| [ZK-Kit](https://github.com/zk-kit/zk-kit) eddsa-poseidon, baby-jubjub, poseidon-cipher | 1.1.0, 1.0.3, 0.3.2 | MIT |
| [Garaga](https://github.com/keep-starknet-strange/garaga/tree/e63fd40d9c462e4e0554502ddddf250d1b2aa457) | 2.0.0, exact Git revision in [Scarb.lock](Scarb.lock) | MIT |
| Scarb, Starknet Foundry, Universal Sierra Compiler | 2.22.0, 0.65.0, 2.12.0 | MIT |

`python3 -B -m proof.run` performs only the joint trial. Create `pin = proof.roots.OpeningPin()` before `fixture = recovery.fixture.rehearse(bind=pin.enroll)`. Keep the pin separate and call `proof.run.verify_entry(fixture, pin)`. It raises on failure and returns true after both verifiers pass. No new proof key, witness, input or transcript is written to the repository. Three subprocesses connect on loopback. The first Cairo build fetches dependencies.

## What was constrained

Both verifiers receive exactly the 53 unsigned, low-first limbs of the [local close schema](../protocol/local-v1.json). Each limb occupies one public input. Cairo checks each full verifier output against the corresponding unsigned 128-bit limb. The [source helper](source.cjs) and the circuit both use circomlib Poseidon over the BN254 scalar field. The driver and circuit require the five BN254 public roots to be strictly below the scalar modulus. The circuit checks their low and high limbs and subtracts them from the maximum allowed scalar with a borrow. This excludes aliases that would compare equal in the field. The vault receipt prefix and checkpoint use a different Poseidon over the Stark field.

The local driver prepares fresh opening, entry, snapshot and credential blinds and checks the source signatures and SHA-256 paths. Each private tree digest is split into unsigned 128-bit limbs, low first. The commitments have distinct domain tags. All indices below start at zero.

1. Before the day's inputs, `previous_root` commits to tag 1, opening blind, two opening positions, sequence 2, the member signing point and three independent two-field recovery keys in holder order. The driver fixes this opening before receiving any order.
2. `inbox_root` commits to tag 2, entry blind, two candidate tree limbs, eight-bit slot mask, gross deposit and 1,500 basis points. The member decrypts the disposition with this inbox in its associated data.
3. Encrypt the archive against the core record with the raw state tree in the successor position and both archive fields omitted. Insert the recovery root and archive digest. Zero positions 41 and 42 of the close vector, append three zero pads, and hash four consecutive blocks of 14 limbs each. The inner commitment hashes tag 3, opening blind, two state tree limbs, four block hashes, net, fee, both grants and dust. Separately hash tag 4, day 3, policy version 1, the two old positions, the new net position and a fresh snapshot blind. The final `next_root` hashes tag 14, the inner commitment and that snapshot. Retain the opaque inner commitment alongside the backup descriptor for terminal proof generation. The observers sign the result after the final root is inserted.

| Inputs | Constraint or check |
| --- | --- |
| Every public limb | The four block hashes bind the signed vector except the successor itself. The circuit equates its three Poseidon outputs to limbs 15–16, 24–25 and 41–42. |
| 0–11 | Protocol, schema, chain, proof profile and ordinary-close kind have fixed equalities. The reader checks the synthetic vault, token and rules. |
| 12–25 | Day determines the clock and effective date. The opening commitment includes both old positions. They sum to the previous liability. The external reader checks both offer signatures, round uniqueness and the eight-leaf SHA-256 inbox. Only the active offer contributes to the circuit arithmetic. |
| 26–40 | Exactly one new deposit, no fresh award funding and zero ticket issuance. The circuit opens the current authority with the enrollment digest, blind and member signing key. Receipt and pending preimages remain external. |
| Eight slots | Boolean masks sum to one. Each acceptance is boolean and equals its mask. The active slot takes the gross deposit and the others are neutral. The inbox commitment binds the candidate tree digest and the active slot, gross and rate. A second member signature binds the final close to this slot. The original intent and enrollment records are checked by the reader. |
| 41–52 | The next liability is the sum of original positions, new net units, two opening-holder grants and retained dust. The successor binds the state tree digest, all four blocks and those economic results. The external reader checks all three restored openings against the same bulletin, including recipient order, zero paid counters and the new position. |
| Rounding | Charge and grants satisfy exact integer floor equations. A fee remainder and its complement are unsigned 14-bit values summing to 9,999. Each grant remainder and its complement are unsigned 64-bit values summing to the strictly positive opening supply minus one. At most one unit of fee dust remains. |
| Bounds | Deposits, successor liability, positions and grants decompose into 64 bits. The positive fee and strict 15% floor imply positive bounded net. The opening sum fits by conservation. Fee and grant products and differences use at most 129 bits of magnitude, below the BN254 scalar modulus. Canonical public limb bounds and address validation run in [the encoder](../scripts/envelope.py). |

## Entry authorization, recovery and predecessor

The synthetic profile has one member, subject 3 at epoch 0, authorizing one entry in sequence 3. It requires a final signature after assembling the close. This extra signing round assumes the member is available. The [member source](authorization.cjs) signs Poseidon over tag 16, the four block hashes above, both successor limbs, the slot bit mask, net and fee. This covers all 53 limbs, including the chain, vault, offer root, current authority, prior state, deadline and recovery commitments. The original Ed25519 order and Stark offer signatures remain mandatory reader checks. Circom verifies the additional Baby Jubjub EdDSA-Poseidon signature with the pinned signing key and canonical response. Curve preimages under multiplication by eight and a nonzero x-coordinate constrain both signing and nonce points to the nonidentity prime subgroup. Only the public key, signature and derived point witnesses enter sharing. The signing seed never enters the proof.

The [recovery projection](authorization.py) has three fixed authenticated ciphertexts. Each encrypts exactly three words with the ZK-Kit Poseidon cipher. Word one is 10300 plus the holder number, followed by LP balance and unpaid fee grant. The fee grant starts at day three with duration 406 under the fixed policy. Holder three receives the incoming net and zero grant. Keys are independent, synthetic, symmetric secrets provisioned before intake. For holder i in 1 through 3 the cipher nonce is four times a fresh 126-bit value plus i. The circuit uses two circomlib PoseidonEx permutations per row to check every output and tag. The new recovery root hashes tag 17, both limbs of the original entitlement tree, the nonce seed and all twelve ciphertext words. Each replica stores the same projection. A holder can check this root and open its row without the other keys. The original archive digest still identifies the padded X25519 bulletin. Its encryption, signed availability, SHA-256 paths and correspondence with the projection are checked separately by the driver. This experimental cipher and key distribution have no independent security review. Key secrecy, entropy, nonce freshness and future retrieval remain assumptions.

Before intake the caller pins two synthetic Ed25519 observer identities. Each signs the same starting record once. The driver drops both private keys and requires both signatures under the original public keys, including the previous root, digest, ledger, sequence, day, receipt cursors and ticket balance. The Stark Poseidon digest commits to the test domain, previous sequence, receipt cursors, previous root and backed total. Foundry loads this checkpoint independently of the submitted vector. The vault reconstructs the vector from that state. Restoring a different predecessor and even attesting the changed statement must fail with the original proof. The actual checkpoint digest flows into the terminal award. This is a trusted synthetic starting point. Establishing the historical origin of the pin still requires a trusted chain observation or preceding verified transition.

The helper handles the opening and order projections separately. Each uses a separate `split-input` invocation. Each worker merges only its corresponding shares. No centralized witness is supplied to the positive run. The local driver constructs synthetic records and sees both clear projections, all local files and all worker processes. This demonstrates compatibility only. Any two replicated-share parties can reconstruct secrets. The test does not establish secrecy against its host, active manipulation, selective aborts, timing observation or backup compromise.

## Trust assumptions

| Phase | Passive observation | Active interference |
| --- | --- | --- |
| Source sharing | Each source sees its own inputs. A single isolated REP3 worker should see two of three additive shares. This machine can read them all. | A missing or truncated share aborts ingestion. A well-formed, inconsistent share could still disrupt computation. |
| Preprocessing and randomness | The same host supplies both blindings and both setup contributions. Neither setup independence nor entropy quality is proved. | A compromised setup can invalidate soundness. Discard all keys at the end of the trial. |
| Witness and proving | The three workers compute from their respective shares over loopback. Even a single observer sees timing, lengths and retry behavior. | Cross-verification checks the final proof. This supplies no guarantee against selective failure, malformed intermediate messages or disclosure by a corrupt participant. |
| Archive | The fixture encrypts separately for each recipient before proving. The driver also has all decryption keys. | The reader restores expected notes and checks archive digests. The circuit checks the three balance rows. Completeness and long-term availability of the larger bulletin remain external assumptions. |

## Verification and rejection controls

1. Compile the fixed relation independently of the inputs and print SHA-256 fingerprints of its R1CS and disposable verification key. The pinned build produces 16,251 constraints and R1CS digest `4ab704c9d8dcae8985bafb488e8489c8393b01d93f6b99813024fd03c18e7fa5`. Generate a local power-14 Powers of Tau transcript and circuit-specific contribution with fresh entropy on this host. The temporary setup has no independent trust. The circuit is independent of the fixture. The verification key changes with each fresh setup.
2. Withhold or truncate an order share before merge. Both cases must abort before proving. These are ingestion checks, with no claim of malicious-share security.
3. Use one verification key for entries in two different slots, with independent accounts, receipts, signatures and archives. In each trial check all three REP3 outputs with snarkjs. For one proof per trial, change each of the 53 public limbs in turn. All 53 altered pairing checks per trial must fail, as must exchanging whole public vectors between trials.
4. Generate the Cairo verifier from the same key. Run it twice in Starknet Foundry, compare all recovered values to the original signed statement, and reject each altered or exchanged vector. The Cairo negative checks exercise statement comparison after verification.
5. In a separate directory use **only** the published four-decimal reference sample as a clear adversarial control. Validate its witness, then edit binary witness wires for an inflated grant, non-neutral dummy, omitted order, false rejection, undercharged fee, each changed tree and each changed blind. Further mutations cover the signature, subgroup witness, enrollment, recovery keys, ciphertext, tags, nonce and entitlement tree. There are 22 binary witness controls. Two additional cases recompute the recovery root, successor and member signature after encrypting to a stranger or inflating the incoming position. The recovery constraints must reject both. Hold its public inputs unchanged. Each mutation must fail `snarkjs wtns check` against the actual compiled constraints.

## Exercising the vault

The [additional Foundry test](settlement.cairo) compiles the vault, token and independent consumer sources in the generated verifier's disposable package. This uses the proof compiler and preserves the separately pinned asset build. The [adapter](entry_adapter.cairo) calls the generated verifier and checks all 53 words before returning the vault's expected Poseidon digest. It accepts only the experimental ordinary entry profile. It cannot authorize exits.

The test seeds sequence 2, its digest and root, the ledger, deposit cursors and the reader's prior checkpoint. It transfers 255,000 test-token units to back the opening. The 100,000 deposit uses the token allowance and the vault's receipt path. The vault independently reconstructs the statement from the deposit prefix, catalog, lock, authority and proposed successor. Two test replica roles attest it. The vault must reject the bare statement digest, a valid proof from the other trial and an altered archive digest with its own attestations, preserve the pending receipt, then seal exactly once with the matching proof. The consumer waits for activation and imports the expected digest once.

The predecessor was supplied as test state. The adapter is a test-only dependency. It does not establish continuity across multiple days, correctness of private authorizations or availability. The other custody unit tests still use controlled verifier responses.

## Terminal award and payments on one vault

The [joined test](claim_test.cairo) uses the same [entry harness](settlement.cairo) and public proofs again, with three generated verification keys. It starts with a backed 255,000-unit synthetic predecessor at sequence 2. The verified entry adds 100,000. The day-three receipt adds 100,000,000 in pending funding. This branch misses the day-three seal. The test freezes at day 7, posts a final decision and completes that day once. Receipt status and custody must remain unchanged after a rejection.

The joined Foundry case combines deployments, repeated verifier calls, expiry, rejection and retry checks. It uses a 40,000,000-step aggregate test allowance. The proof job prints calldata lengths and aggregate local resources. These measurements cover the entire test, including negative cases. They cannot predict per-transaction cost or network acceptance.

The [adapter](claim_adapter.cairo) dispatches only entry, award and frozen grant proofs. For a terminal award it authenticates the previous digest and 53 entry limbs against the checkpoint supplied by the vault. The [award circuit](../recovery/award.circom) reconstructs the earning snapshot from two successor shares and combines it with the opaque inner commitment. Its output must equal the entry successor root. The issuer role posts a commitment to the statement prefix, deadline, blinded input binding, entry root, quorum, budget and context limbs. This fixture relies on a trusted driver to authenticate the score and construct the issuer input. The adapter checks the budget and binds the masked results, third grant commitment and archive digest to the award root. Two replica roles attest the exact statement. Correct encryption remains an external check.

The award uses a power-12 setup and 3,340 constraints. Its R1CS SHA-256 is `c9d33cad313818d9d856c13e6fc7f67a91783b1df153aec603fefb25274a48f9`. See the [public signal layout](../recovery/README.md#delayed-award-proof) for assumptions and disclosure.

## Frozen grant proof

The [grant circuit](claim.circom) has a separate power-12 setup and verification key. The joined run takes the amount, serial, start, duration and paid counter of the restored grant. The [holder](claim.py) uses a synthetic credential derived before the outage from tag 15, a secret blind, the two enrollment digest limbs and the two signing point coordinates. The authority root commits to tag 6, subject 3, that credential and epoch 0. The entry reader checks the enrolled spending and view keys. The withdrawal circuit proves knowledge of the credential. The holder retains that credential during the outage. The grant circuit has 4,024 constraints and R1CS SHA-256 `9d0899fabe544b455a9e5b4bd5c5ca3916c505316d8b367d8070c6cb0eed56be`.

The public inputs include all 26 words of the kind-4 payment statement. The two public outputs are the committed note and an authorization commitment. The [adapter](claim_adapter.cairo) compares the entire statement and requires canonical roots. The private credential opens the authority commitment and binds the destination, amount, clock, archive and other payment fields through the authorization commitment. The vault supplies the current authority and enforces clock and mode.

The circuit constrains whole days, the original 125–800 day duration and the remaining entitlement. For total grant A and cumulative payment P, it requires P times duration to be at most A times the lesser of elapsed whole days and duration. A nonzero remainder forces a successor with the same beneficiary, grant and origin, the updated paid counter and a derived serial. At exhaustion the successor must be zero. The public marker uses the low 128 bits of a canonical domain-separated BN254 Poseidon hash of the serial, chain and vault. This experimental marker differs from the Python simulator's Stark hash.

The first payment opens the award statement in the vault's note accumulator and verifies the same grant commitment as the award. Two replica attestations are required for the change. The second payment opens the accumulated change using the earlier statement digest and the award anchor. After the two payments, 100,355,000 − 15,024 − 34,976 = 100,305,000 units remain backed. No other grant is spendable through this test adapter. The harness checks time, repeated payments, altered destination, wrong predecessor and exact balances. The proof uses a holder-local witness. The protocol's signatures, rotation under the enrolled authority, general membership paths and correct encryption of the change are outside this relation. The public note can link the two payments. This adapter supports only the bounded test case.

## Remaining work

A complete state transition, authenticated chain history and security review are required. The entry circuit does not prove the legacy signature formats, SHA-256 trees, the full X25519 bulletin, independent availability, a hidden scoring calculation, a prior-day award, arbitrary slot actions, spent markers or the exit relation. The example closes day two without funding. The following day receives new funding. The second offer has no opening LP. The joined proof covers one unsealed funded day and one beneficiary after the entry. The Python rehearsal separately simulates a later redemption, ticket collection, principal exit and authority rotation. The isolated test verifier cannot substitute for a reviewed, independently generated, immutable vault verifier. No production privacy, resource budget, network finality or deployment is established.
