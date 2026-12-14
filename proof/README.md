# Collaborative entry experiment

This is an isolated feasibility test for one ordinary entry per close, repeated with two different signed records. It runs a real REP3 witness computation, a collaborative BN254 Groth16 prover and two verifiers. It uses the [recovery fixture](../recovery/fixture.py) so the same entry carries a signed receipt and a retrievable, encrypted bulletin. The output is an experimental result. **Never use these keys or this relation to authorize vault payments.**

## Reproduce

Run from the repository root in a disposable Linux x86-64 environment. The [CI installer](../scripts/ci-tools.sh) pins native release archives by SHA-256. For a local install use equivalent binaries on PATH. Keep this generated Cairo project separate from the asset build and leave `SCARB_TARGET_DIR` unset.

```sh
python3 -m pip install garaga==2.0.0 cryptography==51.0.1 starknet-py==0.30.0 poseidon-py==0.2.0
npm ci --ignore-scripts --prefix proof
export PATH="$PWD/proof/node_modules/.bin:$PATH"
python3 -B -m unittest proof.test_entry -v
```

Use Python 3.13, Node 22 and the following dependencies.

| Component | Pin | Upstream license |
| --- | --- | --- |
| [coCircom](https://github.com/TaceoLabs/co-snarks/releases/tag/co-circom-v0.10.0) | 0.10.0 | MIT or Apache-2.0 |
| [Circom](https://github.com/iden3/circom) via circom2, circomlib, snarkjs | compiler 2.2.3 via 0.2.23, library 2.0.5, snarkjs 0.7.6 | GPL-3.0 |
| poseidon-lite | 0.3.0 | MIT |
| [Garaga](https://github.com/keep-starknet-strange/garaga/tree/e63fd40d9c462e4e0554502ddddf250d1b2aa457) | 2.0.0, exact Git revision in [Scarb.lock](Scarb.lock) | MIT |
| Scarb, Starknet Foundry, Universal Sierra Compiler | 2.22.0, 0.65.0, 2.12.0 | MIT |

`python3 -B -m proof.run` performs only the joint trial. `proof.run.verify_entry(fixture)` accepts an existing `recovery.fixture.rehearse()` object. It raises on failure and returns true after both verifiers pass. No new proof key, witness, input or transcript is written to the repository. Three subprocesses connect on loopback. The first Cairo build fetches dependencies.

## What was constrained

The first 53 public inputs are the unsigned low-first limbs of the unchanged [local close schema](../protocol/local-v1.json). The experiment adds three public BN254 scalars in order, for the opening, order and result. These are separate from the signed envelope. [The source helper](source.cjs) calculates the expected commitments before sharing, after setup. The circuit recomputes them using BN254 circomlib Poseidon. Both verifiers compare all 56 inputs. The Cairo harness loads each expected value as two 128-bit limbs and rejects a high limb on the first 53 values. No scalar is reduced modulo the Stark field.

The local driver is trusted to identify and check the sources. The vault has no independent way to authenticate those extra commitments. Letting a prover choose them would allow unrelated inputs. The 53 envelope limbs are partitioned in order into four 14-element blocks with three zero pads at the end. All indices below are zero-based. Each private source chooses a fresh 192-bit blind. Tags 1, 2 and 3 separate commitments.

| Inputs | Constraint or check |
| --- | --- |
| Every public limb | Blocks 0 and 1 enter the opening commitment. Blocks 2 and 3 enter the order and result commitments respectively. Commitments are compared against the separate source expectations for each trial. No aliasing via a single field-sized reduction of a 256-bit word. |
| 0–11 | Protocol, schema, chain, proof profile and ordinary-close kind have fixed equalities. The reader checks the synthetic vault, token and rules. |
| 12–25 | Day determines the clock and effective date. The opening commitment includes both old positions. They sum to the previous liability. The external reader checks both offer signatures, round uniqueness and the eight-leaf SHA-256 inbox. Only the active offer contributes to the circuit arithmetic. |
| 26–40 | Exactly one new deposit, no fresh award funding and zero ticket issuance. Full receipt, pending and authority roots are bound to the fixture. Their preimages are outside this circuit. |
| Eight slots | Boolean masks sum to one. Each acceptance is boolean and equals its mask. The active slot takes the gross deposit and the others are neutral. The order commitment binds slot, gross, 1,500 bps and its public chunk. The signed intent and recipient enrollment are verified outside Circom. |
| 41–52 | The next liability is the sum of original positions, new net units, two opening-holder grants and retained dust. The result commitment binds net, fee, both grants, dust and the final chunk. The external reader checks all three restored openings against the same bulletin, including recipient order, zero paid counters and the new position. |
| Rounding | Charge and grants satisfy exact integer floor equations. A fee remainder and its complement are unsigned 14-bit values summing to 9,999. Each grant remainder and its complement are unsigned 64-bit values summing to the strictly positive opening supply minus one. At most one unit of fee dust remains. |
| Bounds | Deposits, successor liability, positions and grants decompose into 64 bits. The positive fee and strict 15% floor imply positive bounded net. The opening sum fits by conservation. Products and differences use at most 129 bits of magnitude, below the BN254 scalar modulus. Canonical public limb bounds and address validation run in [the encoder](../scripts/envelope.py). |

The helper handles the opening and order projections separately. Each uses a separate `split-input` invocation. Each worker merges only its corresponding shares. No centralized witness is supplied to the positive run. The local driver constructs synthetic records and sees both clear projections, all local files and all worker processes. This demonstrates compatibility only. Any two replicated-share parties can reconstruct secrets. The test does not establish secrecy against its host, active manipulation, selective aborts, timing observation or backup compromise.

## Trust assumptions

| Phase | Passive observation | Active interference |
| --- | --- | --- |
| Source sharing | Each source sees its own inputs. A single isolated REP3 worker should see two of three additive shares. This machine can read them all. | A missing or truncated share aborts ingestion. A well-formed, inconsistent share could still disrupt computation. |
| Preprocessing and randomness | The same host supplies both blindings and both setup contributions. Neither setup independence nor entropy quality is proved. | A compromised setup can invalidate soundness. Discard all keys at the end of the trial. |
| Witness and proving | The three workers compute from their respective shares over loopback. Even a single observer sees timing, lengths and retry behavior. | Cross-verification checks the final proof. This supplies no guarantee against selective failure, malformed intermediate messages or disclosure by a corrupt participant. |
| Archive | The fixture encrypts separately for each recipient before proving. The driver also has all decryption keys. | The reader restores expected notes and checks archive digests. Correct encryption, completeness and long-term availability remain external assumptions. |

## Verification and rejection controls

1. Compile the fixed relation before reading the inputs and print SHA-256 fingerprints of its R1CS and disposable verification key. The pinned build produces 4,019 constraints and R1CS digest `bc85cb1c9ebc7a1a1da23ac3a829f8d84c4e3decb2b47c9f87576d732a9e512c`. Generate a local power-12 Powers of Tau transcript and circuit-specific contribution with fresh entropy on this host. The temporary setup has no independent trust. The circuit is independent of the fixture. The verification key changes with each fresh setup.
2. Withhold or truncate an order share before merge. Both cases must abort before proving. These are ingestion checks, with no claim of malicious-share security.
3. Use one verification key for entries in two different slots, with independent accounts, receipts, signatures and archives. In each trial check all three REP3 outputs with snarkjs. For one proof per trial, change each envelope limb and each commitment in turn. All 56 pairing checks per trial must fail, as must exchanging whole public vectors between trials.
4. Generate the Cairo verifier from the same key. Run it twice in Starknet Foundry, compare all recovered values to the original signed statement and source expectations, and reject each altered or exchanged vector. The Cairo negative checks exercise statement comparison after verification.
5. In a separate directory use **only** the published four-decimal reference sample as a clear adversarial control. Validate its witness, then edit binary witness wires for an inflated grant, non-neutral dummy, omitted order, false rejection and undercharged fee. Hold its public inputs unchanged. Each mutation must fail `snarkjs wtns check` against the actual compiled constraints.

## Remaining work

The source checks remain outside the proof. A separate security review and an authenticated binding to the vault are required. The circuit does not prove signatures, SHA-256 trees, AEAD correctness, independent availability, a hidden scoring calculation, a prior-day award, arbitrary slot actions, spent markers or the exit relation. The example closes an unfunded award day. It must never borrow a later score to prove that entry. The second offer has no opening LP. No award is processed by this circuit. The isolated test verifier cannot substitute for a reviewed, independently generated, immutable vault verifier. No production privacy, resource budget, network finality or deployment is established.
