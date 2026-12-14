# Independent local acceptance

Run `python3 -B assurance/verify.py` at repository root with Python 3.10+ and matching Rust and Cargo 1.96.0 binaries on PATH. No RPC, keys or deployment are needed. The script builds the locked Rust package in temporary storage and removes that storage after the run. Run `cargo test --locked --manifest-path model/Cargo.toml` for the model's own checks.

The Python reviewer in [oracle.py](oracle.py) computes expectations independently from the [input pairs](../model/fixtures/inputs.json) and [public field layout](../protocol/local-v1.json). It uses arbitrary-precision integers and decimal half-up interpolation. [probe.rs](probe.rs) records observations through the public model API. [verify.py](verify.py) compares the two, the CLI and the checked trace. Each altered fixture runs in a fresh process twice. The generated scenarios use seed 401. The byte decoder consumes 16-byte big-endian limbs, starting with the least significant limb.

## Evidence at the local model boundary

These observations apply to model revision `28cb7b2` and experimental profile `local-v1`. For E01 run `python3 -B -m unittest discover -s assurance -v` with the [integration dependencies](../integration/README.md) installed. For cross-component cases see [the workflow](../.github/workflows/protocol.yml). The automated review starts from an empty synthetic ledger. Retest each case by rerunning the suite above. Test names contain the case IDs. A pass covers only the stated observation. Any missing part of a broader case keeps its verdict untested. No independent human or security review has taken place.

| Case | Verdict | Expected and observed result, or remaining check |
| --- | --- | --- |
| E01 | pass | A valid local entry succeeds. Signed attempts to buy, move, approve or redeem points fail. Cross-day evidence replay fails. The issued scores remain 11 and zero. |
| E02 | pass | Equal points pay 5,000 each with 300 and zero opening units. |
| E03 | pass | All 1,201 rates match the oracle and span 676 non-increasing durations. Both adjacent rates fail. |
| E04 | pass | Fee grants are 90 and 60 on a 1,000 entry. Rehearsal grants are 9,000 and 6,000 raw units. All journal rows match. |
| E05 | pass | Reversing two independent orders leaves the returning holder's 45-unit fee grant unchanged. Five small orders pay five units to the sole opening holder. |
| E06 | pass | Seed succeeds once, ordinary entries fail against the empty opening, and the no-offer owner earns all 10,000 over 800 days. |
| E07 | pass | Reference allocation is 8,000, 900, 600, 500 and 990,000. Both scales reconcile. |
| E08 | pass | The alternate split pays 7,500 and 2,500. An active round blocks replacement. |
| E09 | untested | The model rejects incoming reuse, excess and missing consent. Controlled [clock tests](../tests/vault.cairo) exercise locking, late seals and freeze. Real inclusion and fork timing remain untested. |
| E10 | untested | Final zero carries 11 once, then 1, then 0. The incomplete vector leaves state unchanged. Local signed disputes block finality, and [frozen corrections](../recovery/test_recovery.py) require prior funding. The [combined test](../proof/claim_test.cairo) verifies one late award against its entry checkpoint. Frozen corrections and final zero remain outside the generated Cairo proof test. |
| E11 | pass | The transferred and rotated rehearsal grant still vests 15,024 by day 122 and 50,000 by day 406. The repeated day adds zero. |
| E12 | pass | Two separate 800-day clocks give 400 and zero at the second origin. |
| E13 | pass | Splitting 10 retains one unit. Large products, out-of-range values, field bounds and length mutations exercise local arithmetic and encoding. |
| E14 | untested | Sixteen varied traces agree after process restarts. A deficit halts deposits, closes and collection with the 11-unit ticket intact. The offline test restores a later bulletin. Independent administration and real chain forks remain untested. |

## Capacity experiment

[The load test](probe.rs) runs the Rust accounting operations for 825 simulated UTC days with one funded arrival daily, eight corrections, authority rotation every 23 days and no processing on days 80–89. Every 47th score is delayed seven extra days. The driver takes the oldest eligible decision first, breaking ties by ID. Python checks every completion and its date. An unpaid 800-day grant survives through maturity. One last daily arrival is still awaiting its first eligible date.

| Completion slots per day | Eligible decisions | Processed | Eligible backlog | Verdict |
| --- | ---: | ---: | ---: | --- |
| 1 | 832 | 813 | 19 | fail |
| 2 | 832 | 832 | 0 | pass for this schedule |

The one-slot result is an intentional negative control. The [local vault](../protocol/contracts.md) has two prior score slots per close. [Foundry tests](../tests/vault.cairo) check queue order, locked inputs, atomic settlement and overdue decisions with a controlled verifier. The simulation includes corrections in the queue and suspends service for ten days. The vault handles corrections separately and can freeze after two days of overdue work. The simulation therefore establishes no outage tolerance for the contract.

The suite prints nearest-rank p50, p95, p99 and maximum nanoseconds for 825 daily samples at each setting. These samples measure debug-build model operations on one machine. They cannot establish a proof deadline. Independent replications, full node and holder capacity, witness retrieval, network traffic, memory, proof size, chain fees and confirmation tails remain unmeasured.

## Evidence beyond the model

The [joint proof and exit run](../scripts/rehearsal.py) uses the same entry statement, encrypted opening and signed receipt. It exercises payment replay and vesting after the simulated outage. This is a single-host experiment. The same disposable verification key checks two independent entries. The two verifiers check exactly the 53 close limbs, including three blinded roots. The driver still authenticates the source records, checks the private SHA-256 paths and restores the archive. The [combined test](../proof/claim_test.cairo) starts at the synthetic predecessor. One vault verifies the entry and imports the funded reserve after freeze, checking the original opening against the delayed award. Two holder proofs pay the restored third grant. The Cairo branch misses the day-three seal. The Python outage branch simulates a later sealed redemption, ticket and key rotation. Its later opening remains outside the proof.

| Check | Local evidence | Remaining requirement |
| --- | --- | --- |
| P01 | [Padding checks](test_padding.py) exercise one, three and eight recipients, fixed-length encrypted slots and new ephemeral headers. The payment leg still exposes a grant commitment. | Repeated blinded observations, access patterns, timing and boundary linkage |
| P04 | [Envelope](../scripts/test_envelope.py), [signed receipt](../integration/test_integration.py), [proof](../proof/test_entry.py) and [verifier substitution](../tests/vault.cairo) checks | All production relations, including authorization and verifiable encryption |
| P05 | Vault custody, refund, ticket and successor availability failures roll back in Foundry | Same proofs, token and authorizations on one approved instance |
| P06–07 | [Recovery tests](../recovery/test_recovery.py) reject revoked keys and stale rights, restore unseen notes and exercise late scores and share loss | Confidential successor computation, independent replacement, retrieval and long-term retention |
| P08–10 | Simulated holds default to pending and persist after restart. Quote tests exercise exact decimals and timezones. | Independent route audit, accessibility checks and participant study |

## Remaining assurance

All of the following are **untested** as end-to-end properties. Partial local demonstrations cannot settle them.

| Case | Required evidence |
| --- | --- |
| P01 | Public linkage and access-pattern trials with fixed disclosed outputs |
| P02 | Isolated and colluding operators, backups and selective failures |
| P03 | Inference under tiny cohorts, repeated probes and dominant ownership |
| P04 | Mutated proofs, pinned identities, conflicts and authenticated omissions |
| P05 | Import, refund, freeze, changed destinations and replay across real boundaries |
| P06 | Device loss, historical key access and revocation of prepared proofs |
| P07 | Offline restoration, replacement quorum, late score and complete archive loss |
| P08 | Private route failure with no public fallback or sensitive diagnostics |
| P09 | At least nine of ten participants explaining fee risk, principal, collective share and possible zero earnings |
| P10 | Assistive technology, timezone and reconnect tests against exact signed records |

The model assumes authenticated inputs. The holder controls spending, viewing and recovery authorities independently. Any two of three replicated-share processors could reconstruct a witness. Two archive signatures cannot guarantee long-term availability. Public token movements reveal amounts and destinations. Production limits, retention, recovery authority separation, active security and independent review remain open. Keep admission disabled under this profile.
