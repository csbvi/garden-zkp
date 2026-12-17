# One entry through Garaga and SNIP-36

**Keep direct verification for the local experiment.** The same 53-limb entry passes Garaga and emits the expected virtual message in Foundry. Its executed arithmetic fails the shipping transaction prover's admission check. No recursive proof, accepted proof fact, native latency or demonstrated savings exist for this entry. Do not advance it to Sepolia.

## Run it

Use the [proof environment](../README.md#reproduce) on Linux x86-64 with curl and Rust 1.96.0. The [benchmark job](../../.github/workflows/protocol.yml) installs the same dependencies as the other proof jobs. From the repository root run

```sh
python3 -B -m proof.benchmark.guard
python3 -Bu -m proof.benchmark
```

The first command is the minimal reproducer. It downloads one SHA-256-pinned Rust source file and compiles the [upstream predicate](https://github.com/starkware-libs/sequencer/blob/148de44521b49e32c5a675e287572768932cc99e/crates/starknet_transaction_prover/src/proving/prover.rs#L31-L72) verbatim with a small enum and command-line harness. Zero counts pass. One instance of **any** of `range_check96`, `add_mod` or `mul_mod` fails. The second command measures the actual dispatch and wrapper separately, passes both counter sets through the same function and requires matching rejections. Missing or changed evidence stops the run. A green test here means the incompatibility reproduced.

The script generates a new power-14 setup, one verification key and two independent synthetic orders. The second valid proof serves only as a substitution control. It checks all three REP3 workers' outputs in snarkjs. Garaga receives only the public verification key, completed proof and public limbs. The script destroys the private directory before running Foundry. The Rust predicate receives only four integer counts. Never reuse these disposable keys or submit the synthetic invocations.

## Historical measurements before the authorization and recovery extension

The table below uses the original power-13 circuit. The current [entry relation](../README.md#entry-authorization-recovery-and-predecessor) uses different constraints, a separately pinned opening and fresh keys. Rerun the comparison to measure it.

[Reference run](https://github.com/csbvi/garden-zkp/actions/runs/49500422952/job/152389322757) on 15 December 2026 at `66d4321a12a90c32015607b8b95eb7c07a175e28`, based on `13ddfc967dbaf23594f80c158e48192799d2f2f6`. GitHub-hosted Ubuntu 24.04 x86-64, four logical CPUs, Intel Xeon 6975P-C, Python 3.13.18, Node 22, coCircom 0.10.0, Circom 2.2.3, snarkjs 0.7.6, Garaga 2.0.0, Scarb 2.22.0, Foundry 0.65.0 and USC 2.12.0.

| Route | Local result | Consumer arguments + facts | Partial L2 gas | Illustrative STRK |
| --- | --- | ---: | ---: | ---: |
| Direct Garaga | Sealed once, 17.163 s first trial | 2,676 + 0 | 185,789,966 | 0.5574 |
| SNIP-36 V2 | Blocked before recursion | Unknown on an accepted proof | Unknown | Unknown |
| Injected facts only | Parser and state simulation | 14 + 9 | 82,681,253 hypothetical | 0.2480 hypothetical |

- **Common cost once per route.** One 15.3426 s synthetic entry including source checks, sharing, joint witness, joint proof and three snarkjs checks, then 1.3805 s calldata generation. The 724-byte proof JSON and 848-byte canonical limb vector produced 2,663 Garaga felts. Virtual publish takes another 55 felts for the statement and span lengths. A native total would add virtual execution, recursion, verification and consumption to the same 16.7231 s. There is no outer proof size or timing.
- **Direct seal.** First call 0.4395 s, two warm repeats 0.4556 and 0.4393 s, reusing the same proof in freshly seeded vaults. Totals are sums of measured phases. Timing brackets only the call with two FIFO reads and ~1 ms host polling. First and warm refer to the generated package build cache. Complete test processes took 22.2369, 1.9079 and 1.9090 s. Single seal 172,088,846 L2 gas, including 159,240,794 for the adapter. The simulated seal cost 7,563,493 before proof and calldata charges.
- **Excluded.** Circuit compilation 6.6867 s, setup 108.1234 s, generation 1.8489 s, alternate control 16.4804 s, test deployment and all rejections. Largest child peak RSS over the run was 3,474,124 KiB (3.31 GiB). This is a per-process high-water mark. Aggregate concurrent worker RAM was not measured.
- **Compatibility evidence.** The isolated verifier test took 949,156 VM steps with two library calls including UniversalECIP. The publish test with fixture setup took 1,018,285 steps and emitted one message. Both used exactly 364,658 `range_check96`, 39,940 `add_mod` and 39,030 `mul_mod` instances. Isolated publish was 159,326,334 L2 gas. These are Foundry measurements, without a virtual OS trace.

The job records SHA-256 fingerprints of the R1CS, VK, proof and canonical statement. Setup and blindings change per run. Compare variants inside each run. Do not compare two independently randomized proofs as though they were identical.

The direct subtotal adds the single-call [Foundry gas report](https://github.com/foundry-rs/starknet-foundry/blob/v0.65.0/docs/src/testing/gas-and-resource-estimation.md) for `seal` to 5,120 L2 gas per argument felt. The nested adapter is included. A hypothetical proof-bearing seal adds 75,000,000 L2 gas and charges the 12 outcome words, length, one marker and nine facts. [Pinned constants](https://github.com/starkware-libs/sequencer/blob/148de44521b49e32c5a675e287572768932cc99e/crates/blockifier/resources/blockifier_versioned_constants_0_14_4.json) and [proof charging](https://github.com/starkware-libs/sequencer/blob/148de44521b49e32c5a675e287572768932cc99e/crates/blockifier/src/fee/resources.rs#L336-L361) govern this estimate. Neither subtotal prices storage changes, account framing, signatures, validation, fee transfer, OS overhead, L1 data, operator hardware or finality. The displayed STRK scenario uses an illustrative [3 gFri per L2 gas](https://docs.starknet.io/learn/protocol/fees). There was no RPC fee quote or transaction.

The [local clock](../../protocol/local-v1.json) allows sealing from 79,200 inclusive to 82,800 exclusive, a 3,600 s window. This one synthetic entry fits locally. Replica availability, queueing, retries, block inclusion and confirmation remain unmeasured. A daily cutoff guarantee needs all of them.

## Where proving stops

The [backend](https://github.com/starknet-innovation/snip-36-prover-backend/tree/779f8d258b5d81643906a7f258f72552574a0b1a) is v1.4.2, deps-v16. It pins sequencer `148de44521b49e32c5a675e287572768932cc99e` and the V2 recursive prover at [e0035ffc](https://github.com/starkware-libs/proving/tree/e0035ffc8e08da270b8cb4a71f3708af70c2c775). Stock and the [memory-optimized port](https://github.com/starknet-innovation/snip-36-prover-backend/tree/779f8d258b5d81643906a7f258f72552574a0b1a/vendor/low-memory-prover) encounter the same check **before** recursion. The separate proving-utils runner at `0a97f45a15809e7b5a821b7adc49212af7b399f1` does not select that verifier.

The [virtual OS](https://github.com/starkware-libs/sequencer/blob/148de44521b49e32c5a675e287572768932cc99e/crates/apollo_starknet_os_program/src/cairo/starkware/starknet/core/os/virtual_os_output.cairo) processes one successful Cairo 1 invoke over reference state. Its [dispatcher](https://github.com/starkware-libs/sequencer/blob/148de44521b49e32c5a675e287572768932cc99e/crates/apollo_starknet_os_program/src/cairo/starkware/starknet/core/os/execution/execute_syscalls__virtual.cairo) permits library calls, storage reads, execution info and sending a message. Deploy, replace-class, get-block-hash, MetaTxV0 and nested proof facts are excluded. Any future trial would need the generated verifier and UniversalECIP already declared in the reference state. Only the real-chain consumer reads the historical block hash.

The backend defaults to 117,440,512 virtual L2 gas. Explicit bounds must cover the measured publish call plus account overhead. The execute and validation caps are 1,110,000,000 and 100,000,000 Sierra gas. The pinned gateway allows 5,000 calldata-plus-fact felts and 480,000 proof bytes. A class, block, call trace or proof that fits one limit can fail another.

This is an execution-based preflight. No synthetic RPC state tree, virtual OS PIE or outer proof was fabricated. Foundry establishes positive builtin usage inside the verifier. Additional OS work cannot erase it. The transaction runner would return `UnsupportedBuiltins` before calling `privacy_recursive_prove`. [Upstream tests](https://github.com/starkware-libs/sequencer/blob/148de44521b49e32c5a675e287572768932cc99e/crates/starknet_transaction_prover/src/proving/prover_test.rs#L237-L340) also describe an experimental large prover. Its ignored tests on selected builtins give no acceptance evidence for this combined workload. The released runner never selects it. The [sequencer head checked](https://github.com/starkware-libs/sequencer/blob/690cc6a84045528a2285e74a9ec339bb02b58c9b/crates/starknet_transaction_prover/src/proving/prover.rs) also retains the exclusion.

**Upstream change needed.** Support these three builtins together in the transaction prover, through a validated large-prover route or equivalent constrained bootloader or recursive-circuit support. Keep the guard until the unmodified target verifier accepts the full virtual execution and reconstructed output, including negative controls. Recheck program, registry, proof size, gas and the complete cutoff before considering a separately authorized trial.

## What the consumer checks

[VirtualEntry](native.cairo) checks the sender and chain, then calls the same entry function as [EntryVerifier](../entry_adapter.cairo). The generated class commits to the VK. The actual message spy verifies the source, destination, count and payload. The consumer independently reconstructs the [message hash](https://github.com/starkware-libs/sequencer/blob/148de44521b49e32c5a675e287572768932cc99e/crates/starknet_os/src/io/virtual_os_output.rs) as Stark-field Poseidon over the following words.

```text
[source, destination, 4, ENTRY_V1, virtual_sender, generated_class, Poseidon(statement)]
```

The adapter reads exactly nine words from the v3 execution-info syscall. It pins the source address and class, sender, verifier, reference number and config, and compares the reference hash with the consumer's block-hash syscall. All addresses, block data and config are synthetic. This one-reference harness has no update or deployment path.

```text
[PROOF2, VIRTUAL_SNOS, program_hash, VIRTUAL_SNOS0, block, block_hash, config, 1, message_hash]
program_hash = 0x1c7be3225dfb33359b3ba9ffbe1542b7da27879b6d89f47b967e512463fd324
```

The adapter accepts only the pinned vault as caller and checks the chain and vault limbs. The [existing vault](../../src/vault.cairo) rebuilds the statement from the current prefix, root, sequence and locked state, enforces the clock and quorum and advances custody and history atomically. There is no parallel spent set. [Controls](controls.cairo) inject facts only to exercise this parsing and state logic.

| Test boundary | Result in the reference run |
| --- | --- |
| Direct vault | Rejected another valid order under the same key, a modified archive with attestations and replay. The real reader consumed the activated checkpoint once. |
| Virtual message producer | A wrong sender, the other valid proof and an altered public limb failed without emitting a message. |
| Simulated consumer | Missing facts, all nine mutated fact positions, all seven altered message words including verifier and caller, an extra message, a non-vault caller, wrong chain, stale root, deadline equality and missing quorum failed. The quorum case exercises failure after the parser returns. |
| Atomicity | Rejected seals preserved the current statement, pending receipt, sequence and custody. Both fixtures sealed the same expected sequence-3 digest from predecessor 72 and the same statement. Ledger 355,000, uncredited deposits zero. Replay failed. |

A real trial also needs independent evidence that the pinned source and constructor configuration were in the authenticated reference state. The current source class check alone cannot establish historical identity.

The additional `direct_requires_proof` control injects the matching nine facts into the direct adapter and attempts to seal using the fact marker alone. The pending receipt, statement, sequence and balances must survive rejection. The same vault then has to accept the original Groth16 proof and store the expected checkpoint.

## Other implementations

- [Optimized Rust](https://github.com/starknet-innovation/proving/releases/tag/starknet-v0.14.4-pf.1) released `4956275cf3094aab8046f7fa94580cf4926f1cd0` against `2b495a36d57a4bd754cdfa1c2b5bda8d92b37ec3` with nightly-2026-01-15. Its published recursive and Cairo proof bytes and output preimages matched their corresponding stock artifacts. The release reports upstream verification. The byte check below independently compares the archived files. It compares the release fixture only. The released base differs from the target V2 pin. The development heads checked were [upstream](https://github.com/starkware-libs/proving/tree/1f551cc506eb9f25e61c513962aed06eed173c43) and [fork](https://github.com/starknet-innovation/proving/tree/5ed02f27fa7a406e45e70f3476cdeee411eb0000). No fork speedup is inferred.
- [Stwo Zig](https://github.com/starknet-innovation/stwo-zig/tree/98a1d626598796a51f50ee7f51bde892068d25e7) advertises Stwo-Cairo 1.2.2 CPU and Metal parity. Its [CPU recursion integration](https://github.com/starknet-innovation/stwo-zig/blob/98a1d626598796a51f50ee7f51bde892068d25e7/src/integrations/circuit_cpu/README.md) targets `5a7c5ede4299c91a61df19a07cba4f7502c14230` and test registries. No supported end-to-end PROOF2 route for this virtual OS and workload was established. No CPU or Metal comparison was run. [Proof-size research](https://github.com/starknet-innovation/starks.provably.fast/tree/43021f56ab0c81a610824f15e694c6c697d01613) supplies no alternative verifier here.

```bash
(
  set -eu
  d=$(mktemp -d)
  trap 'rm -rf -- "$d"' EXIT
  cd "$d"
  curl -fsSLo gate.tgz https://github.com/starknet-innovation/proving/releases/download/starknet-v0.14.4-pf.1/release-gate-evidence.tar.gz
  echo '705c116dc371397bcf925ee7c5ae54b38b9ea7f2b7393141f24a0448865f8a94  gate.tgz' | sha256sum -c -
  for mode in recursive cairo; do
    for file in proof.bin output_preimage.json; do
      tar xOf gate.tgz "reference/$mode/$file" > reference
      tar xOf gate.tgz "candidate/$mode/$file" > candidate
      cmp reference candidate
      sha256sum reference
    done
  done
)
```

**Trust boundary.** Three local REP3 processes demonstrate compatibility only. The host sees the synthetic sources and any two parties can reconstruct. The disposable setup provides no production soundness assurance. The extended entry covers one final member signature, three encrypted balance records and continuity from a locally pinned opening. Original record signatures, the full archive, independent availability, chain history and a complete daily transition remain external. Wrapping preserves those gaps and adds the [phase-one consensus and prover assumptions](https://community.starknet.io/t/snip-36-in-protocol-proof-verification/116123). Do not rely on outer zero knowledge or Ethereum verification for them.
