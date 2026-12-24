# Capacity

**Question:** can three operators prove a settlement day with 128 members in the hour they have for it?

**Answer:** probably yes, in about 6 minutes for the circuit tested here. The proof was measured at 128 members and took 197 seconds. The step before it, the joint witness, was measured only up to 64 members and is estimated at 2.5 minutes for 128. The final circuit has not been timed this way.

The hour is the time between `challenge_end` and `seal_end` in the daily clock of the [profile](../../protocol/v1/profile.json). The seal transaction must fit in it too.

## What was tested

One proof covers the whole day. It is made in two steps, both by three operators who each hold only a share of the private data:

1. **Joint witness:** compute every private value of the circuit. The operators exchange many messages.
2. **Joint proof:** turn those values into one Groth16 proof. The operators exchange about ten messages each.

[day.circom](day.circom) is a cost model with the shape of a full day: 8 nodes, 8 orders, 2 decisions, 19 forced exits, 8 deposits and 4 key entries. It was written for this test. It is **not** the [final circuit](../../circuits/README.md), which allows 16 deposits and 16 key entries. All data is synthetic, and every key is made for the run and protects nothing.

## Measured: the proof

23 December 2026, one run for each size. The three operators shared one GitHub machine with 4 processors and 16 GB and talked over its internal network, so there was no delay between them. The witness was computed in the clear and then split into shares, to time the proof alone. All proofs verified, and an altered output was refused.

| Members | Constraints | Joint proof | Memory, three operators together | Sent by each | Processor |
| --- | --- | --- | --- | --- | --- |
| 32 | 933,229 | 51 s | 2,879 MiB | 29.9 MB | EPYC 9V74 |
| 64 | 1,560,606 | 67 s | 4,862 MiB | 49.9 MB | EPYC 9V45 |
| 128 | 2,814,582 | 197 s | 8,991 MiB | 90.0 MB | EPYC 7763 |

The three runs had different processors, so the times do not form a clean series. The joint proof includes loading the key. With a separate process for each operator, still on one machine, 128 members took 263 s and up to 5,543 MiB for one operator.

The setup is made once for each circuit and not every day:

| Members | Setup | Most memory in use | Key |
| --- | --- | --- | --- |
| 32 | 2,420 s | 7,284 MiB | 874 MB |
| 64 | 3,374 s | 13,059 MiB | 1,549 MB |
| 128 | 12,414 s | 33,597 MiB, about half of it swap | 2,936 MB |

This was a throwaway setup by one computer, through snarkjs. The tests now make their keys [directly](../../circuits/setup.cjs), which takes about 10 minutes and under 1 GiB for a circuit of 3 million constraints. A real setup needs a ceremony, which was not timed.

## Measured: the witness

[operator/witness](../../operator/witness/README.md#measured) runs this circuit with 20 ms and 100 Mbit/s between the operators. It took 83 s with 32 members and 104 s with 64. The test machine stopped answering while planning 128, most likely for lack of memory, so **128 is not measured**.

That program sends independent work together. The released prover (co-circom 0.10.0) waits for every operation in turn, and then the delay decides everything:

| Members | Trips that wait for each other, released prover | Lowest possible with the same operations |
| --- | --- | --- |
| 3, smallest day | 131,912 | 7,706 |
| 4 | 664,892 | 8,118 |
| 32 | 1,083,336 (counted) | 8,510 |
| 64 | 1,549,794 (counted) | 8,510 |
| 128 | 2,481,979 (counted) | 8,706 |

Rows marked "counted" come from a run without the operators. The smallest day took 6 s without delay, 71 s at a round trip of 1 ms, and 1,324 s at 20 ms. The new program needs 2,967 trips for 64 members, because it also computes powers in fewer trips.

## Calculated, not measured

- **128 members, whole day: about 6 minutes.** The witness grows by 21 s from 32 to 64 members. Continuing that line gives about 146 s, with 1.1 GB sent by the busiest operator. The proof adds 197 s, and sending its 90 MB at 100 Mbit/s about 8 s. Even at several times this, the day fits in the hour.
- **128 members with the released prover: about 7 hours** at a 20 ms round trip, from waiting alone. That does not fit, so the program in `operator/witness` is required.
- **Growth:** each member adds about 19,600 constraints.

| Members | Constraints | Key | Joint proof on the same machine type |
| --- | --- | --- | --- |
| 1,000 | 20 million | 21 GB | 23 minutes |
| 10,000 | 196 million | 205 GB | 4 hours |

These two rows scale the 128 run by its number of constraints. They leave out the witness and the step up to the next power of two. Memory would be about 60 GiB and 610 GiB for three operators.

## What limits the size

1. **Delay between operators,** unless independent work is sent together. This was the first thing to break.
2. **Memory for the steps done once.** At 128 members a setup through snarkjs needs about 34 GB and planning the witness needs more than a 16 GB machine has.
3. **Powers of two.** The prover rounds the circuit up to the next one. This circuit crosses into a new size after about 91, 198 and 412 members (calculated), and memory and time then rise in a step.
4. **The record formats.** A member's position is packed in 8 bits, and the vault refuses 256 members or more. Going further needs a new version of the protocol, whatever the prover can do.

The check on Starknet does not grow with members, because the proof always has one public input. The vault's costs are in [contracts.md](../../protocol/contracts.md).

## Not known

- The time and memory of the joint witness at 128 members, and of both steps for the final circuit.
- The proof with real distance between operators, and the whole day run from start to end by separate machines.
- How much the times vary, since each size ran once.
- What happens when an operator fails or restarts within the hour.
- The cost of protecting against an operator that sends wrong messages. The protocol tested protects only against one that looks.

## Two faults in the released prover

The bytecode that co-circom 0.10.0 runs gives wrong values for some arrays of components. Ordinary circom computes them correctly. [faults.circom](faults.circom) has the smallest example of each, and `check` confirms that they still fail.

| Fault | Rule for our circuits |
| --- | --- |
| After an unused place in an array of components, later components overwrite each other's values. | Use every place of a component array. |
| When the components of one array have different templates or parameters, an input or output with several dimensions is read at the wrong place. | Give all components of an array the same template and the same parameters. |

Either can give wrong values without an error, and a proof from them should not verify. `check` therefore compares every value of two small days with ordinary circom before any long run.

## Repeat a run

On GitHub, start **Capacity measurement** by hand on any branch, or:

```sh
gh workflow run capacity.yml --ref BRANCH
```

It runs the checks first and then every size. Setup and compilation make 128 members take more than four hours. On Linux x86-64, with Rust, Node 22 and Python 3:

```sh
bash assurance/capacity/run.sh check
bash assurance/capacity/run.sh rounds --members 128 --shape contributor --nodes 8 --packed 1 --count-only
bash assurance/capacity/run.sh point --members 32 --shape contributor --nodes 8 --packed 1 --engine library --split-witness
```

`run.sh` downloads the pinned tools, builds the two programs below and removes everything at the end. Results go to `capacity-results.json`, or the file after `--out`.

| File | Purpose |
| --- | --- |
| [bench.py](bench.py) | Runs and times everything. [plan.py](plan.py) lists the sizes counted by its `sweep` mode. |
| [input.cjs](input.cjs) | Makes a synthetic day and its expected statement. |
| [joint.rs](joint.rs) | Runs three operators with one compiled circuit and one key. |
| [check.rs](check.rs), [depth.rs](depth.rs) | Compare every value with ordinary circom, and count the trips. |
| [results.json](results.json) | `timed` and `rounds` hold the runs above, all from [run 51401098070](https://github.com/csbvi/garden-zkp/actions/runs/51401098070). The other sections hold constraint counts of earlier versions of this circuit and of its parts. |
