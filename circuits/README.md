# Circuits

The relations of [protocol version 1](../protocol/v1), written in Circom. They are not audited, and every key made here is for tests.

| Folder | Holds |
| --- | --- |
| `lib/` | Hashes, trees, bounds, signature, encryption, records, vesting and the reward rules |
| `close/` | The daily close and the missed day: `slot.circom` judges one order, `close.circom` does the rest |
| `member/` | Collect, exit, keys and challenge, which a member proves alone, and the late award |
| `pool/` | A measurement for a later version, apart from version 1: stake, claim and tree batches for [public node totals](../assurance/pools/README.md) |
| `test/` | The tests, with their own JavaScript version of the encodings and rules |

`tags.cjs` writes `lib/tags.circom` from the profile, and `sizes.cjs` lists every circuit that is built. Each comes as `close_full` and `close_small`, `collect_full` and `collect_small`, and so on. `keys` has no sizes, so one circuit serves both. A third size, `_compact`, is that of the histories the model prepares.

The small circuits all fit one vault. [small.json](small.json) holds its sizes and every setting of that vault, in the order its constructor takes them. A proof made for other settings has another context and is refused.

The tests use the packages locked here:

```sh
npm ci --ignore-scripts --prefix circuits
export PATH="$PWD/circuits/node_modules/.bin:$PATH"
node circuits/tags.cjs --check
node circuits/test/lib.cjs     # the library, against the published vectors
node circuits/test/close.cjs   # random days, and days with one rule broken
node circuits/test/member.cjs  # the same for every other circuit
node circuits/test/model.cjs PROGRAM  # every input prepared by the model's binary
node circuits/test/pool.cjs WORK      # random histories of the pool circuits, compiled into WORK/NAME
python3 circuits/prove.py compile exit_small WORK
python3 circuits/prove.py prove exit_small WORK --cairo
```

`test/day.cjs` runs a day from the specification, apart from both the circuit and the model. A test names one step for it to get wrong, and the rest of the day follows from that. The circuit must refuse the result.

`prove.py` makes its own keys, so its proofs protect nothing. The circuits workflow proves every small circuit and verifies it in Cairo. The full sizes run only on request.

One run of the full sizes on GitHub's runners with 4 processors, 24 December 2026. Each proof was accepted in Cairo, and a changed statement was refused:

| Circuit | Constraints | Compile | Test keys | Proof |
| --- | ---: | ---: | ---: | ---: |
| `close_full` | 3,054,165 | 724 s, 15.0 GiB | 593 s | 24.2 s, 3.7 GiB |
| `award_full` | 1,429,147 | 178 s | 176 s | 10.2 s |
| `exit_full` | 149,384 | 21 s | 24 s | 1.5 s |
| `challenge_full` | 16,882 | 2 s | 6 s | 0.2 s |
| `collect_full` | 12,979 | 3 s | 7 s | 0.2 s |

One computer that knows every input made these proofs. The [capacity test](../assurance/capacity/README.md) measures three operators proving together.

## Rules for this code

- A hint (`<--`) needs constraints that leave it one value. `Quotient` does this for every division.
- A member can lock any field elements in a slot. A bad value must end in a rejection reason, never in a day without a witness. `Fits` and `Signed` accept any input for this reason. `Range` and `AtMost` do not, so their inputs must already be bounded.
- A component array has no unused place, and all its members have the same template and parameters. The joint prover misreads anything else.
