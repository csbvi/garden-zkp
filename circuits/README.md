# Circuits

The relations of [protocol version 1](../protocol/v1), written in Circom. They are not audited, and every key made here is for tests.

| Folder | Holds |
| --- | --- |
| `lib/` | Hashes, trees, bounds, signature, encryption, records, vesting and the reward rules |
| `test/` | The tests, with their own JavaScript version of the encodings and rules |

`tags.cjs` writes `lib/tags.circom` from the profile. The tests use the packages locked in `proof/`:

```sh
npm ci --ignore-scripts --prefix proof
export NODE_PATH="$PWD/proof/node_modules" PATH="$PWD/proof/node_modules/.bin:$PATH"
node circuits/tags.cjs --check
node circuits/test/lib.cjs
```

## Rules for this code

- A hint (`<--`) needs constraints that leave it one value. `Quotient` does this for every division.
- A member can lock any field elements in a slot. A bad value must end in a rejection reason, never in a day without a witness. `Fits` and `Signed` accept any input for this reason. `Range` and `AtMost` do not, so their inputs must already be bounded.
- A component array has no unused place, and all its members have the same template and parameters. The joint prover misreads anything else.
