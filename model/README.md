# Model of protocol version 1

This Rust model runs any sequence of days under the [version 1 rules](../protocol/v1/README.md) and gives exact balances. It also writes the [test vectors](../protocol/v1/vectors.json) that the contract and the circuits are checked against. All its keys, salts and accounts are synthetic.

Run it from this directory with Rust 1.96.0.

```sh
cargo test --locked
cargo run -q --locked -- vectors > ../protocol/v1/vectors.json
cargo run -q --locked -- closes
cargo run -q --locked -- witness "seed"
cargo run -q --locked -- report "seed"
```

| Command | Prints |
| --- | --- |
| `vectors` | The published vectors. A test fails when the file is out of date. |
| `closes` | The names of the prepared closes |
| `witness NAME` | Every private input of that close as JSON, under the signal names of the `close` circuit |
| `report NAME` | Its public words, list digests, outcomes and balances |
| `inputs CIRCUIT` | The same for every step of both histories that `close`, `keys`, `collect`, `exit` or `award` proves, one per line |
| `replay` | The result of each step of the histories given on standard input. The [independent check](../assurance/README.md) uses it. |

Put `compact` before the name, or after `closes`, for the same histories in a small vault: 8 members, 3 nodes, 4 slots, 4 deposits, 8 key records, 2 forced exits, 2 decisions and a note tree of depth 6. `rules` keeps the values of the profile at that size.

## Vectors

| Key | Holds |
| --- | --- |
| `encodings` | Hashes, packing, trees, keys, signatures, encryption, and every record and statement with sample, zero and maximum values. These test hashing alone and are not consistent states. |
| `vault` | The settings behind `ctx` in the histories |
| `story` | One history from an empty vault to the last exit. Each step has its statement, and the roots and balances after it. |
| `rejections` | Closes on one state, each with four orders. They cover all nine reasons and orders that fail two checks. |
| `challenge` | An omitted order that all three operators had promised |

Under `private` are values the vault never sees. Undecided pots are the rewards of closed days that have no decision.

## Parts

| File | Does |
| --- | --- |
| `field`, `poseidon`, `jubjub` | Arithmetic, hashing and signatures. They are not constant-time. |
| `encoding` | Every hashed record |
| `rules` | The money rules and the catalog, without cryptography |
| `vault` | The same operations with their commitments, notes, markers and bulletins |
| `leaving` | What is public about a vault, and what a member proves alone from it |
| `text` | Field elements as decimal text in JSON |
| `story`, `witness`, `vectors`, `replay` | The histories and what the commands print |

After every change the rules check that the total equals all cash, LP, unpaid grants, balance notes, undecided pots, carry, residue and what was paid out.

The model does not follow the clock, except for vesting and the funding of corrections. Its caller chooses when to lock, close and freeze, and which queue entries a close takes. Deposits before a close, token balances and roles belong to the vault contract.

