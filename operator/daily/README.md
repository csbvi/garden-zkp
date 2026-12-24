# Daily program

Runs a version 1 vault day by day with real proofs, on one computer. It takes the members' orders, locks the day, computes the close with the [model](../../model), stores the bulletin with three replicas, gets it attested, proves it and submits it. It also posts scores and pays late awards after a freeze.

**For development only.** The program holds the keys of every role and sees all data. The proving keys are made by whoever builds them, so their proofs protect nothing. It runs only against a local network with test keys.

## Run the whole story

You need Rust 1.96, Node 22, Python 3.13, `garaga==2.0.0` from pip, Scarb 2.22, and these on the `PATH`: `circom` 2.2.3 (named by `CIRCOM`), `snarkjs`, `rapidsnark` 0.1.0 and `starknet-devnet` 0.12.0. On an x86 Linux runner the repository's scripts install them:

```sh
npm ci --ignore-scripts --prefix circuits
export PATH="$PWD/circuits/node_modules/.bin:$PATH"
bash circuits/tools.sh
bash scripts/ci-tools.sh cairo
bash operator/daily/tools.sh "$RUNNER_TEMP/bin"
python -m pip install 'garaga==2.0.0'
```

Then one command builds what is missing and runs everything:

```sh
bash operator/daily/story.sh BUILT
```

`BUILT` is a folder outside the repository. The first build makes the proving keys and takes several minutes. The story starts its own network, on port 5077, and prints one line per step with the gas and the proving time. The [workflow](../../.github/workflows/program.yml) does the same on GitHub.

The story covers an empty vault, enrolment, deposits, funding, a seed, an entry, a transfer, a redemption, late scores, a claim, a withdrawal, a missed day, a day that a member contests, a key change, a forced exit, a correction, a freeze, late awards and everyone's exit. After each step the vault's roots, totals and token balance must equal the model's. At the end every unit is counted. It also checks that

- the first day, a day with a claim, a withdrawal and late scores, a missed day, a contested day, a day with a forced exit and a correction, and the late awards end the same when the program is stopped at every lasting change
- a wrong proof, another amount, another destination and a repeated collection are refused
- members leave with their backup and one good replica, and hear plainly when no replica is left

## Run it by hand

```sh
python3 operator/daily/build.py BUILT
cd operator/daily
cargo run -- network RUN BUILT ../../circuits/small.json   # start and deploy
cargo run -- run RUN                                       # the program, until stopped
cargo run -- time RUN 3600                                 # move the clock
cargo run -- stop RUN
```

`RUN` then holds everything:

| Path | Holds |
| --- | --- |
| `network.json` | Addresses and test keys of every role |
| `place.json` | Where the vault is, for the [member tool](../../kit/README.md) |
| `intake/` | What members send, and the answers |
| `office/` | What the operators decide: funding, terms and scores |
| `replica-0/` to `replica-2/` | The published bulletins and slot lists |
| `journal/` | What the program must remember |

Put a file in `office/` and the program acts on it once:

| File | Example |
| --- | --- |
| `funding/DAY.json` | `8000000` |
| `catalog/DAY.json`, before that day starts | `[{"Round": {"node": 0, "owner": 0, "seeder": 1, "number": 1, "fee": 2000, "payback": 2000}}]` or `[{"Phase": {"node": 0, "phase": 2}}]` |
| `scores/NAME.json` | `{"day": 20834, "points": [1, 0, 0, 0], "correction": null}`. An amount in `correction` makes it a funded correction. |

Owners, seeders and points go by member position, counted from 0. `fee` and `payback` are in hundredths of a percent. `payback` is the backers' part of what the owner earns, from 1000 to 5000, and 2000 when left out. Both are fixed while the round runs.

## How it works

`Program::step` looks at the chain and the journal, does the one thing that is due and returns. Nothing else is kept in memory, so it can stop anywhere.

- **State.** `state.rs` applies the vault's events to the model, with the inputs of each close from the journal. After new events it compares every root and total with the vault.
- **Same work, same result.** All random values follow from one secret and a name. A close that is computed again after a stop gives the same bulletin. A replica refuses a second bulletin with the same attempt value.
- **One transaction, once.** `journal.rs` stores the hash before sending. After a stop it looks for that transaction, and sends again only with the same nonce, so at most one can happen.
- **First come, first slot.** Requests are answered in the order of their file times. Copy or restore a running folder with its times (`cp -pR`): a member's orders have rising numbers, and one that comes after a later one is not carried out.
- **Missed days.** A day that was not locked or sealed in time, or that a member contested, is closed without orders once it is over.
- **Bad requests.** A request that cannot be read, or an order that no close could open, is refused before it takes a slot. The model decides which orders fit, in `Vault::admits`. Orders from anyone but an active member with the current keys are refused too.

Every transaction is simulated first. The network charges gas like a public one, for which `network.rs` corrects how it reads the version of a class. The program refuses to send from an account class older than Sierra 1.7.0. The local accounts use the published OpenZeppelin account in `account/`.

| File | Does | Later |
| --- | --- | --- |
| `kit/src/intake.rs` | Takes requests | Private intake |
| `state.rs` | Computes closes and awards | Shared between three operators |
| `kit/src/prover.rs` | Makes proofs | Joint proving |
| `kit/src/archive.rs` | Stores bulletins | Replica servers |
| `kit/src/chain.rs` | Sends transactions | |

Sizes and times come from the vault's `profile()`. The names of the circuits follow from them, so the full size needs only its circuits and another settings file.
