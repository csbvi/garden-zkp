# Member tool

Everything a member does with a version 1 vault: join, pay in, place orders, read their balance, get paid and leave. All secrets stay on the member's computer, and every proof is made there. The library is for apps, and `kit` is a command line on top of it.

**For development only.** It has not been audited. The proving keys of this repository are for tests.

## Use

```sh
cargo build --release --locked --manifest-path kit/Cargo.toml
```

`kit` without arguments lists every command. It needs `node`, `rapidsnark` and `garaga` on the `PATH` for proofs, and these folders:

| Option | Folder |
| --- | --- |
| `--backup FILE` | The member's own file |
| `--archive FOLDER` | A replica's folder. Repeat it to name several. |
| `--circuits FOLDER` | What `operator/daily/build.py` made |
| `--intake FOLDER` | Where the operators take requests |

With a [local network and the daily program](../operator/daily/README.md) in `RUN`:

```sh
kit new RUN/deployment.json ACCOUNT --backup me.json   # then type the account's key
kit enrol --backup me.json --circuits BUILT --intake RUN/intake
kit deposit 5000000 --backup me.json --archive RUN/replica-0 --intake RUN/intake
kit show --backup me.json --archive RUN/replica-0
kit order order.json enter 0 1000000 --backup me.json --archive RUN/replica-0
kit send order.json --backup me.json --intake RUN/intake
```

`order` prints a quote before anything is sent: the fee, the principal that can be redeemed one for one, the backers' part of the owner's earnings, and how long it vests. Those earnings may be zero. A seed or a transfer also needs `kit sign order.json` from the node's owner or the recipient.

Orders count for one day. An order that misses the day's lock expires, and nothing is charged.

`send` keeps the operators' signed promises in `order.json.promised`. If they lock the day without that order, cancel the day with

```sh
kit contest order.json.promised --backup me.json --archive RUN/replica-0 --circuits BUILT
```

This works until the challenge window ends, one hour after the scheduled lock. Nobody's order counts on a cancelled day, and nothing is charged. An order that is in the locked slots cannot be contested.

## The backup

The backup file holds one seed, the account and where the vault is. Every other secret follows from the seed, also after a key change. **Whoever has the file has the money, and nobody can replace it.**

To read a balance or leave, the tool needs the backup, a Starknet node and one replica folder with undamaged bulletins. It checks every bulletin against the chain, so the folder does not have to be trusted. If one is damaged or missing it tries the next. If no folder has a bulletin, the tool says that it is unrecoverable: without it nobody can compute the member's proofs.

## Leaving

| The vault | Command |
| --- | --- |
| Runs, and the operators take orders | `order … withdraw`, then `collect` after the close |
| Runs, but the operators refuse orders | `forced-exit`. The next close must turn the whole account into a ticket. Then `collect`. |
| Is frozen | `leave` pays tickets, waiting deposits, the account and all vested rewards. Rewards that still vest are listed with their date. Run `leave` again after it. |

`rewards` pays vested rewards directly at any time, except between the day's lock and its seal.

## Parts

| File | Does |
| --- | --- |
| `wallet.rs` | Rebuilds what the member has from the backup, the chain and an archive |
| `actions.rs` | Quotes, orders, deposits, contests, exits |
| `member.rs` | The backup and the keys of each epoch |
| `archive.rs`, `intake.rs`, `chain.rs`, `prover.rs` | The replicas, the operators, the network and the prover |
| `protocol.rs`, `felts.rs`, `catalog.rs` | The vault's types, their encoding and each day's terms |

Hashes, notes, vesting and witnesses come from the [model](../model), and nothing of it is written twice.
