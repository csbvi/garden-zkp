# Public node totals, private owners

**Question:** if the totals of every node are public, can each member prove their own stake and claim, without anyone settling for all of them?

**Answer: yes, on a local network.** A stake or a claim costs about 52 million gas, whatever the number of members. A member proves it alone. Time on a phone is **not measured**.

This is an experiment for a later version. It is not part of [version 1](../../protocol/v1), not reviewed and not deployed. Every key is made for the run and protects nothing.

## How it works

- **Public:** each node's G, LP and held fees, and one running number for each Zone. The contract brings them forward once a week.
- **Private:** who owns a position, its LP and its locked part. The chain holds only a hash of each note.
- **A stake or claim** uses one note up and makes a new one. The proof shows that the old note is in the tree, how much of it has unlocked since, and that the new note holds the rest.
- **New notes wait in a line.** Anyone can move up to 256 of them into the tree with one proof. It needs no secret.
- **Nothing to back up but the secret.** A new note follows from the secret and the public events. Notes made for someone else would need an encrypted memo, for which every call has room.
- **Anyone can submit a member's proof.** It fixes the node, amount and destination.

The contract never hashes a list in BN254. The proof gives a digest of the list, the contract derives a random point from it with Starknet's own hash, and both evaluate the list at that point ([words.cairo](contract/src/words.cairo), `Words` in [note.circom](../../circuits/pool/note.circom)). **This is new here and needs an independent review.**

## Measured

29 December 2026, on a GitHub runner with 4 processors and starknet-devnet 0.12.0. Gas is L2 gas in millions for the whole transaction. All rows of the last run are in [results.json](results.json).

| Action | New account | Old account |
| --- | ---: | ---: |
| Stake from private cash | 51.9 | 140.1 |
| Claim to a wallet | 51.6 to 52.0 | 139.3 to 139.4 |
| Claim to private cash | 51.7 | 139.6 |
| Carry a position over several changes of Zone | 50.0 | 139.4 |
| Stake from a public wallet, no proof | 6.1 | 10.8 |
| Bring one node a week forward | 4.3 to 5.4 | 4.6 to 5.6 |
| Add 1 note to the tree | 48.7 | 138.3 to 138.4 |
| Add 256 notes | 59.1 | 148.7 |
| Add 32 weekly records | 55.3 to 56.1 | 145.1 to 145.7 |

An old account has a class from before Sierra 1.7.0. Starknet charges everything it calls at a higher rate. Someone with a new account can submit the proof instead.

| Circuit | Constraints | Witness | Native proof, 4 processors | JavaScript, 1 thread, both |
| --- | ---: | ---: | ---: | ---: |
| Stake | 19,567 | 0.2 s | 0.2 s | 4.1 s |
| Claim | 49,684 | 1.3 s | 0.5 s | 9.1 s |
| Add 32 records | 39,103 | 0.4 s | 0.4 s | 8.0 s |
| Add 256 notes | 84,226 | 0.4 s | 0.8 s | 14.4 s |

The runners differ. On the slowest one a claim took 1.9 s, 0.6 s and 11.3 s.

The contract has 34,504 of the 81,920 bytecode felts allowed, 42%.

## Checked

- The run plays one member through a stake, three changes of Zone, a refresh and three claims, next to 32 nodes. After each week and claim, the contract's totals must equal those of a [separate version of the rules](../../circuits/test/pools.cjs).
- The contract refuses a claim of one atom more, another wallet, node, marker, note or root, and a second use of the same note.
- Random histories compare the circuits with the separate version and with an exact ledger. Nobody is ever paid more than the ledger allows. Broken inputs, such as a hidden change of Zone or a better price, are refused.

## Not known

- **Proving time and memory on a phone.**
- **Real network cost,** because this is a local network. Fees also depend on the gas price of the day.
- **What the operator's own claim and an award to a hidden recipient cost.** Neither is built.
- **Many members at once.** Every new note writes to the same line, and this was not tested under load.
- **Security.** The same author wrote the circuits, the contract and the checks.

A node with few members hides little, because its public amounts can point to one person.

## Repeat it

Start **Pool measurement** on GitHub, or install the tools listed for the [daily program](../../operator/daily/README.md) and run:

```sh
python3 -B assurance/pools/measure.py WORK
```
