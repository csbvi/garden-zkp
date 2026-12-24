# Garden ZKP

Garden ZKP is a vault protocol for Starknet that keeps balances private and proves every change to them. Members deposit a token, put it behind **nodes**, earn, and withdraw. Once a day, one zero-knowledge proof settles everything that happened. The vault contract accepts a new state only with a valid proof, and members can leave with a proof of their own.

> **Experimental and unaudited. Do not deploy the vault or send it anything of value.** Only a [test token](deployments/README.md) is live, on Starknet Sepolia. See [Status](#status).

## What it does

**The vault** holds the tokens and stores commitments to the private state: roots, queues and totals. It does not publish individual balances, orders or scores.

**A member** holds one recovery seed, and every key derives from it. An account has a cash balance and one balance for each node.

**A node** is a place in the network that members can put funds behind.

- Its terms are public before the day they apply to, and cannot change while its round is running.
- Nobody can put funds behind a node until its owner and its first member have both signed.
- Members enter a node, move their balance to another member, or redeem it at par.
- An entry fee of 8% to 20% goes to the members already behind that node.

**Rewards** come from money paid into the vault for that day. The proof divides it by a private list of scores. When a node's owner earns, 10% to 50% goes to the members behind the node, in proportion to their balances. Each round fixes its own percentage when it opens. Rewards vest over 125 to 800 days.

## How a day settles

```mermaid
flowchart LR
  O[Members sign orders] --> L[Order list is locked]
  L --> C[Omissions can be challenged]
  C --> P[Operators prove the day]
  P --> R[Replicas confirm they hold the records]
  R --> V[Vault verifies and updates]
```

1. **Order.** A member signs once, before the lock. The order is valid for that day only.
2. **Lock.** The vault records a commitment to the full list. Nothing the proof depends on can change after this.
3. **Challenge.** A member whose promised order was left out can prove it, without revealing the order. That cancels the list.
4. **Prove.** Three operators produce one proof covering every account, whether or not it was used that day.
5. **Confirm.** Two of three replicas confirm that they hold the encrypted records members need to recover.
6. **Verify.** Anyone can submit the proof. The vault builds the public statement from its own storage, verifies the proof, and checks that no money appeared or vanished.

If a day ends without a proof of its orders, it is settled with none. Deposits, rewards and exits are still processed.

## Security by design

The protocol assumes that any single party can fail or misbehave.

| Threat | Defence |
| --- | --- |
| Someone invents money or edits a balance | The proof ties every change in the private accounts to the change in the total. The vault checks that total against the tokens it holds. |
| An operator rejects a valid order | The proof computes the reason for every rejection, so a false one cannot be proven. |
| Operators ignore a member | A forced exit goes through the vault. Every daily proof must serve the first requests in that queue. |
| Operators disappear | After a two-day grace period anyone can freeze the vault. Members then withdraw with their own proofs. |
| Records are withheld | The vault refuses a new state until two replicas confirm that they hold its records. |
| An administrator turns hostile | The vault has no owner, no upgrade and no administrator withdrawal. A pause cannot stop exits or move a deadline. |
| A contract is swapped | The vault pins the address and class hash of its token and proof router, and compares them on every use. The verifiers are fixed at deployment. |
| A proof or signature is replayed | Each one is bound to one chain, vault, token and set of rules. Each right has a marker that can be spent once. |
| A member's key is stolen | A separate recovery secret replaces the spending and viewing keys. The old key stops working for exits within an hour. |
| The vault holds less than it owes | All payments and new deposits stop, so nobody is paid first at the expense of others. |

### What it does not protect against

- **Two operators together can read member data.** The [joint computation](operator/witness/README.md) is an experiment. It protects against a curious operator, not one that sends false messages.
- **Deposits and withdrawals are public**, with their amounts, times and addresses. In a small group these can reveal relationships. Privacy here is not anonymity.
- **Scores are a judgement.** The proof shows that rewards follow the scores, not that the scores are fair.
- **Some roles can delay.** They can hold up new orders, or lock a day's rewards by never scoring it. They cannot take a member's balance.
- **The proofs need a trusted setup.** They use Groth16 over BN254, which is not quantum-resistant. Anyone who kept the setup secret could forge proofs. No key ceremony has taken place, and every existing key is for tests.

The specification lists [what observers learn](protocol/v1/README.md#what-observers-learn) and the [known limits](protocol/v1/README.md#known-limits).

## Why Starknet

Starknet's community describes its purpose as [integrity that anyone can verify](https://community.starknet.io/t/starknet-vision/101255), and resistance to concentrated power. The protocol applies the same principles to a shared vault.

| Value | In the protocol |
| --- | --- |
| **Integrity** | The vault trusts a proof, never an operator's word. |
| **Self-custody** | Leaving needs the member's keys, the chain and the archive of encrypted records. It never needs an operator's permission. |
| **Permissionless verification** | Anyone can submit a settlement, freeze an overdue vault or deliver a member's exit proof. Joining still needs approval while capacity is limited. |
| **No concentrated power** | Funding, scoring, proving, storage and pausing are separate roles. None of them can withdraw a member's balance. |
| **Openness** | The rules, circuits, contracts, tests and known weaknesses are public. |

Cairo makes this practical. The vault, its hashing and the proof verification all run as Starknet contracts.

## Status

| Part | State |
| --- | --- |
| [Specification](protocol/v1/README.md) | Version 1 is written. Sizes and times are provisional: 128 members and 8 nodes. |
| [Vault and proof router](protocol/contracts.md) | Written. Tested locally at the full size with a stand-in verifier, and at a small size with real proofs. The full-size proofs are accepted by their own verifiers, apart from the vault. Not deployed. |
| [Circuits](circuits/README.md) | Written. CI proves each one at a small size and verifies the proof in Cairo. |
| [Rust model](model/README.md) | Runs the full rules and writes the test vectors that the contracts and circuits must match. |
| [Independent checks](assurance/README.md) | Compare the model with separate Python rules and published JavaScript cryptography. |
| [Daily program](operator/daily/README.md) | Runs a vault day by day with real proofs on a local network. One program holds every key. For development only. |
| [Member tool](kit/README.md) | What a member runs: orders, balance, payments, and leaving with only a backup and an archive. For development only. |
| [Joint witness](operator/witness/README.md) | Three operators compute private values together. An experiment that the vault does not use yet. |
| [Deployments](deployments/README.md) | One test token on Sepolia. There is no mainnet configuration. |

Everything runs on synthetic data. Nobody independent has reviewed the code, and passing tests do not make it safe for real value.

## Check it yourself

With Scarb 2.22.0, Starknet Foundry 0.65.0, Universal Sierra Compiler 2.12.0 and Python 3.10 or later:

```sh
scarb fmt --check
scarb build
python3 -B scripts/vectors.py
snforge test
python3 -B scripts/abi.py
python3 -B scripts/protocol_abi.py
python3 -B scripts/test_verify.py
```

The [circuits](circuits/README.md), [model](model/README.md) and [independent checks](assurance/README.md) each list their own commands. [GitHub Actions](.github/workflows) runs all of them. To check the live test token against two public nodes, run `python3 -B scripts/verify_sepolia.py --require-asset`.

Keep keys, private inputs and proof setup material out of version control and logs.
