# Garden ZKP

Garden ZKP is an experimental Cairo vault for a fixed-supply test token. Only [TestAsset v0.1.0](deployments/sepolia.json) is live on Starknet Sepolia. Its 1,000 TST are test units with six decimals. The vault runs locally with synthetic data. **Do not fund or deploy the experimental vault.** The [contract manifest](protocol/contracts-v0.2.0-local.json) has no vault deployment or authorized verification keys. There is no mainnet configuration.

## What to run

[GitHub Actions](.github/workflows/protocol.yml) runs the local checks on GitHub-hosted Ubuntu runners. Use the same tool versions when comparing results. The slower joint proof tests run only when their code or the contracts change. The [experimental profile](protocol/local-v1.json) fixes the clock, capacity, test policy and order of public inputs. The [close vector](protocol/close-vector.json) exercises serialization with sentinel values. It cannot authorize a payment.

| Component | What the local checks exercise |
| --- | --- |
| [Rust model](model/README.md) | Two scales, timed grants, receipt import, opening ownership, carry, corrections, tickets and frozen exits. |
| [Independent checks](assurance/README.md) | A separate Python calculation of every trace field, rate sweep, queue load and hostile encodings. |
| [Version 1](protocol/v1/README.md) | The specification being implemented. The code in this repository still follows the earlier local profile. |
| [Version 1 circuits](circuits/README.md) | The shared circuit library. The settlement and member proofs that use it are being built. |
| [Cairo contracts](protocol/contracts.md) | One custody writer and a separate checkpoint consumer. The [joint entry test](proof/settlement.cairo) uses a generated verifier. The [frozen grant test](proof/claim_test.cairo) verifies an entry, delayed award and two test-token payments on one vault. Other custody tests intercept verifier calls. |
| [Signed records](integration/README.md) | Synthetic offers, evidence, scores, private instructions, persistence and two independent readers. |
| [Offline exit](recovery/README.md) | Padded encrypted bulletins, recovery after loss of the processors, late awards, key rotation and one-time simulated payments. |
| [Collaborative proof](proof/README.md) | Three local coCircom parties generating Groth16 proofs for a bounded entry and a delayed award. One temporary key checks two separately signed entries in snarkjs and generated Cairo. |

The local rehearsal uses direct Garaga verification. The [SNIP-36 comparison](proof/benchmark/README.md) runs separately and cannot authorize a close in the rehearsal. For one continuous rehearsal, install the [proof dependencies](proof/README.md) and run the following from the repository root.

```sh
python3 -B -m scripts.rehearsal
```

The command checks the signed entry, member receipt and encrypted opening, then proves the entry arithmetic for that same public statement. The 53 public limbs include the opening, inbox and successor commitments. The circuit verifies a final member signature and three encrypted balance records against the pinned opening. The driver separately checks the original signatures, SHA-256 paths and full encrypted archive. The holder goes offline before a new opening. On return the holder restores it, collects a ticket once, exits principal, receives a delayed award and claims it across key rotation. The command compares custody to the checked Rust trace. The [Cairo branch](proof/claim_test.cairo) replays the verified entry from a synthetic predecessor, then misses the next seal. It freezes with the reward receipt pending. Two successor inputs and a separate scored input produce a collaborative proof of the delayed award. The vault verifies that proof against the sealed opening and pays the restored third grant in two steps. The later redemption, ticket, principal exit and rotation run in the separate Python simulation. Those actions change the simulated balance, so the two branches have different final custody totals.

## Interpreting the checks

The synthetic entry close allocates fees to the opening holders. The incoming holder has 85,000 redeemable units at the next opening. The next day's score earns that holder 50,000 units, even after a transfer. At day 122 the holder can have received 15,024 units in total. In a separate freeze branch, collection of a 12,000-unit ticket and withdrawal of 8,000 cash leave exactly 100,335,000 units in custody.

One daily completion slot leaves 19 eligible decisions waiting in the 825-day accounting simulation. Two slots clear that particular schedule. The provisional vault takes up to two prior scores per close in posting order. Its freeze deadlines still apply during an outage. The simulation does not measure proof capacity or finality.

A passing local workflow does not establish censorship resistance, anonymity, security against an active operator, long-term availability or suitability for real value. Two of three replicated-share operators can reconstruct private inputs. Token transfers may disclose the amount, timing and participants. Keep all keys, archives, private inputs and proof setup material out of version control and logs.

## Test asset interface

| Property | Value |
| --- | --- |
| Contract | `TestAsset` |
| ABI | [v0.1.0](abi/v0.1.0/TestAsset.json) |
| Network | `SN_SEPOLIA` only |
| Constructor | One nonzero recipient address |
| Symbol | `TST` |
| Precision | 6 decimals |
| Issuance | 1,000,000,000 base units, allocated once at construction |
| Address | [`0x36ba4d56fcc9a81594b4ad04d55002520664437ffd4a077cbf893f3c9a480e5`](https://sepolia.voyager.online/contract/0x36ba4d56fcc9a81594b4ad04d55002520664437ffd4a077cbf893f3c9a480e5) |
| Class and receipts | [Sepolia registry](deployments/sepolia.json) |

The constructor rejects other networks. The contract exposes standard [OpenZeppelin ERC-20](https://docs.openzeppelin.com/contracts-cairo/4.x/erc20) methods. There is no additional issuer, upgrade key or redemption mechanism. Identify assets by network, address and class hash. A symbol is insufficient.

## Asset and vault verification

Use Scarb 2.22.0, Starknet Foundry 0.65.0, Universal Sierra Compiler 2.12.0 and Python 3.10 or later. Keep the lockfile unchanged during verification.

```sh
scarb fmt --check
scarb build
snforge test
python3 -B scripts/abi.py
python3 -B scripts/protocol_abi.py
python3 -B scripts/test_verify.py
```

The Cairo tests exercise supply, the smallest transferable quantity, insufficient balance, allowance consumption, invalid recipients and the chain restriction. The Python tests use local responses. Regenerate a reviewed interface with `python3 scripts/abi.py --write` only after selecting the appropriate ABI version.

`python3 -B scripts/readiness.py target/dev/*.contract_class.json` compares built classes with the network's published size limits. It also accepts `--calldata NAME=FELTS` and `--l2-gas NAME=GAS`. The limits were read on 23 December 2026, so check them again before every deployment.

Use an account whose class is Sierra 1.7.0 or newer to declare, deploy and submit seals. The network charges every call made from an older class at a higher rate, which cost three to four times more in simulations.

## Public network checks

Run `python3 -B scripts/verify_sepolia.py` for a read-only check. The script compares [Starkscan](https://starkscan.co/docs/rpc) and [PublicNode](https://starknet.publicnode.com/) at a common accepted block. It checks the pinned STRK class, 18 decimals and block freshness. No account, key or transaction is needed.

Run `python3 -B scripts/verify_sepolia.py --require-asset` to check the live deployment and fail if the registry is empty. The verifier checks the registered class, precision and fixed supply at the same block. Both nodes must also return successful declaration and deployment receipts in canonical blocks, in that order. The verifier checks the declared class, the class at the deployment block, the sole constructor argument and one mint of exactly 1,000,000,000 base units from the token contract to that recipient. It accepts a single Cairo 1 account call to `deploy_contract` or `deployContract`. The two RPCs must agree on the full deployment calldata and transaction positions. These are checks against the two nodes. Independently review the class artifact, deployer and intended recipient before accepting a registry change.

## Recording a deployment

1. Confirm release approval, the reviewed Sierra artifact and independent class hash calculation. Keep signing material and account configuration outside the repository.
2. On Sepolia, check the successful declaration and deployment receipts. Verify the class at the deployment address, the constructor argument and the single allocation event at the deployment block.
3. Submit the public evidence in `deployments/sepolia.json`. Each entry requires `name`, `version`, `address`, `class_hash`, `recipient`, `declaration_transaction_hash`, `transaction_hash` (the deployment), `deployment_block` and `deployment_block_hash`. Use hexadecimal strings for addresses and hashes and an integer for the block number. This version supports one active deployment.
4. Run `python3 -B scripts/verify_sepolia.py --require-asset`. Keep the registry empty until verification is complete. Never substitute a test fixture address for a deployment.
