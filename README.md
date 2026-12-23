# Garden ZKP

Garden ZKP is an experimental Cairo vault for a fixed-supply test token. Only [TestAsset v0.1.0](deployments/sepolia.json) is live on Starknet Sepolia. Its 1,000 TST are test units with six decimals. The vault runs locally with synthetic data. **Do not fund or deploy the experimental vault.** The [contract manifest](protocol/contracts-v1.json) has no vault deployment or verification keys. There is no mainnet configuration.

## What to run

[GitHub Actions](.github/workflows/protocol.yml) runs the local checks on GitHub-hosted Ubuntu runners. Use the same tool versions when comparing results.

| Component | What the local checks exercise |
| --- | --- |
| [Rust model](model/README.md) | The version 1 rules on synthetic histories, the published test vectors and the input of the close circuit. |
| [Independent checks](assurance/README.md) | The model against separate Python rules and published JavaScript cryptography. |
| [Version 1](protocol/v1/README.md) | The specification: records, proofs, vault rules and settings. |
| [Version 1 circuits](circuits/README.md) | The daily close, the member proofs and the late award, with their tests. |
| [Contracts](protocol/contracts.md) | The version 1 vault and its proof router, with a stand-in verifier until the circuits are ready. |
| [Daily program](operator/daily/README.md) | A vault's whole life with real proofs on a local network, from the first enrolment to everyone's exit. |
| [Member tool](kit/README.md) | What a member runs: orders, balance, payments and leaving with only a backup and an archive. |
| [Joint witness](operator/witness/README.md) | Three operators computing one day's private values together. An experiment, not used by the vault yet. |

A passing workflow does not establish censorship resistance, anonymity, security against an active operator, long-term availability or suitability for real value. Any two of the three operators can reconstruct private inputs. Token transfers show the amount, timing and participants. Keep all keys, archives, private inputs and proof setup material out of version control and logs.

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
python3 -B scripts/vectors.py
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
