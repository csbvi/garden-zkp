# Garden ZKP

The first integration fixture is a fixed-supply ERC-20 contract for Starknet Sepolia. Its purpose is to test exact amounts, balance reads and allowances with a reproducible contract. This revision implements no proof system or transaction privacy. Account activity on a public network can reveal relationships.

## Interface

| Property | Value |
| --- | --- |
| Contract | `TestAsset` |
| ABI | [v0.1.0](abi/v0.1.0/TestAsset.json) |
| Network | `SN_SEPOLIA` only |
| Constructor | One nonzero recipient address |
| Symbol | `TST` |
| Precision | 6 decimals |
| Issuance | 1,000,000,000 base units, allocated once at construction |
| Deployment | [Sepolia registry](deployments/sepolia.json) |

The constructor rejects other networks. The contract exposes standard [OpenZeppelin ERC-20](https://docs.openzeppelin.com/contracts-cairo/4.x/erc20) methods. There is no additional issuer, upgrade key or redemption mechanism. Identify assets by network, address and class hash. A symbol is insufficient.

## Local verification

Use Scarb 2.18.0, Starknet Foundry 0.59.0, Universal Sierra Compiler 2.11.0 and Python 3.10 or later. Keep the lockfile unchanged during verification.

```sh
scarb fmt --check
scarb build
snforge test
python3 -B scripts/abi.py
python3 -B scripts/test_verify.py
```

The Cairo tests exercise supply, the smallest transferable quantity, insufficient balance, allowance consumption, invalid recipients and the chain restriction. The Python tests use local responses. Regenerate a reviewed interface with `python3 scripts/abi.py --write` only after selecting the appropriate ABI version.

## Public network checks

Run `python3 -B scripts/verify_sepolia.py` for a read-only check. The script compares [Starkscan](https://starkscan.co/docs/rpc) and [PublicNode](https://starknet.publicnode.com/) at a common accepted block. It checks the pinned STRK class, 18 decimals and block freshness. No account, key or transaction is needed.

An empty registry returns `unconfigured`. Use `--require-asset` to fail in this state. Once a deployment is recorded, the verifier checks the registered class, precision and fixed supply at the same block. The verifier checks current state. Review deployment provenance separately.

## Recording a deployment

1. Confirm release approval, the reviewed Sierra artifact and independent class hash calculation. Keep signing material and account configuration outside the repository.
2. On Sepolia, check the successful declaration and deployment receipts. Verify the class at the deployment address, the constructor argument and the single allocation event at the deployment block.
3. Submit the public evidence in `deployments/sepolia.json`. Each entry requires `name`, `version`, `address`, `class_hash`, `transaction_hash` and `deployment_block`. Use hexadecimal strings for addresses and hashes and an integer for the block number. This version supports one active deployment.
4. Run `python3 -B scripts/verify_sepolia.py --require-asset`. Keep the registry empty until verification is complete. Never substitute a test fixture address for a deployment.
