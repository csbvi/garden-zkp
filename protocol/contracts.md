# Version 1 contracts

The [manifest](contracts-v1.json) pins the interfaces. **Neither contract is deployed or audited, and no verification keys exist.** Do not send them anything of value. The [specification](v1/README.md) gives the rules, and [statements.md](v1/statements.md) says which checks belong to the vault and which to the proofs.

| Contract | Purpose |
| --- | --- |
| [GardenVault](../src/vault.cairo) | Holds the tokens, keeps the queues, the key tree, the note tree and the catalog, and accepts closes, exits and awards. It has no owner, upgrade or withdrawal by an administrator. |
| [ProofRouter](../src/router.cairo) | Maps each proof kind to one generated verifier class. The map is set at deployment and nothing can change it. |

## How a proof is checked

The vault builds every word of a statement from its storage and from arguments it has checked. It hashes them with BN254 Poseidon and passes the result, the kind and the proof to the router. The router runs the verifier class of that kind and accepts only one public input, equal to the statement. A value at or above the field modulus is refused before it is hashed.

The vault pins the address and class hash of the token and the router and compares both again on every use.

## Reading the vault

| Call | Shows |
| --- | --- |
| `profile` | Settings, rules hash, context hash and pinned dependencies |
| `status` | Mode, the oldest open day, when the last close takes effect, and the moment from which anyone may freeze |
| `custody` | What the vault owes, by kind, and any surplus. It fails while the balance is too low. |
| `day_inputs`, `close_statement`, `award_statement` | What the next close takes from the vault, and the digests replicas attest |
| `checkpoint`, `snapshot_root`, `catalog_root`, `key_root`, `note_tree` | Roots. The archive holds the leaves. |

Modes are 0 normal, 1 paused, 2 freeze due and 3 frozen. Deposit states are 1 waiting, 2 credited, 3 returned and 4 refunded.

## Who can call what

| Caller | Calls |
| --- | --- |
| Anyone | `deposit`, `refund`, `refund_funding`, `change_keys`, `challenge`, `seal`, `close_missed`, `collect`, `exit`, `award`, `freeze`. Each needs a valid proof or a condition the vault checks. |
| Funder | `fund_day`, `fund_correction` |
| Issuer | `post_decision`, `replace_decision`, `approve_correction` |
| Catalog role | `publish_catalog`, `enrol`, `lock` |
| Guardian | `pause`, `resume`. Neither moves a deadline or stops anyone from leaving. |
| Operators | `confirm_decision`, and `replace` for another operator's seat |
| Replicas | `attest`, `attest_inbox`, and `replace` for another replica's seat |

The vault refuses a member or promise key with a zero coordinate, which includes the identity. A proof shows that member keys are in the prime-order subgroup. **Nothing on chain shows it for promise keys.** Whoever deploys the vault or replaces an operator's seat must check this first.

New money is refused when all recorded amounts, including what the total has already paid out, would reach 2^64. Every accepted deposit, funding and correction therefore still fits a close.

A correction takes three steps: the issuer approves its day, amount and score root, two operators confirm the same values, and the funder pays. It joins the decision queue when it is paid.

## Settings

The constructor takes the settings in the order of `rules_order` in the [profile](v1/profile.json). They become part of the rules hash, so a proof made for other settings fails. It accepts two clocks, one with real days and one with three-hour days, and smaller sizes than the profile for development. It refuses any other network than Sepolia.

## Size and cost

Measured with the full profile and Scarb 2.22.0. Gas comes from local tests with a stand-in verifier. A real transaction adds about 47 million: 27 million for the proof check, 16 million for the 1,900 words of proof calldata, 1 million for the account, and 3 to 4 million that a real collection used beyond these. This was measured on the [local network](../operator/daily/README.md) with the small circuits, whose proofs have the same size.

| Item | Measured | Network limit |
| --- | ---: | ---: |
| GardenVault bytecode, felts | 73,488 | 81,920 |
| Seal of a quiet day, gas | 131 million | 1,110 million |
| Seal of the heaviest day, gas | 372 million | 1,110 million |
| The same with its proof, gas | 420 million, calculated | 1,110 million |
| Late award, gas | 95 million | 1,110 million |
| Exit with eight notes and a remainder, gas | 129 million | 1,110 million |
| Collecting a ticket, gas | 15 million | 1,110 million |

The heaviest day has 16 deposits, 16 key entries, 19 forced exits, two decisions, eight spent markers and six replaced seats. The [test](../tests/limits.cairo) can be repeated with `snforge test limits --gas-report`.

The bytecode is close to its limit. Marking helpers `#[inline(never)]` and reading storage through one small function for each group keep it there, so follow that pattern in changes. Package-wide compiler settings would also change the class hash of the deployed test token.

## Tests

`snforge test` runs everything. The stand-in verifier in [tests/support.cairo](../tests/support.cairo) accepts any statement a test claims. It exists only there and no build of the contracts includes it.

- [story.cairo](../tests/story.cairo) replays the model's full story on the full profile, then its closes with rejected orders and its challenge.
- [vectors.cairo](../tests/vectors.cairo) checks every hash, list and packing rule against the [vectors](v1/vectors.json).
- [random.cairo](../tests/random.cairo) compares the tokens held with a separate ledger over random calls.
- The other files break one rule at a time and check that nothing changed.

After a reviewed change to the vectors run `python3 scripts/vectors.py --write`, then `scarb fmt`. After a reviewed change to an interface run `python3 scripts/protocol_abi.py --write`. That never touches the interface of the deployed token.
