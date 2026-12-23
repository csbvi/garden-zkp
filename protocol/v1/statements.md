# Statements

Each proof has one public input, `H(STATEMENT, ctx, kind, words …)`. The vault builds every word itself, from its storage or from a call argument it has checked. A caller never supplies a digest.

Source **V** means the vault reads the field from storage or derives it. **C** means the caller proposes it and the proof constrains it. Lists are padded with zeros to their fixed length.

## 1 seal and 2 missed · circuit `close`

The table lists the values. *Words* below gives their exact order in the statement.

| Values | Source |
| --- | --- |
| `sequence`, `day` | V |
| `previous ledger root`, `previous total` | V |
| `catalog root` of the day | V |
| `key root` at the scheduled lock, 0 when missed | V |
| `inbox root`, 0 when missed | V |
| `note root` at the scheduled lock, 0 when missed | V |
| `day funding` | V |
| `deposits` × (`amount`, `target`) | V |
| `refresh` × (`index + 1`, `B`, `view.x`, `view.y`) | V |
| `forced` × (`index + 1`, `destination`) | V |
| `decisions` × (`number + 1`, `day`, `type`, `snapshot root`, `score root`, `correction amount`) | V |
| `slots` × `marker` | C |
| `spent mask` for those markers | V |
| `next ledger root`, `next total` | C |
| `batch root` | C |
| `snapshot root` | C |
| `bulletin root` | C |
| `tickets issued` | C |
| `returned mask` | C |

**Words**, after `ctx` and `kind`:

1. `[sequence:64, day:32, tickets issued:64, returned mask:16, spent mask:8]`
2. `[previous total:64, day funding:64, next total:64]`
3. `previous ledger root`, `catalog root`, `key root`, `inbox root`, `note root`
4. `next ledger root`, `batch root`, `snapshot root`, `bulletin root`
5. five list digests

| List digest | Words |
| --- | --- |
| `H(DEPOSITS, …)` | amounts as 64-bit fields, three per word, then each `target` |
| `H(REFRESH, …)` | each `index + 1` as 8-bit fields in one word, then each `B, view.x, view.y` |
| `H(FORCED, …)` | each `index + 1` as 8-bit fields in one word, then each `destination` |
| `H(DECISIONS, …)` | for each `[number + 1:32, day:32, type:8, correction amount:64]`, `snapshot root`, `score root` |
| `H(MARKERS, …)` | each `marker` |

Lists are padded to full length. The digest of a list with no entries is a constant, so a quiet day costs less.

| The proof checks | The vault checks |
| --- | --- |
| Previous state opens to the previous root | Phase, day, mode, no freeze due, day not closed |
| Slots open to the inbox, or all are empty when missed | Queues are cut at the scheduled lock. The previous root and total are those the last close left. |
| Both signatures, key membership and every rejection reason | Which deposits, key records, forced exits and decisions are next |
| Each marker is the true marker of an accepted claim, or of a claim rejected only because that marker was spent or repeated, or else a filler of this sequence and slot | The spent mask, then records the markers |
| Every listed forced exit is processed in full | The number of forced exits listed is the smaller of `forced` and those waiting |
| Balances, fees, rewards, vesting, floors and ranges | Deposits marked returned become refundable |
| Each snapshot, score vector and catalog opens to its root | Total equation and actual token balance |
| New record keys use the queued viewing keys | Two replicas attested this statement |
| Every record encrypts the values written to the same account and notes | Stores the snapshot root by day |
| `batch root` and `bulletin root` hash exactly the computed values at their fixed positions | Appends the batch leaf |

The number of decisions in a close may be lower than the queue allows. The vault takes them in order and the deadline still runs.

## 3 collect · circuit `collect`

Words, in order: `note root` (V, any recorded), `marker` (C), `amount` (C), `destination` (C).

| The proof checks | The vault checks |
| --- | --- |
| A **ticket** note with this amount and destination is in the tree. `B = W(SUBJECT, nk)` and `marker = W(MARK, nk, commitment)`. | Root was recorded, marker is unspent, open tickets cover the amount, exact token transfer |

Works in every mode, at any time.

## 4 exit · circuit `exit`

Words, in order: `source` (C), `final ledger root` and `final sequence` (V, 0 unless source 1), `note root` (V, any recorded, 0 unless source 2), `key root` (V, current or within the overlap), `clock` (C), `exit_notes` × `marker` (C), `amount` (C), `destination` (C), `remainder root` (C), `exit_notes` × `remainder` (C), `index + 1` (C, 0 unless source 3).

| Source | Right | Accepted |
| --- | --- | --- |
| 1 | The member's whole account | After a freeze, once the last close is in effect |
| 2 | Up to `exit_notes` **grant or balance** notes of one member. Never a ticket. | After a freeze at any time. Before it, at any time except from the scheduled lock of the oldest open day until that day is sealed or its seal window ends. |
| 3 | A forced exit request. `amount`, markers, `remainder root` and each `remainder` are 0. | Before a freeze |

The spending key signs `W(EXIT, ctx, source, final sequence, clock, markers, amount, destination, remainder root, index + 1)`.

| The proof checks | The vault checks |
| --- | --- |
| `B = W(SUBJECT, nk)`, and `B`'s current spending key in the key tree signed the exit | Mode and time as above |
| Source 1: the account opens to the ledger root and `marker = W(MARK-ACCOUNT, nk, final sequence)` | Every non-zero marker is unspent, and no two are equal. Records them. |
| Source 2: each used note is in the tree, belongs to `B`, and `marker = W(MARK, nk, commitment)`. Unused places are 0. | `clock` is not in the future. For source 1 it is not before the last close took effect. |
| Sources 1 and 2: `amount` is above zero and at most the sum available at `clock`. Rights are used in the listed order, each in full before the next. | Destination is usable. `amount` is at most `total − paid out`, and `paid out` increases by it. |
| Each `remainder` is the commitment to exactly what is left of that right with the derived salt, or 0 when nothing is left. `remainder root` is the root over them, and 0 only when nothing is left of any. | Appends a non-zero remainder root and publishes the commitments with its position |
| Source 3: `index` is the member's own | Source 3: `clock` is at most `key_overlap` old and later than that position's previous request. The member is active and has no request waiting. Then queues it. |

For a grant, *available* is `vested − paid` and *what is left* is the whole note with a higher `paid`. It is empty only when `paid` equals the sum of its amounts. For an account, what is left is one balance note over cash plus LP, with release day 0.

## 5 challenge · circuit `challenge`

Words, in order: `day` (V), `inbox root` (V), three `promise keys` (V).

| The proof checks | The vault checks |
| --- | --- |
| All three operators signed `W(PROMISE, ctx, day, slot, leaf)` for one slot, and the inbox holds a different leaf there | Challenge phase, inbox locked and not yet cancelled. Then cancels it. |

The proof reveals neither the slot nor the order.

## 6 keys · circuit `keys`

Words, in order: `index` (V), `old leaf` (V, 0 for enrolment), `new leaf` (V, computed from public arguments), `B` (V), `new epoch` (V).

| The proof checks | The vault checks |
| --- | --- |
| New spending and viewing keys are non-identity points of the prime-order subgroup and their secrets are known | Enrolment: called by the catalog role during intake, next free index, `B` unused, epoch 1 |
| Enrolment: `B` derives from a known `nk` | Change: `old leaf` is the leaf stored at `index`, `epoch` increases by one, `B` is unchanged, and before a freeze no entry is waiting |
| Change: the recovery secret in `old leaf` is known | Updates the tree, records when the old root was replaced, and before a freeze queues the entry |

## 7 late award and 8 late correction · circuit `award`

Words, in order: `decision number`, `day`, `score root` (V), `snapshot root` (V, 0 for the unclosed day), `final ledger root` (V), `catalog root` of the day (V), `day funding` (V, 0 unless kind 7 on the unclosed day), `correction amount` (V, 0 for kind 7), `batch root` (C), `bulletin root` (C).

| The proof checks | The vault checks |
| --- | --- |
| Snapshot, or the final accounts and carry for the unclosed day, open to their roots | Vault is frozen, the decision is posted and unsettled, and `day` is at most the last closed day plus one. The snapshot root is 0 only for that one day. Then marks it settled. |
| Kind 7: the pot is the snapshot's, or `day funding` plus the final carry for the unclosed day. Kind 8: the pot is exactly `correction amount`. | Kind 8: the ordinary decision of that day is settled |
| Score vector and the same reward rules as `close` | Imports exactly the listed funding or correction, once |
| Everything allocated plus everything left over equals the pot | Two replicas attested this statement |
| Notes go to the members in the snapshot. Records use the record keys in the final accounts at the same index. | Appends the batch leaf |
| `batch root` and `bulletin root` hash exactly the computed values | |

Whatever is left over stays in the total. There is no later pot to receive it.
