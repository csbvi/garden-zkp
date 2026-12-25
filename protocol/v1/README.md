# Protocol v1

**Status: version 1, for implementation.** Sizes and clock times marked *provisional* can still change after full-size measurements. Changes to anything else need a note in this folder. Nothing here authorizes a deployment. The protocol has not been audited and must not hold real value.

This document defines the records, the daily close, the member proofs and the vault rules. [statements.md](statements.md) lists the exact fields of each proof. [profile.json](profile.json) holds the settings. Where this document and the v0.2 local contracts disagree, this document wins.

## Design rules

1. **One member cannot block a day.** Anything a single member can submit either has public contents the vault has checked, or has a defined outcome when nobody can open it.
2. **Leaving needs only the member, the chain and the archive.** An exit never waits for an operator's or a replica's agreement.
3. **Every value is either proven or checked by the vault.** [statements.md](statements.md) assigns each check to one side.
4. **Operators make the same accesses every day.** Every close reads and rewrites every account, in the same order, whatever happened.
5. **Nothing a pending proof depends on can move.** Queues are cut at the day's scheduled lock time. Everything else a close reads was fixed by the previous close or by the lock.
6. **A close never waits for a member to open something.** Whatever it must open at the lock is public, or was checked by the operators at intake.

## Encoding

Three hashes are used, all BN254 Poseidon with circomlib parameters. [vectors.json](vectors.json) has values for every encoding.

| Hash | Definition | Used for |
| --- | --- | --- |
| `P(a, b)` | One two-input hash | Tree nodes |
| `H(tag, x₁ … xₙ)` | `h₀ = P(tag, n)`, `hᵢ = P(hᵢ₋₁, xᵢ)`, result `hₙ` | Everything the vault computes itself |
| `W(tag, x₁ … xₙ)` | Up to 16 fields, tag included, in one hash of that width. Beyond that, the first 16, then the running digest with up to 15 more per step. The last step is only as wide as needed. Every step, including the last, has at least three inputs, padded with zeros. | Everything only proofs, members and operators compute |

Each tag belongs to one of the two formats, listed in the profile. The number of fields after a tag is fixed by its definition here and the profile's sizes. The vault caches `P(tag, n)` as a constant.

**Packing.** `[a:8, b:64, …]` is one value holding the listed unsigned fields at the given bit widths, the first in the lowest bits. A packed value never exceeds 253 bits. The proof range-checks every field it packs, and the vault builds its own from typed values, so each packed value has one reading.

- Every hashed value is an integer below the BN254 scalar modulus `r`. A value at or above `r` is rejected, never reduced. In Cairo such values are `u256`, and the vault checks each one before hashing, because common Cairo implementations reduce silently.
- Starknet addresses and felts are hashed as integers. Both are below `r`.
- Amounts are `u64` base units. Points are `u32`. Rates are `u16` basis points. Days are `u32`. Products use 128 bits.
- Tags are the ASCII bytes of the names in [profile.json](profile.json), read as a big-endian integer.
- Trees are binary, `node = P(left, right)`. An empty leaf is `0`. Every tree has one fixed depth, and every proof uses exactly that depth. This, not the shape of the preimage, separates leaves from inner nodes. All batches have the same depth.

`ctx = H(CTX, 1, chain, vault, asset, rules)` binds every statement, signature and commitment to one vault. `rules = H(RULES, …)` over the settings named in `rules_order` in the profile, in that order, with the one clock set the vault uses. The vault computes it from its own settings, so the settings cannot differ from the value it proves against.

**Positions and codes.**

- Nodes count from 0, and node `n` is leaf `n` of the catalog tree. Members count from 0. Only fields described as `index + 1` are shifted.
- A tree is padded with empty leaves to the next power of two. The remainder tree of an exit is padded to the depth of a batch.
- A note's position in the note tree is `leaf index × 2^batch depth + place`. With 419 places the batch depth is 9.
- Batch size means the number of places, 419 in this profile, not the padded size.
- The `K` tree follows the places of the refresh queue.
- Decision type is 0 for ordinary and 1 for a correction.
- A curve point takes two words, x then y.
- In a packed list the first entry takes the lowest bits. Bit `i` of a mask is entry `i`.
- Signatures are EdDSA over Baby Jubjub with Poseidon, as in circomlib: `S·G = R + 8·h·A` with `h = Poseidon(R.x, R.y, A.x, A.y, message)` and `S` below the subgroup order. A signature takes three words: `R.x`, `R.y`, `S`.
- A forced exit appears in its member's record as action 7, reason 0.

## Keys and members

A member holds one recovery seed. Everything else derives from it and the epoch number.

| Key | Use | Changes |
| --- | --- | --- |
| `nk` marker key | Derives the single-use marker of each right | Never |
| Spending key, Baby Jubjub | Signs orders and exits | Each epoch |
| Viewing key, Baby Jubjub | Decrypts daily records | Each epoch |
| Recovery secret | Authorizes a key change | Each epoch |

`B = W(SUBJECT, nk)` identifies the beneficiary. Rights belong to `B`, never to a key.

The vault keeps a **public key tree** with one position per member. Its leaf is `H(KEY, index, B, epoch, spend.x, spend.y, view.x, view.y, W(RECOVERY, secret))`. Observers learn how many members exist and when a position changes its keys. They learn nothing about balances or backing.

- **Enrolment and key change** use one relation. It proves that both new keys are in the prime-order subgroup and that the member knows their secrets. An enrolment also proves `B` from `nk`. A change also proves the previous recovery secret, and keeps `B`.
- The vault checks the leaf at that index and updates the tree itself. Two members changing keys at the same time do not affect each other.
- Both join the key queue. Each close processes the first `refresh` entries that arrived before the scheduled lock, enrolments first. One entry per position may wait at a time. After a freeze nothing is queued and that limit no longer applies.
- Enrolment needs the catalog role while capacity is limited.
- A member is **active** once a close has processed their enrolment. Only an active member can be paid for contributions, own a node, seed a round, receive LP or be credited.

**When a key change takes effect.**

| For | Rule |
| --- | --- |
| Orders | A close uses the key root as it stood at the scheduled lock time. Later changes count from the next day. |
| Exits | A proof may use the current root, or one replaced less than `key_overlap` seconds ago. A revoked key therefore keeps working for at most that long. |
| Tickets | No key is checked. The destination and amount were fixed when the ticket was issued, so only the marker key is needed. |
| Daily records | When the queue entry is processed. |

## Private state

```text
ledger root  = H(LEDGER, accounts root, rest)
rest         = H(REST, carry, residue, random salt)
account leaf = W(ACCOUNT, index, B, record key, cash, lp[1..N], salt)
```

A **node** is a place that can have backers. An account holds one LP balance per node. The leaf of a position that is not active is `0`. `rest` is published in the bulletin, so a member can link their account to the ledger root alone. `record key` encrypts the member's daily record. The close creates it when it processes a queue entry: `record key = W(RECORD, (k·V).x, (k·V).y)`, with a fresh `k` and the public `K = k·G` in the bulletin.

**Attempt value.** Each proof attempt for a close or late award uses a fresh random `attempt`, published in the bulletin. Account and note salts are `W(SALT, record key, attempt, position)`. For a note, `position` is its place in the batch, counted from 0. For an account, it is the batch size plus `index`. Two attempts for the same day therefore never share a salt or a keystream. A member recomputes salts from the bulletin and their record key. No proof can show that `attempt` is fresh, so replicas refuse to attest a repeated one. When a close changes a member's record key, that close already uses the new key for the member's salts and record.

**Notes** are rights that outlive the day that created them.

| Note | Fields after `ctx` and the tag |
| --- | --- |
| Grant | `B, day, settlement, paid, salt, durations[1..N+1], amounts[1..N+1]` |
| Ticket | `B, amount, destination, sequence, slot, salt` |
| Balance (after freeze only) | `B, amount, release day, salt` |

`settlement` is 0 for entry fees and otherwise the decision number plus one. The first `N` amounts are the LP shares, one per node. The last is the member's own contribution share, with its own duration. An entry-fee note has an own share of 0 and an own duration of 800. `release day` is 0 in this profile. A ticket's `slot` is its place in the batch, including tickets from forced exits.

**Batches.** Each close produces the same number of notes in the same order: one fee note and one note per decision for every position, then one claim remainder and one ticket for every slot, then one ticket for every forced exit. A note with zero amounts is still a salted commitment. An unused place holds `W(DUMMY, random)`, which no proof accepts. Places are unused for a position that was not active in the opening accounts (fee notes) or in the decision's snapshot (reward notes), and for a decision that this close does not settle. A batch from a late award has the same layout. It uses the first decision's places, and every other place is unused.

**The note tree** is append-only and the vault maintains it. Each close and each late award append one leaf `H(BATCH, batch root)`. An exit that leaves a remainder appends one leaf `H(EXIT-BATCH, remainder root)`, a small tree with one place per right used. The commitments in its places are part of the exit's statement, and the vault publishes them with the leaf's position. Anyone can therefore build every path in the note tree, also for an order that names a place which an exit fills later. Every historical root stays valid, because a marker already prevents a second payment. Simultaneous exits do not invalidate each other.

**Markers.**

| Right | Marker |
| --- | --- |
| Note | `W(MARK, nk, commitment)` |
| Account after a freeze | `W(MARK-ACCOUNT, nk, final sequence)` |
| Slot without an accepted claim | `W(FILLER, ctx, sequence, slot, random)`, with one exception under *Claims* |

The proof checks which form each marker has. The vault stores every marker it has accepted.

## Public records

**Catalog.** One entry per node and day: `node, owner, round, seeder, fee, payback, duration, release, phase`. Owner and seeder are active members, stored as `index + 1`, or 0 when there is none. The vault receives the entries in the clear the day before and computes the root, so the catalog can always be opened. A leaf is `H(ENTRY, [node:8, owner:8, round:32, seeder:8, fee:16, payback:16, duration:16, release:32, phase:8])`. It enforces:

- a member owns at most one node, and a node keeps its owner until it returns to phase 0
- a node in phase 0 may be given to another member. Older rights are unaffected, because each day keeps its own catalog and each note its own durations.
- terms never change while a round is in phases 1 to 3, and each new round of a node has a higher number than its last
- `phase` moves only forward: 0 none, 1 open, 2 closing, 3 ended. A round stays in phase 2 for at least `closing_days`, counted in catalog days, and in phase 3 for exactly one catalog day. The next day's entry is a new round if one is published, and phase 0 otherwise. This does not depend on when the close of the phase 3 day arrives, because closes run in order.
- `duration = 125 + floor(((2000 − fee) × 675 + 600) / 1200)` for a fee from 800 to 2,000, or 800 without a round
- `payback` from `payback_min_bps` to `payback_max_bps`, 1,000 to 5,000 in this profile. It is the backers' part of what the owner earns. Like the fee, it is chosen for each round and fixed while the round runs.
- `release = 0` in this profile

Duration and release are stored on the entry. A later profile can derive them differently without changing any record. If nothing is published, the previous entries carry over, except that a phase 3 entry is followed by phase 0. Before its first entry, a node has round 0. A phase 0 entry has no seeder, fee, payback and release 0 and duration 800, and keeps the last round number. A node that enters phase 0 has no owner. An owner named in phase 0 carries over until changed. The one-node rule covers the whole day's catalog, including entries carried over.

**Funding.** Only the funder role adds money to a day's pot. Money for a day can be added in several payments.

**Intake.** Deposits, funding and enrolment are accepted only while every earlier day is closed, and only until `admission_end`. At most one day is therefore ever waiting with money attached.

**Deposits.** `target = W(CREDIT, B, salt)` hides who is credited. A day accepts at most `deposits` of them and refuses more. Its close handles all of them. A deposit that cannot be credited is marked *returned*, and its payer can take it back at once. This covers a target that nobody can open and a beneficiary who is not active. An operator who wrongly returns a deposit delays it and cannot take it. A refund goes only to the account that made the deposit call, and the vault cannot redirect it. Someone who deposits through a derived account must keep whatever is needed to control that account.

**Scores.** `W(SCORES, ctx, day, basis, salt, points[1..M])`. The issuer posts one decision for each closed day. There is one points value per member position. Points for a position that is not active in the day's snapshot count as zero, whenever the previous close arrived. Being paid needs no catalog entry. `basis` is any value the issuer chooses to bind the decision to a supporting document, or 0. The protocol does not interpret it.

- The vault accepts a decision only after two operators confirm that it opens, and, before a freeze, only while fewer than `decisions` are waiting.
- The issuer may replace a waiting decision with a confirmed one. The deadline stays. A decision that arrived before a scheduled lock cannot be replaced until that day closes.
- A funded correction joins the same queue with its own amount. It needs a day whose ordinary decision is settled. Its pot is exactly that amount, and the day's snapshot supplies the shares.

**Orders.** One signature, made once, before the lock.

```text
order = W(ORDER, ctx, day, number, action, index, epoch, node, round,
          amount, minimum, recipient, note, terms hash)
slot  = W(SLOT, order, all signatures, note opening, note position, nk, random)
```

In `SLOT`, the signatures are two of three values each, and the note opening is the grant's fields in table order without `ctx`. Absent parts are zeros. `recipient` is a member index for a transfer, the owner's index for a seed and a Starknet address for a withdrawal. `note` is the commitment being claimed. `terms hash` is the hash of the catalog entry the member saw. `minimum` is the least LP a seed or entry may produce. Unused fields are zero. An order names one day, so it expires when that day closes. `number` must increase for each accepted order of the same member that day.

An empty slot holds `W(EMPTY, random)`. The inbox is a tree over the slots. Each operator signs `W(PROMISE, ctx, day, slot, leaf)` only after the operators have jointly checked that the leaf opens.

## The daily close

Times come from the profile. **Every queue is cut at the scheduled lock time, whether or not a lock is posted.** Later entries belong to the next day. The opening root and total are those left by the previous close, even if that close came late.

1. **Lock.** The catalog role posts the inbox root once. Two replicas must first attest that they hold the full slot vector, so any member can check their slot.
2. **Challenge.** A member holding a slot promise from all three operators can prove that the locked slot differs. **This cancels the locked inbox.** The day then closes as a missed day. No order from it takes effect and no fee is charged. One dishonest operator cannot cause this.
3. **Seal.** Anyone submits the proof. Two replicas must have attested the statement, meaning they hold the full bulletin. The result takes effect at the end of the day. The submitting account's class must be Sierra 1.7.0 or newer. The network charges every call from an older class at a higher rate, and a full close would then exceed its limit. The vault cannot detect this, so the submission tool checks the class and simulates first. The same applies to a missed-day close.
4. **Missed day.** After the day ends without a seal, anyone may submit the same relation with every slot empty. Everything else is still processed.

No close is accepted once a freeze is due.

### What a close computes

In this order, from the opening state:

1. Process the slots in order. Outgoing cash and LP are limited by the opening balance, less earlier accepted slots. Nothing received today can be spent today.
2. Process the first `forced` waiting forced exits. Each turns all cash and LP in the account after step 1 into one ticket. Fee grants, rewards and deposits of the same day stay with the member. An empty account produces an unused place instead of a ticket.
3. For a node in phase 3, turn all remaining LP into cash at par.
4. Allocate entry fees to the opening LP of the same node.
5. Reserve the day's pot: funding for the day plus all carry. Carry becomes zero. Record `snapshot = W(SNAPSHOT, ctx, day, opening accounts root, catalog root, pot, random salt)`.
6. Settle the selected decisions, oldest first, each against its own snapshot. Any carry they produce joins the next day's pot.
7. Apply queued key records. Then credit deposits, so a member enrolled today can receive one.
8. Write every account, note, record and total.

| Action | Requires | Effect |
| --- | --- | --- |
| 1 Seed | `seeder` signs, and the node's owner signs the same order (once if they are the same member), phase 1, opening LP of the node is zero, no earlier accepted seed today | Cash to LP, no fee |
| 2 Enter | Phase 1, opening LP of the node above zero | `fee = floor(amount × rate / 10000)`, both parts above zero. Cash to LP and fee pot. |
| 3 Redeem | Opening LP | LP to cash at par |
| 4 Transfer | Opening LP, active recipient's signature over the same order | LP to LP |
| 5 Claim | A grant note and `0 < amount ≤ vested − paid` at the end of the day | Note replaced with a higher `paid`. Amount to cash. |
| 6 Withdraw | Opening cash, usable destination | Cash to a ticket |

A **usable destination** is above zero, below 2²⁵¹, and neither the vault nor the asset. `min_order` applies to seeds, entries and transfers. Fees, LP and cash credited today count from the next opening. A deposit made on day D can first be spent on D+1.

**Rejection.** A rejected order changes nothing. The proof computes the reason, so an operator cannot reject a valid order that was locked. Reasons are checked in this order and the first failure applies.

| Reason | Fails when |
| --- | --- |
| 1 Authorization | The action is unknown, the sender is not in the key root or not active, the epoch is wrong, or the sender's signature is bad. |
| 2 Day or number | The day is wrong, or `number` is not a `u64` above the member's last accepted one that day. That starts at 0. |
| 3 Amount or minimum | The amount is zero, not a `u64`, or below `min_order` where it applies. For an entry, the fee or the LP would be zero. For a seed or entry, the LP is below `minimum`. For other actions, `minimum` is not 0. The fee rate of a node that does not exist counts as 0. |
| 4 Node, round or terms | Actions 1 to 4: one of them differs from the day's catalog entry. Other actions: one of them is not 0. |
| 5 Phase or seeding | The phase, the seeder, the node's opening LP or an earlier accepted seed that day does not allow the action. |
| 6 Recipient | Transfer: the recipient is not active or did not sign. Seed: `recipient` is not the node's owner, or the owner did not sign. Entry, claim or redemption: `recipient` is not 0. One signature is enough when both members are the same. |
| 7 Balance | Not enough of the opening cash or LP is left. |
| 8 Note or marker | Claim: the note does not match the order, is not the sender's, is not at that position, has too little vested, or its marker is spent or repeated. Other actions: `note` is not 0. |
| 9 Destination | Withdrawal: the destination is not usable. |

**Claims.** The slot fixes the note's opening, its position and `nk`. The proof opens the note tree at that position, so it can show either that the note is there or that something else is. A claim publishes the note's true marker in two cases: it is accepted, or it is rejected because that marker is already spent or was used by an earlier accepted claim in the same close. Any other rejected claim publishes a filler, so the grant stays usable. The vault tells the proof which published markers are already spent, and accepts a close that contains them.

### Rewards

```text
W = pot     pᵢ = points of member i     Σp = all points     Sₙ = opening LP of node n
grossᵢ   = floor(W × pᵢ / Σp)               if Σp > 0
paybackₙ = floor(grossᵢ × payback / 10000)   if member i owns node n that day and Sₙ > 0, else 0
ownᵢ     = grossᵢ − paybackₙ
lpₙₕ     = floor(paybackₙ × lpₕ / Sₙ)
```

Any active member can earn. Only a member who owns a node shares earnings with backers. That needs their consent: LP can only begin with a seed, the owner signs every seed, and `terms hash` ties it to that owner, fee and round. `own` vests over that node's duration, or over `no_round_days` for a member who owns none.

`W − Σgross` becomes carry. If `Σp = 0`, all of `W` becomes carry. `paybackₙ − Σₕ lpₙₕ`, and the same remainder of each fee pot, goes to residue. Residue stays backed. Nobody can claim it.

Vesting of one grant amount `A` with duration `T`: `floor(A × min(e, T) / T)`, where `e` is the number of whole days since the end of the earning day, and never below zero. A note's vested value is the sum over its amounts, each rounded down separately. What is available, `vested − paid`, is never below zero. A late decision keeps the original earning day.

### Conservation

```text
close:       next total + tickets issued = previous total + credited deposits + day funding + settled corrections
exit:        paid out increases by amount, total does not change
late award:  next total = previous total + funding or correction imported
always:      vault balance ≥ waiting deposits + returned deposits + waiting funding + total − paid out + open tickets
```

`total` counts everything ever credited less tickets. The vault counts exits separately in `paid out`, so an exit never changes a value that a pending close was built on. The proof shows that the change in accounts, notes, pots, carry and residue equals the change in total. For a late award it shows that everything allocated and left over equals the pot. The vault checks the lines above. If its balance is ever too low, it stops every payment and new deposit rather than paying whoever asks first.

### Member records

Every active member receives one record of the same size in every close. The plaintext holds, in this order:

- `cash, lp[N], fee grants[N]`, then for each decision `LP shares[N], own share`. All are 64-bit, packed three per word.
- two words for each slot and one pair for a forced exit: `[action:64, reason:64, amount:64]`, then the destination or note commitment. They are zeros unless the order names this member's index as its sender. That includes an order with a bad signature, which shows reason 1. An unknown action and an amount that is not a `u64` show as 0. The second word is filled whether or not the order was accepted.

Records use the Poseidon duplex cipher with three words per permutation and one authentication word, as in `@zk-kit/poseidon-cipher`. A record is padded with zeros to a multiple of three words, and the first state counts the padded length, 30 in this profile. The key is `(record key, attempt)` and the nonce is `[sequence or decision number:64, kind:8]`.

The **bulletin** is `attempt`, `rest`, all `K` values, all ciphertexts, the account leaves and the note commitments, at fixed positions. The proof shows that `bulletin root = W(BULLETIN, attempt, rest, K root, record root, accounts root, batch root)`. `K root` is a tree with leaves `P(K.x, K.y)`, and `record root` is a tree with leaves `W(ENVELOPE, ciphertext words …)`. Unused `K` and record leaves are 0. For a late award, `K root` is 0, and `rest` and `accounts root` are the final ones. Its record has the same size, with the award in the first decision place and zeros elsewhere. The **archive** is every bulletin since sequence 1, including late awards. Replicas keep all of it until the last right is paid. Anyone who downloads it can build every tree path without asking for a particular member's data.

## Leaving without the operators

These two paths work while the vault runs normally. They need the member's own proof and no operator's agreement.

**Collect rewards directly.** One exit proof pays the vested value of up to `exit_notes` grant notes to a public address. The rights are used in the listed order, and each is taken in full before the next, so only the last can leave part of its available amount. In normal operation it is refused only from the scheduled lock until that day is sealed or its seal window ends. If an earlier day is still open, no lock can be posted and collection stays open. It uses no order slot. The amount, the address, the number of notes used and which of them have anything left are public.

**Forced exit.** A member proves control of their position and names a destination. The request joins a public queue. Every close must process the first `forced` waiting requests, and turns each member's whole cash and LP into a ticket. A close that skips one is invalid, and a day without a close leads to a freeze. `forced` is large enough for seven closes to serve every position. Observers learn which position left and where it is paid. They do not learn which nodes it backed.

## Freeze

Anyone may freeze the vault when one of these is true:

- a day is not closed within `grace` after it ended
- a posted decision is not settled within `grace`

**Pause.** The guardian may stop deposits, funding, enrolment and locks, and may resume them. Neither action moves a deadline. Missed-day closes, key changes, forced exits, reward collection and tickets continue, so a pause cannot hold anyone's money.

After a freeze no close is accepted. The following continue.

| Right | How it is paid |
| --- | --- |
| Waiting or returned deposit | To its payer, once, at anyone's request |
| Ticket | As before the freeze |
| Account | One exit takes any amount up to cash plus LP. The rest becomes a balance note. |
| Balance or grant note | Any amount up to what is available. The rest becomes a new note. |
| Unsettled decisions | A late award, in any order. Uses the same reward rules and the original snapshot. |
| Any day without a decision | The issuer may post it until `grace` after the freeze. **The unclosed day** is the day after the last closed one, and only that day. Once it has ended it can receive a decision, using the final accounts and carry, with no orders. Later days have no decision and no award. |
| Funding of the unclosed day, if no decision arrives in time | To the account that paid it |
| Correction already funded | A late correction, once its day is settled. No new corrections are accepted. |

The member computes the salt of a remainder as `W(SALT-REST, nk, spent marker)`. What remains follows from the public clock, amount and order of markers. A member can therefore rebuild it from the seed, the archive and the chain. No replica has to confirm it.

A late award needs a surviving quorum that holds the snapshot and scores, and two replicas for its records. It encrypts to the record keys in the final accounts. If that quorum or the issuer is lost, that day's pot stays reserved. Principal and earlier grants are unaffected.

## Operators and replicas

Proving needs all three operators. If one stops, no day can close until it returns or is replaced. The other two hold enough to restore its share to a replacement, and must do so within `grace` or anyone may freeze. The other two operators together may replace an operator's account and promise key. The other two replicas may replace a replica. A replacement counts from the next close. Two operators or two replicas acting together gain nothing from this that they could not already do.

## First day

The vault starts at sequence 0 with every account leaf `0` and `rest = H(REST, 0, 0, 0)`. The constructor computes that ledger root. The first close uses the same relation as every other.

## What observers learn

Deposits, funding, ticket payments and exits show their amount and address. Direct collection also shows how many notes were used and which of them have anything left. Observers also see the catalog, the number of members and key-change times, which positions forced an exit, the total value of tickets issued each day and how many decisions were settled. The named seeder of a round is known to be its first backer. Observers do not see balances, orders, scores, grants, who is paid for contributions without owning a node, or who else backs which node. Small groups and matching amounts can still reveal relationships.

Any two of the three operators together can read member data. A member who claims through an order slot also lets such a pair recognize that member's markers permanently. Collecting directly does not.

## Known limits

- Exits and other member calls fit from any account, but cost about three times more from an account class older than Sierra 1.7.0. Anyone may submit a member's exit proof for them, because the proof fixes the destination and amount.
- A member who joins in a day's close is not in that day's snapshot, so contributions on that day cannot be paid, even by a correction.
- An owner whose round has little or no backing still vests at that round's speed, and may back their own node. Who receives a node is therefore the catalog role's responsibility.
- Members, contributors and backers all share the same `members` positions. At most `nodes` contributors can have backers at one time.
- Operators can refuse a member an order slot, and one member can take several. Forced exits and direct collection are the remedy. There is no guarantee of being able to *enter* or transfer.
- Someone willing to lock `deposits × min_deposit` each day can use up that day's deposits. Nobody's money is held by this.
- The issuer or two operators can delay rewards. They cannot take them.
- The issuer can lock a day's rewards by never posting a decision before the final cutoff.
- The catalog role can stop new orders by not posting locks. Members can still leave and collect.

## Changes from v0.2

| v0.2 | v1 |
| --- | --- |
| A key change after the lock invalidated the pending close | Inputs are fixed at the scheduled lock |
| Partial exits and late awards invalidated each other's proofs | Any recorded note root is accepted |
| Pause had no end and led to a freeze | Resume, and closes continue during a pause |
| Members signed the finished close | One signature per order before the lock |
| The first state was planted by the tests | Empty state and the ordinary relation |
| A proven omission blocked all closes until a freeze | The locked inbox is cancelled |
| A partial exit needed two replicas | The member can rebuild the remainder alone |
| Any number of deposits had to fit in one close | A daily limit, and deposits that cannot be credited are returned |
| Leaving required an order slot | Forced exit and direct reward collection |
| Catalog and key roots were opaque values from one role | The vault computes them from public entries |
| SHA-256 trees checked outside the proof | All trees use `P` and are checked inside |
| Only node owners earned rewards | Any active member can earn. Nodes are only for having backers. |
| A node kept its owner for ever | A node that returns to phase 0 can be reused |
