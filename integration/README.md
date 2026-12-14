# Signed local records

Use Python 3.13 with `cryptography==51.0.1`, `starknet-py==0.30.0` and `poseidon-py==0.2.0`. From the repository root run

```sh
python3 -B -m unittest discover -s integration -v
python3 -B -m integration.reader
python3 -B -m integration.reader --fixture
```

The first reader command checks all three ABI files against the provisional manifest. The second generates an in-memory rehearsal and verifies the public side against a pinned synthetic anchor and two separately signed observations. To repeat that check on an exported public observation, run `python3 -B -m integration.reader --snapshot public.json --trust pinned.json --clock 259200`. Supply the public object as JSON and independently pin `{"anchor": ..., "keys": [...]}` with the predecessor, policy commitments, receipt cursors and two raw Ed25519 public keys in hex. Never take observer keys from the response being checked. The reader checks the 53 limbs, checkpoint Poseidon digest, continuity, deadlines, activation and aggregate custody. All modes are offline. A simulated accepted block cannot establish execution, live class identity, finality, proof validity or archive availability. Network operation remains disabled.

## Local signing and evidence

The experimental SNIP-12 revision 1 message binds a Stark account address, domain, vault, purpose, nonce, expiry and a SHA-256 commitment split into low and high unsigned 128-bit limbs. The payload uses compact, sorted JSON in the local integer schema. Signature verification uses pinned synthetic Stark keys. The SRC-6 helper tests only the single-felt success encoding. There is no network account lookup.

The fixture issuer accepts single-use evidence IDs scoped to its lifetime. Points are unsigned integers with no purchase, transfer, approval or redemption operation. Every eligible subject appears in registry order, including zeroes. Each node can open its own salted Merkle leaf using `Scores.opening` and `verify_score`. Revisions commit to the superseded proposal and disputes. Finalization waits for both day end and the dispute deadline. Missing decisions remain pending. The synthetic issuer retains its evidence in memory, can see every score, and assumes authenticated dispute intake. A durable issuer, disclosure controls, anti-collusion policy and funded correction authorization require separate validation.

## Member and recovery handoff

`integration.fixture.rehearse()` performs the scaled entry with ephemeral keys. Pass an optional `archive(core, view_public_key, outcome)` callback returning two unsigned integers in the order recovery root, archive digest. The core omits both fields to avoid a circular commitment. Without the callback these are serialization sentinels. Both fixture modes use the vault's Stark Poseidon receipt prefix for a day-two deposit of 100,000 units. The seed has a zero prefix, first deposit cursor at 1 and empty score queue. The new deposit uses payer 101, ID 8, target 9, kind 1, index 2 and original day 0.

The ordinary fixture uses the raw SHA-256 inbox and state trees directly. The [proof rehearsal](../proof/README.md) wraps them in blinded BN254 commitments, binds the encrypted disposition to that inbox, and retains the private path checks. The archive core uses the raw state tree in the successor position before the proof rehearsal derives the final successor. Both modes sign the finished observation. The submitted outcome, signed intent and view secret are private fixture data. Do not serialize or log the fixture object.

An entry of 0.100000 TST costs a non-refundable 0.015000 TST fee. The 0.085000 TST principal activates at the next opening. Backers collectively share 20% of any gross award. The term is 406 days and earnings can be zero. Quote calculations use integers, with the UTC boundary preserved through local timezone conversion.

The private checker validates Ed25519 authorization, two distinct intake signatures, a fixed eight-slot candidate path, an encrypted disposition and a separate state path. Outcome encryption uses ephemeral X25519, HKDF-SHA256 and AES-GCM with a padded 1,024-byte message. The local challenge function checks the conflicting leaf against the authenticated lock during the challenge interval. Keep this evidence private. A local conflict marker is insufficient to invoke the vault challenge relation. The grant checker expects an already authenticated allocation root.

`Journal.submit` takes an already authenticated entry and a trusted opening balance. Its SQLite file is sensitive local state. It binds the subject and operation ID to one payload and returns the original status on retry. Unknown or conflicting chain observations keep the hold pending. Only isolated tests opt into `simulate=True` to model inclusion, rejection and reorganization on disposable data. The default never releases an entry on synthetic observations. Initialization binds each SQLite file to one mode. Opening a journal in the other mode or opening an existing unlabelled history fails without changing it. There is no public fallback. No private signing, encryption, score or omission relation is claimed proven by these fixtures.
