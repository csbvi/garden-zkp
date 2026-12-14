#[starknet::contract]
pub mod GardenVault {
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use openzeppelin_interfaces::erc20::{
        IERC20Dispatcher, IERC20DispatcherTrait, IERC20MetadataDispatcher,
        IERC20MetadataDispatcherTrait,
    };
    use openzeppelin_interfaces::introspection::{ISRC5, ISRC5_ID};
    use openzeppelin_security::ReentrancyGuardComponent;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::{call_contract_syscall, get_class_hash_at_syscall};
    use starknet::{
        ContractAddress, SyscallResultTrait, get_block_timestamp, get_caller_address,
        get_contract_address, get_tx_info,
    };
    use super::super::protocol::{
        ADMISSION, CHALLENGE, Catalog, Checkpoint, Custody, DAY, GRACE, IGardenReadV1, IVault, LOCK,
        LOCK_END, Outcome, Payment, Profile, Roles, SEAL, Status, Target, read_id,
    };

    component!(path: ReentrancyGuardComponent, storage: guard, event: Guard);
    impl GuardInternal = ReentrancyGuardComponent::InternalImpl<ContractState>;

    #[derive(Copy, Drop, Serde, starknet::Store)]
    struct Receipt {
        payer: ContractAddress,
        amount: u64,
        kind: u8,
        index: u64,
        day: u32,
        target: felt252,
        original: u32,
    }
    #[derive(Copy, Drop, Serde, starknet::Store)]
    struct Decision {
        day: u32,
        root: felt252,
        deadline: u64,
    }
    #[derive(Copy, Drop, Serde, starknet::Store)]
    struct Adjustment {
        day: u32,
        amount: u64,
        basis: felt252,
    }
    #[storage]
    struct Storage {
        #[substorage(v0)]
        guard: ReentrancyGuardComponent::Storage,
        token: Target,
        verifier: Target,
        roles: Roles,
        rules: u256,
        authority: u256,
        paused: bool,
        frozen: bool,
        day: u32,
        latest: u64,
        history: Map<u64, Checkpoint>,
        catalogs: Map<u32, Catalog>,
        inbox: u256,
        challenged: bool,
        receipts: Map<felt252, Receipt>,
        refunded: Map<felt252, bool>,
        deposit_end: u64,
        deposit_start: u64,
        fund_end: u64,
        fund_start: u64,
        receipt_root: felt252,
        uncredited: u64,
        funding: u64,
        ledger: u64,
        tickets: u64,
        adjustments: Map<felt252, bool>,
        daily: u64,
        settled: Map<u32, bool>,
        approved: Map<felt252, Adjustment>,
        terminal_import: Map<felt252, bool>,
        decisions: Map<u64, Decision>,
        decided: Map<u32, bool>,
        head: u64,
        tail: u64,
        locked_tail: u64,
        availability: Map<felt252, u8>,
        spent: Map<felt252, bool>,
        notes: felt252,
        authorities: Map<u256, bool>,
    }
    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        #[flat]
        Guard: ReentrancyGuardComponent::Event,
        Sealed: Sealed,
        Received: Received,
        Paid: Paid,
    }
    #[derive(Drop, starknet::Event)]
    struct Sealed {
        #[key]
        sequence: u64,
        digest: felt252,
        effective_at: u64,
    }
    #[derive(Drop, starknet::Event)]
    struct Received {
        #[key]
        key: felt252,
        kind: u8,
        index: u64,
        amount: u64,
    }
    #[derive(Drop, starknet::Event)]
    struct Paid {
        #[key]
        marker: felt252,
        to: ContractAddress,
        amount: u64,
    }

    fn pinned(target: Target) {
        assert(target.address.is_non_zero() && target.class_hash.is_non_zero(), 'empty dependency');
        assert(
            get_class_hash_at_syscall(target.address).unwrap_syscall() == target.class_hash,
            'dependency class',
        );
    }
    #[constructor]
    fn constructor(
        ref self: ContractState,
        token: Target,
        verifier: Target,
        rules_hash: u256,
        authority: u256,
        roles: Roles,
        initial: Catalog,
    ) {
        assert(get_tx_info().unbox().chain_id == 'SN_SEPOLIA', 'Sepolia only');
        pinned(token);
        pinned(verifier);
        assert(
            token.address != verifier.address && rules_hash != 0 && authority != 0, 'configuration',
        );
        let contract_address = token.address;
        assert(IERC20MetadataDispatcher { contract_address }.decimals() == 6, 'precision');
        assert(IERC20Dispatcher { contract_address }.total_supply() == 1000000000, 'supply');
        let mut actors = array![];
        roles.serialize(ref actors);
        let mut remaining = actors.span();
        while let Some(actor) = remaining.pop_front() {
            assert(*actor != 0, 'empty role');
            for other in remaining {
                assert(*actor != *other, 'overlapping roles');
            };
        }
        self.token.write(token);
        self.verifier.write(verifier);
        self.roles.write(roles);
        self.rules.write(rules_hash);
        self.authority.write(authority);
        self.authorities.write(authority, true);
        assert(
            initial.nodes != 0 && initial.eligible != 0 && initial.offers != 0, 'initial catalog',
        );
        let day: u32 = (get_block_timestamp() / DAY).try_into().unwrap();
        self.day.write(day);
        self.catalogs.write(day, initial);
    }

    #[abi(embed_v0)]
    impl Discovery of ISRC5<ContractState> {
        fn supports_interface(self: @ContractState, interface_id: felt252) -> bool {
            interface_id == ISRC5_ID || interface_id == read_id()
        }
    }
    #[abi(embed_v0)]
    impl Read of IGardenReadV1<ContractState> {
        fn profile(self: @ContractState) -> Profile {
            Profile {
                chain: 'SN_SEPOLIA',
                vault: get_contract_address(),
                asset: self.token.read().address,
                rules_hash: self.rules.read(),
                proof_profile: 1,
                schema: 1,
            }
        }
        fn checkpoint(self: @ContractState, sequence: u64) -> Checkpoint {
            assert(sequence > 0 && sequence <= self.latest.read(), 'checkpoint');
            self.history.read(sequence)
        }
        fn status(self: @ContractState) -> Status {
            let latest_sequence = self.latest.read();
            let cp = self.history.read(latest_sequence);
            let active_sequence = if cp.effective_at > get_block_timestamp() {
                latest_sequence - 1
            } else {
                latest_sequence
            };
            let next_deadline = self.deadline();
            let mode = if self.frozen.read() {
                3
            } else if get_block_timestamp() >= next_deadline {
                2
            } else if self.paused.read() {
                1
            } else {
                0
            };
            Status { mode, latest_sequence, active_sequence, next_deadline }
        }
        fn receipt_status(self: @ContractState, key: felt252) -> u8 {
            let r = self.receipts.read(key);
            if r.kind == 0 {
                return 0;
            }
            if self.refunded.read(key) {
                return 3;
            }
            if self.terminal_import.read(key) || (r.kind == 2 && self.settled.read(r.day)) {
                return 2;
            }
            let cursor = if r.kind == 1 {
                self.deposit_start.read()
            } else {
                self.fund_start.read()
            };
            if r.index <= cursor {
                2
            } else {
                1
            }
        }
    }

    #[generate_trait]
    impl Internal of InternalTrait {
        fn start(self: @ContractState) -> u64 {
            self.day.read().into() * DAY
        }
        fn deadline(self: @ContractState) -> u64 {
            let due = if self.challenged.read() {
                CHALLENGE
            } else {
                DAY
            };
            let close = self.start() + due + GRACE;
            let award = self.decisions.read(self.head.read()).deadline;
            if award != 0 && award < close {
                award
            } else {
                close
            }
        }
        fn live(self: @ContractState) {
            assert(!self.frozen.read() && get_block_timestamp() < self.deadline(), 'freeze due');
            assert(!self.paused.read(), 'paused');
        }
        fn intake(self: @ContractState) {
            self.live();
            let start = self.start();
            assert(
                get_block_timestamp() >= start && get_block_timestamp() < start + ADMISSION,
                'admission',
            );
        }
        fn asset(self: @ContractState) -> IERC20Dispatcher {
            let token = self.token.read();
            pinned(token);
            IERC20Dispatcher { contract_address: token.address }
        }
        fn balance(self: @ContractState) -> u256 {
            self.asset().balance_of(get_contract_address())
        }
        fn covered(self: @ContractState) -> Custody {
            let deposits = self.uncredited.read();
            let funding = self.funding.read();
            let ledger = self.ledger.read();
            let tickets = self.tickets.read();
            let backing: u256 = (deposits + funding + ledger + tickets).into();
            let balance = self.balance();
            assert(balance >= backing, 'deficit');
            Custody { deposits, funding, ledger, tickets, surplus: balance - backing }
        }
        fn receive(
            ref self: ContractState,
            id: felt252,
            amount: u64,
            kind: u8,
            target: felt252,
            original: u32,
        ) -> felt252 {
            let payer = get_caller_address();
            let vault = get_contract_address();
            let day = self.day.read();
            assert(id != 0 && amount != 0 && payer != vault && target != 0, 'bad receipt');
            let key = poseidon_hash_span(
                array![
                    'RECEIPT', vault.into(), self.token.read().address.into(), payer.into(),
                    kind.into(), id,
                ]
                    .span(),
            );
            let prior = self.receipts.read(key);
            if prior.kind != 0 {
                assert(
                    prior.amount == amount && prior.target == target && prior.original == original,
                    'receipt conflict',
                );
                return key;
            }
            self.intake();
            self.covered();
            let index = if kind == 1 {
                let idx = self.deposit_end.read() + 1;
                self.deposit_end.write(idx);
                self.uncredited.write(self.uncredited.read() + amount);
                idx
            } else {
                assert(payer == self.roles.read().funder, 'funder');
                if kind == 3 {
                    let auth = self.approved.read(target);
                    assert(
                        auth.day == original
                            && auth.amount == amount
                            && !self.adjustments.read(target),
                        'adjustment',
                    );
                    self.adjustments.write(target, true);
                } else {
                    assert(day == original, 'funding day');
                    self.daily.write(self.daily.read() + amount);
                }
                let idx = self.fund_end.read() + 1;
                self.fund_end.write(idx);
                self.funding.write(self.funding.read() + amount);
                idx
            };
            let token = self.asset();
            let before = token.balance_of(vault);
            let source = token.balance_of(payer);
            let value: u256 = amount.into();
            let data = array![payer.into(), vault.into(), amount.into(), 0];
            transfer_exact(token.contract_address, selector!("transfer_from"), data.span());
            assert(
                token.balance_of(vault) == before
                    + value && token.balance_of(payer)
                    + value == source,
                'deposit delta',
            );
            let receipt = Receipt { payer, amount, kind, index, day, target, original };
            let mut leaf = array!['PREFIX', self.receipt_root.read(), key];
            receipt.serialize(ref leaf);
            if kind == 3 {
                self.approved.read(target).serialize(ref leaf);
            }
            self.receipt_root.write(poseidon_hash_span(leaf.span()));
            self.receipts.write(key, receipt);
            self.emit(Received { key, kind, index, amount });
            key
        }
        fn pay(ref self: ContractState, to: ContractAddress, amount: u64, marker: felt252) {
            let vault = get_contract_address();
            assert(to.is_non_zero() && to != vault && amount > 0, 'destination');
            let token = self.asset();
            let before = token.balance_of(vault);
            let recipient = token.balance_of(to);
            let value: u256 = amount.into();
            transfer_exact(
                token.contract_address,
                selector!("transfer"),
                array![to.into(), amount.into(), 0].span(),
            );
            assert(
                token.balance_of(vault)
                    + value == before && token.balance_of(to) == recipient
                    + value,
                'payment delta',
            );
            self.emit(Paid { marker, to, amount });
        }
        fn verify(self: @ContractState, statement: Span<felt252>, proof: Span<felt252>) -> felt252 {
            let target = self.verifier.read();
            pinned(target);
            assert(proof.len() > 0 && proof.len() <= 4096, 'proof length');
            let mut input = array![];
            statement.serialize(ref input);
            proof.serialize(ref input);
            let returned = call_contract_syscall(target.address, selector!("verify"), input.span())
                .unwrap_syscall();
            let expected = poseidon_hash_span(statement);
            assert(
                returned.len() == 1 && *returned.at(0) == expected && expected != 0,
                'proof mismatch',
            );
            expected
        }
        fn certified(self: @ContractState, digest: felt252) {
            let mask = self.availability.read(digest);
            assert(mask == 3 || mask == 5 || mask == 6 || mask == 7, 'replicas');
        }
        fn consume(ref self: ContractState, marker: felt252) {
            assert(marker != 0 && !self.spent.read(marker), 'spent');
            self.spent.write(marker, true);
        }
        fn domain(self: @ContractState, kind: felt252) -> Array<felt252> {
            let mut fields = array!['VAULT', 1];
            let chain: felt252 = 'SN_SEPOLIA';
            wide(ref fields, chain);
            wide(ref fields, get_contract_address().into());
            wide(ref fields, self.token.read().address.into());
            self.rules.read().serialize(ref fields);
            fields.append(1);
            fields.append(kind);
            fields
        }
        fn prior_decisions(self: @ContractState) -> Span<Decision> {
            let mut batch = array![];
            let mut index = self.head.read();
            let end = if self.inbox.read() == 0 {
                self.tail.read()
            } else {
                self.locked_tail.read()
            };
            // Each deadline is immutable posting time + GRACE. The scheduled
            // cutoff also applies to a delayed lock or a day with no lock.
            let cutoff = self.start() + LOCK + GRACE;
            while index < end && batch.len() < 2 {
                let decision = self.decisions.read(index);
                if decision.deadline >= cutoff {
                    break;
                }
                batch.append(decision);
                index += 1;
            };
            batch.span()
        }
        fn vector(
            self: @ContractState, outcome: Outcome, missed: bool, batch: Span<Decision>,
        ) -> Span<felt252> {
            let mut fields = self.domain(if missed {
                2
            } else {
                1
            });
            let seq = self.latest.read();
            let day = self.day.read();
            let catalog = self.catalogs.read(day);
            let effective = self.start() + DAY;
            let inbox = if missed {
                0
            } else {
                self.inbox.read()
            };
            fields.append((seq + 1).into());
            fields.append(day.into());
            fields.append(effective.into());
            self.history.read(seq).ledger_root.serialize(ref fields);
            fields.append(self.ledger.read().into());
            catalog.serialize(ref fields);
            inbox.serialize(ref fields);
            fields.append(self.deposit_start.read().into());
            fields.append(self.deposit_end.read().into());
            fields.append(self.fund_start.read().into());
            fields.append(self.fund_end.read().into());
            wide(ref fields, self.receipt_root.read());
            fields.append(self.uncredited.read().into());
            fields.append(self.funding.read().into());
            let mut reference = array!['PENDING', self.head.read().into()];
            let mut scores = array!['DECISIONS', batch.len().into()];
            for decision in batch {
                (*decision).serialize(ref reference);
                scores.append(*decision.root);
            };
            // Preserve the empty sentinel and single-score encoding.
            let score_root = match batch.len() {
                0 => {
                    reference.append_span(array![0, 0, 0].span());
                    0
                },
                1 => *batch.at(0).root,
                _ => poseidon_hash_span(scores.span()),
            };
            wide(ref fields, score_root);
            wide(ref fields, poseidon_hash_span(reference.span()));
            self.authority.read().serialize(ref fields);
            fields.append(effective.into());
            outcome.serialize(ref fields);
            fields.span()
        }
        fn close(ref self: ContractState, outcome: Outcome, proof: Span<felt252>, missed: bool) {
            self.live();
            self.covered();
            let now = get_block_timestamp();
            let start = self.start();
            let effective_at = start + DAY;
            assert(!self.challenged.read(), 'unresolved challenge');
            if missed {
                assert(now >= effective_at && outcome.tickets_issued == 0, 'catchup');
            } else {
                assert(
                    self.inbox.read() != 0 && now >= start + CHALLENGE && now < start + SEAL,
                    'seal window',
                );
            }
            assert(
                outcome.next_root != 0
                    && outcome.recovery_root != 0
                    && outcome.archive_digest != 0
                    && outcome.disposition_root != 0,
                'empty commitment',
            );
            assert(outcome.tickets_issued == 0 || outcome.ticket_root != 0, 'ticket root');
            let imported = self.uncredited.read() + self.funding.read();
            assert(
                self.ledger.read() + imported == outcome.next_ledger_total + outcome.tickets_issued,
                'liability',
            );
            let batch = self.prior_decisions();
            let statement = self.vector(outcome, missed, batch);
            let hash = self.verify(statement, proof);
            self.certified(hash);
            let seq = self.latest.read();
            let sequence = seq + 1;
            let previous_digest = self.history.read(seq).digest;
            let digest = poseidon_hash_span(array!['CHECKPOINT', previous_digest, hash].span());
            let day = self.day.read();
            self
                .history
                .write(
                    sequence,
                    Checkpoint {
                        digest,
                        ledger_root: outcome.next_root,
                        catalog_root: self.catalogs.read(day).nodes,
                        disposition_root: outcome.disposition_root,
                        effective_at,
                        previous_digest,
                        recovery_root: outcome.recovery_root,
                        ticket_root: outcome.ticket_root,
                        archive_digest: outcome.archive_digest,
                    },
                );
            self.ledger.write(outcome.next_ledger_total);
            self.tickets.write(self.tickets.read() + outcome.tickets_issued);
            self.deposit_start.write(self.deposit_end.read());
            self.fund_start.write(self.fund_end.read());
            self.uncredited.write(0);
            self.funding.write(0);
            self.daily.write(0);
            for decision in batch {
                self.settled.write(*decision.day, true);
            };
            if !batch.is_empty() {
                self.head.write(self.head.read() + batch.len().into());
            }
            self.latest.write(sequence);
            self.inbox.write(0);
            self.day.write(day + 1);
            if self.catalogs.read(day + 1).nodes == 0 {
                self.catalogs.write(day + 1, self.catalogs.read(day));
            }
            self.emit(Sealed { sequence, digest, effective_at });
        }
        fn spend(ref self: ContractState, payment: Payment, proof: Span<felt252>, ticket: bool) {
            self.covered();
            let seq = payment.sequence;
            assert(seq <= self.latest.read(), 'unknown sequence');
            let cp = self.history.read(seq);
            assert(
                payment.clock >= cp.effective_at && payment.clock <= get_block_timestamp(),
                'activation',
            );
            let mut fields = self.domain(if ticket {
                3
            } else {
                4
            });
            if ticket {
                assert(seq != 0 && cp.ticket_root != 0 && payment.successor == 0, 'ticket');
                cp.ticket_root.serialize(ref fields);
            } else {
                assert(self.frozen.read() && seq == self.latest.read(), 'frozen only');
                cp.ledger_root.serialize(ref fields);
                fields.append(self.notes.read());
            }
            self.authority.read().serialize(ref fields);
            assert(
                (payment.successor != 0) == (payment.successor_archive != 0), 'successor archive',
            );
            payment.serialize(ref fields);
            let digest = self.verify(fields.span(), proof);
            if payment.successor != 0 {
                self.certified(digest);
            }
            self.consume(payment.marker);
            if ticket {
                self.tickets.write(self.tickets.read() - payment.amount);
            } else {
                self.ledger.write(self.ledger.read() - payment.amount);
                if payment.successor != 0 {
                    self
                        .notes
                        .write(
                            poseidon_hash_span(
                                array![
                                    'CHANGE', self.notes.read(), payment.successor.low.into(),
                                    payment.successor.high.into(), digest,
                                ]
                                    .span(),
                            ),
                        );
                }
            }
            self.pay(payment.to, payment.amount, payment.marker);
        }
    }
    // A token dispatcher can accept trailing words. Require the canonical
    // one-word true before reconciling both balance deltas.
    fn transfer_exact(token: ContractAddress, entry: felt252, data: Span<felt252>) {
        let result = call_contract_syscall(token, entry, data).unwrap_syscall();
        assert(result.len() == 1 && *result.at(0) == 1, 'token return');
    }
    fn wide(ref fields: Array<felt252>, word: felt252) {
        let n: u256 = word.into();
        n.serialize(ref fields);
    }

    #[abi(embed_v0)]
    impl Vault of IVault<ContractState> {
        fn custody(self: @ContractState) -> Custody {
            self.covered()
        }
        fn dependencies(self: @ContractState) -> (Target, Target) {
            (self.token.read(), self.verifier.read())
        }
        fn deposit(ref self: ContractState, id: felt252, amount: u64, target: felt252) -> felt252 {
            self.guard.start();
            let key = self.receive(id, amount, 1, target, 0);
            self.guard.end();
            key
        }
        fn fund_day(ref self: ContractState, id: felt252, day: u32, amount: u64) -> felt252 {
            self.guard.start();
            let key = self.receive(id, amount, 2, 'REWARD', day);
            self.guard.end();
            key
        }
        fn approve_correction(
            ref self: ContractState,
            original: u32,
            adjustment: felt252,
            amount: u64,
            basis: felt252,
        ) {
            self.guard.start();
            self.intake();
            assert(
                get_caller_address() == self.roles.read().issuer && self.settled.read(original),
                'issuer',
            );
            assert(
                amount > 0
                    && adjustment != 0
                    && basis != 0
                    && self.approved.read(adjustment).amount == 0,
                'adjustment',
            );
            self.approved.write(adjustment, Adjustment { day: original, amount, basis });
            self.guard.end();
        }
        fn fund_correction(
            ref self: ContractState, id: felt252, amount: u64, original: u32, adjustment: felt252,
        ) -> felt252 {
            self.guard.start();
            let key = self.receive(id, amount, 3, adjustment, original);
            self.guard.end();
            key
        }
        fn catalog_at(self: @ContractState, day: u32) -> Catalog {
            self.catalogs.read(day)
        }
        fn publish_catalog(ref self: ContractState, day: u32, snapshot: Catalog) {
            self.guard.start();
            self.intake();
            assert(get_caller_address() == self.roles.read().catalog, 'catalog');
            assert(day == self.day.read() + 1 && self.catalogs.read(day).nodes == 0, 'catalog day');
            assert(
                snapshot.nodes != 0 && snapshot.eligible != 0 && snapshot.offers != 0,
                'empty catalog',
            );
            self.catalogs.write(day, snapshot);
            self.guard.end();
        }
        fn post_decision(ref self: ContractState, day: u32, commitment: felt252) {
            self.guard.start();
            if !self.frozen.read() {
                self.live();
            }
            assert(get_caller_address() == self.roles.read().issuer, 'issuer');
            let end: u64 = (day.into() + 1_u64) * DAY;
            // A binding opening may carry a hidden budget with no new receipts.
            // Freeze also binds the current opening without a seal. In both
            // cases the proof determines the budget, including zero.
            let current = self.day.read();
            let binding = day < current || (self.frozen.read() && day == current);
            assert(
                get_block_timestamp() >= end
                    && binding
                    && self.catalogs.read(day).eligible != 0
                    && !self.decided.read(day)
                    && commitment != 0,
                'decision',
            );
            self.decided.write(day, true);
            let tail = self.tail.read();
            self
                .decisions
                .write(
                    tail,
                    Decision { day, root: commitment, deadline: get_block_timestamp() + GRACE },
                );
            self.tail.write(tail + 1);
            self.guard.end();
        }
        fn lock_inputs(ref self: ContractState, inbox: u256) {
            self.guard.start();
            self.live();
            assert(get_caller_address() == self.roles.read().catalog, 'catalog');
            let now = get_block_timestamp();
            assert(now >= self.start() + LOCK && now < self.start() + LOCK_END, 'lock window');
            assert(self.inbox.read() == 0 && inbox != 0, 'inbox');
            self.locked_tail.write(self.tail.read());
            self.inbox.write(inbox);
            self.guard.end();
        }
        fn challenge(ref self: ContractState, marker: felt252, proof: Span<felt252>) {
            self.guard.start();
            self.live();
            assert(
                self.inbox.read() != 0
                    && !self.challenged.read()
                    && get_block_timestamp() < self.start()
                    + CHALLENGE,
                'challenge window',
            );
            let mut fields = self.domain(5);
            fields.append(self.day.read().into());
            self.inbox.read().serialize(ref fields);
            fields.append(marker);
            self.verify(fields.span(), proof);
            self.consume(marker);
            self.challenged.write(true);
            self.guard.end();
        }
        fn attest(ref self: ContractState, digest: felt252) {
            self.guard.start();
            let r = self.roles.read();
            let caller = get_caller_address();
            let bit: u8 = if caller == r.replica_a {
                1
            } else if caller == r.replica_b {
                2
            } else {
                assert(caller == r.replica_c, 'replica');
                4
            };
            self.availability.write(digest, self.availability.read(digest) | bit);
            self.guard.end();
        }
        fn close_statement(self: @ContractState, outcome: Outcome, missed: bool) -> Span<felt252> {
            self.vector(outcome, missed, self.prior_decisions())
        }
        fn seal(ref self: ContractState, outcome: Outcome, proof: Span<felt252>) {
            self.guard.start();
            self.close(outcome, proof, false);
            self.guard.end();
        }
        fn catch_up(ref self: ContractState, outcome: Outcome, proof: Span<felt252>) {
            self.guard.start();
            self.close(outcome, proof, true);
            self.guard.end();
        }
        fn pause(ref self: ContractState) {
            self.guard.start();
            assert(get_caller_address() == self.roles.read().guardian, 'guardian');
            self.paused.write(true);
            self.guard.end();
        }
        fn freeze(ref self: ContractState) {
            self.guard.start();
            assert(get_block_timestamp() >= self.deadline() && !self.frozen.read(), 'freeze');
            self.frozen.write(true);
            self.guard.end();
        }
        fn refund_uncredited(ref self: ContractState, key: felt252) {
            self.guard.start();
            self.covered();
            let r = self.receipts.read(key);
            assert(self.frozen.read() && r.kind == 1 && self.receipt_status(key) == 1, 'refund');
            self.refunded.write(key, true);
            self.uncredited.write(self.uncredited.read() - r.amount);
            self.pay(r.payer, r.amount, key);
            self.guard.end();
        }
        fn collect(ref self: ContractState, payment: Payment, proof: Span<felt252>) {
            self.guard.start();
            self.spend(payment, proof, true);
            self.guard.end();
        }
        fn spend_frozen(ref self: ContractState, payment: Payment, proof: Span<felt252>) {
            self.guard.start();
            self.spend(payment, proof, false);
            self.guard.end();
        }
        fn rotate_authority(
            ref self: ContractState, next: u256, marker: felt252, proof: Span<felt252>,
        ) {
            self.guard.start();
            assert(next != 0 && !self.authorities.read(next), 'old authority');
            let mut fields = self.domain(6);
            self.authority.read().serialize(ref fields);
            next.serialize(ref fields);
            fields.append(marker);
            self.verify(fields.span(), proof);
            self.consume(marker);
            self.authorities.write(next, true);
            self.authority.write(next);
            self.guard.end();
        }
        fn terminal_statement(
            self: @ContractState,
            day: u32,
            correction: felt252,
            award_root: u256,
            archive_digest: u256,
        ) -> Span<felt252> {
            let cp = self.history.read(self.latest.read());
            assert(self.frozen.read() && get_block_timestamp() >= cp.effective_at, 'frozen');
            assert(award_root != 0 && archive_digest != 0, 'empty commitment');
            let mut fields = self.domain(if correction == 0 {
                7
            } else {
                8
            });
            fields.append(cp.digest);
            fields.append(self.notes.read());
            self.authority.read().serialize(ref fields);
            fields.append(self.receipt_root.read());
            fields.append(day.into());
            self.catalogs.read(day).serialize(ref fields);
            if correction == 0 {
                let index = self.head.read();
                let decision = self.decisions.read(index);
                assert(index < self.tail.read() && decision.day == day, 'award');
                decision.serialize(ref fields);
                let pending = if day == self.day.read() {
                    self.daily.read()
                } else {
                    0
                };
                fields.append(pending.into());
            } else {
                let r = self.receipts.read(correction);
                assert(
                    r.kind == 3 && r.original == day && self.receipt_status(correction) == 1,
                    'adjustment',
                );
                fields.append(correction);
                r.serialize(ref fields);
                self.approved.read(r.target).serialize(ref fields);
            }
            award_root.serialize(ref fields);
            archive_digest.serialize(ref fields);
            fields.span()
        }
        fn complete_frozen(
            ref self: ContractState,
            day: u32,
            correction: felt252,
            award_root: u256,
            archive_digest: u256,
            proof: Span<felt252>,
        ) {
            self.guard.start();
            self.covered();
            let statement = self.terminal_statement(day, correction, award_root, archive_digest);
            let digest = self.verify(statement, proof);
            self.certified(digest);
            let amount = if correction == 0 {
                self.head.write(self.head.read() + 1);
                self.settled.write(day, true);
                if day == self.day.read() {
                    let value = self.daily.read();
                    self.daily.write(0);
                    value
                } else {
                    0
                }
            } else {
                self.terminal_import.write(correction, true);
                self.receipts.read(correction).amount
            };
            self.ledger.write(self.ledger.read() + amount);
            self.funding.write(self.funding.read() - amount);
            self.notes.write(poseidon_hash_span(array!['AWARD', self.notes.read(), digest].span()));
            self.guard.end();
        }
    }
}
