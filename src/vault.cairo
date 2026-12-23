//! The version 1 vault. protocol/v1/statements.md says what it checks and what each proof checks.
#[starknet::contract]
pub mod GardenVault {
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use openzeppelin_interfaces::erc20::{
        IERC20Dispatcher, IERC20DispatcherTrait, IERC20MetadataDispatcher,
        IERC20MetadataDispatcherTrait,
    };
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
    use crate::catalog::{CLOSING, ENDED, Entry, EntryTrait};
    use crate::hashing::{MODULUS, chain, empty_root, node, pack, tree};
    use crate::lists::{decision_list, deposit_list, forced_list, refresh_list};
    use crate::protocol::{
        ACCOUNT, Books, CHALLENGE, COLLECT, CORRECTION, CREDITED, Checkpoint, Close, Custody,
        DayInputs, Decision, DecisionInput, Deposit, DepositInput, EXIT, Exit, FORCED, FREEZE_DUE,
        FROZEN, ForcedExit, ForcedInput, IVault, KEYS, Keys, LATE_AWARD, LATE_CORRECTION, MISSED,
        Member, NORMAL, NOTES, OPERATOR, ORDINARY, PAUSED, Point, Profile, REFUNDED, REPLICA,
        RETURNED, RefreshInput, Roles, SEAL, Seat, Status, Target, WAITING,
    };
    use crate::router::{IRouterDispatcher, IRouterDispatcherTrait};
    use crate::settings::{self as setting, Settings, SettingsTrait};

    component!(path: ReentrancyGuardComponent, storage: guard, event: Guard);
    impl GuardInternal = ReentrancyGuardComponent::InternalImpl<ContractState>;

    #[derive(Copy, Drop, starknet::Store)]
    struct DepositRecord {
        payer: ContractAddress,
        amount: u64,
        day: u32,
        target: u256,
    }
    /// Roots as they stood at one scheduled lock.
    #[derive(Copy, Drop, starknet::Store)]
    struct Cut {
        key_root: u256,
        note_root: u256,
    }
    /// Where the open day stands.
    #[derive(Copy, Drop, starknet::Store)]
    struct Open {
        day: u32,
        sequence: u64,
        ledger_root: u256,
        inbox_root: u256,
        cancelled: bool,
    }
    /// Everything is numbered from zero. Each pair is the oldest waiting and the next number.
    #[derive(Copy, Drop, starknet::Store)]
    struct Queues {
        deposit_first: u64,
        deposit_next: u64,
        decision_head: u32,
        decision_next: u32,
        activated: u32,
        members: u32,
        change_head: u64,
        change_next: u64,
        forced_head: u64,
        forced_next: u64,
    }
    #[storage]
    struct Storage {
        #[substorage(v0)]
        guard: ReentrancyGuardComponent::Storage,
        // Every setting in the order of the rules hash.
        settings: Map<u32, felt252>,
        rules: u256,
        context: u256,
        token: Target,
        router: Target,
        funder: ContractAddress,
        issuer: ContractAddress,
        catalog_role: ContractAddress,
        guardian: ContractAddress,
        // Seats by role and slot.
        seats: Map<(u8, u8), Seat>,
        pending_seats: Map<(u8, u8), Seat>,
        seat_version: Map<(u8, u8), u64>,
        // Approval bits of operators and replicas, by the hash of what they approve.
        approvals: Map<felt252, u8>,
        paused: bool,
        frozen_at: u64,
        first_day: u32,
        open: Open,
        books: Books,
        queues: Queues,
        checkpoints: Map<u64, Checkpoint>,
        snapshots: Map<u32, u256>,
        deposits: Map<u64, DepositRecord>,
        deposit_state: Map<u64, u8>,
        decisions: Map<u32, Decision>,
        // Number plus one of the ordinary decision of a day.
        decided: Map<u32, u32>,
        correction_approved: Map<felt252, bool>,
        // Members and the public key tree.
        members: Map<u32, Member>,
        subjects: Map<u256, bool>,
        key_nodes: Map<(u32, u32), u256>,
        key_root: u256,
        key_replaced_at: Map<u256, u64>,
        changes: Map<u64, u32>,
        forced: Map<u32, ForcedExit>,
        forced_queue: Map<u64, u32>,
        // Append-only note tree.
        frontier: Map<u32, u256>,
        note_count: u64,
        note_root: u256,
        note_roots: Map<u256, bool>,
        spent: Map<u256, bool>,
        // Roots at each scheduled lock, kept once something changed after it.
        cuts: Map<u32, Cut>,
        cut_next: u32,
        // Entries of `catalog_day`, the latest day with a root.
        entries: Map<u32, Entry>,
        closing_since: Map<u32, u32>,
        catalog_roots: Map<u32, u256>,
        catalog_day: u32,
        catalog_ended: bool,
        // Digests of lists without entries.
        no_deposits: u256,
        no_refresh: u256,
        no_forced: u256,
        no_decisions: u256,
    }
    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        #[flat]
        Guard: ReentrancyGuardComponent::Event,
        Deposited: Deposited,
        Refunded: Refunded,
        Funded: Funded,
        CatalogPublished: CatalogPublished,
        KeysSet: KeysSet,
        DecisionPosted: DecisionPosted,
        Locked: Locked,
        Cancelled: Cancelled,
        Closed: Closed,
        Awarded: Awarded,
        LeafAppended: LeafAppended,
        ForcedExitQueued: ForcedExitQueued,
        Paid: Paid,
        PauseSet: PauseSet,
        Freeze: Freeze,
        SeatReplaced: SeatReplaced,
    }
    #[derive(Drop, starknet::Event)]
    struct Deposited {
        #[key]
        number: u64,
        #[key]
        payer: ContractAddress,
        day: u32,
        amount: u64,
        target: u256,
    }
    #[derive(Drop, starknet::Event)]
    struct Refunded {
        #[key]
        number: u64,
        payer: ContractAddress,
        amount: u64,
    }
    #[derive(Drop, starknet::Event)]
    struct Funded {
        #[key]
        day: u32,
        amount: u64,
    }
    #[derive(Drop, starknet::Event)]
    struct CatalogPublished {
        #[key]
        day: u32,
        root: u256,
        entries: Span<Entry>,
    }
    #[derive(Drop, starknet::Event)]
    struct KeysSet {
        #[key]
        index: u32,
        subject: u256,
        epoch: u32,
        keys: Keys,
        root: u256,
    }
    #[derive(Drop, starknet::Event)]
    struct DecisionPosted {
        #[key]
        number: u32,
        #[key]
        day: u32,
        kind: u8,
        amount: u64,
        score_root: u256,
    }
    #[derive(Drop, starknet::Event)]
    struct Locked {
        #[key]
        day: u32,
        inbox_root: u256,
    }
    #[derive(Drop, starknet::Event)]
    struct Cancelled {
        #[key]
        day: u32,
    }
    #[derive(Drop, starknet::Event)]
    struct Closed {
        #[key]
        sequence: u64,
        #[key]
        day: u32,
        kind: u8,
        statement: u256,
        close: Close,
    }
    #[derive(Drop, starknet::Event)]
    struct Awarded {
        #[key]
        number: u32,
        statement: u256,
        batch_root: u256,
        bulletin_root: u256,
    }
    #[derive(Drop, starknet::Event)]
    struct LeafAppended {
        #[key]
        position: u64,
        leaf: u256,
        root: u256,
        /// What an exit left. A bulletin holds those of a close or late award.
        commitments: Span<u256>,
    }
    #[derive(Drop, starknet::Event)]
    struct ForcedExitQueued {
        #[key]
        index: u32,
        destination: ContractAddress,
    }
    #[derive(Drop, starknet::Event)]
    struct Paid {
        #[key]
        kind: u8,
        #[key]
        destination: ContractAddress,
        amount: u64,
        marker: u256,
    }
    #[derive(Drop, starknet::Event)]
    struct PauseSet {
        paused: bool,
    }
    #[derive(Drop, starknet::Event)]
    struct Freeze {
        day: u32,
    }
    #[derive(Drop, starknet::Event)]
    struct SeatReplaced {
        #[key]
        role: u8,
        #[key]
        slot: u8,
        next: Seat,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState, token: Target, router: Target, settings: Settings, roles: Roles,
    ) {
        assert(get_tx_info().unbox().chain_id == 'SN_SEPOLIA', 'Sepolia only');
        let settings = BoxTrait::new(settings);
        settings.check();
        self.set_dependencies(token, router, settings.decimals);
        self.set_config(settings);
        self.set_roles(roles);
        let rules = settings.rules();
        self.rules.write(rules);
        self.context.write(context_of(token.address, rules));
        self.set_opening(settings);
        self.no_deposits.write(deposit_list(array![].span(), settings.deposits));
        self.no_refresh.write(refresh_list(array![].span(), settings.refresh));
        self.no_forced.write(forced_list(array![].span(), settings.forced));
        self.no_decisions.write(decision_list(array![].span(), settings.decisions));
    }

    #[inline(never)]
    fn context_of(token: ContractAddress, rules: u256) -> u256 {
        let vault: felt252 = get_contract_address().into();
        let asset: felt252 = token.into();
        chain(
            'CTX', array![1, 'SN_SEPOLIA'_felt252.into(), vault.into(), asset.into(), rules].span(),
        )
    }
    #[inline(never)]
    fn pinned(target: Target) {
        assert(target.address.is_non_zero() && target.class_hash.is_non_zero(), 'empty dependency');
        assert(
            get_class_hash_at_syscall(target.address).unwrap_syscall() == target.class_hash,
            'dependency class',
        );
    }
    /// Every point with a zero coordinate has a small order, the identity among them. A proof
    /// covers the subgroup of member keys. Whoever sets a promise key must check its subgroup
    /// beforehand.
    #[inline(never)]
    fn check_key(key: Point) {
        assert(key.x < MODULUS && key.y < MODULUS && key.x != 0 && key.y != 0, 'key');
    }
    #[inline(never)]
    fn no_key() -> Point {
        Point { x: 0, y: 0 }
    }
    #[inline(never)]
    fn distinct(mut actors: Span<ContractAddress>) {
        while let Some(actor) = actors.pop_front() {
            assert(actor.is_non_zero(), 'empty role');
            for other in actors {
                assert(actor != other, 'overlapping roles');
            }
        }
    }
    /// The hash under which operators and replicas approve something.
    #[inline(never)]
    fn approval(tag: felt252, words: Span<u256>) -> felt252 {
        let mut fields = array![tag];
        for word in words {
            word.serialize(ref fields);
        }
        poseidon_hash_span(fields.span())
    }
    #[inline(never)]
    fn decision_approval(day: u32, kind: u8, amount: u64, score_root: u256) -> felt252 {
        approval('DECISION', array![day.into(), kind.into(), amount.into(), score_root].span())
    }
    #[inline(never)]
    fn statement_approval(statement: u256) -> felt252 {
        approval('STATEMENT', array![statement].span())
    }
    #[inline(never)]
    fn inbox_approval(day: u32, inbox_root: u256) -> felt252 {
        approval('INBOX', array![day.into(), inbox_root].span())
    }
    // Require the canonical one-word true before reconciling both balances.
    #[inline(never)]
    fn transfer_exact(token: ContractAddress, entry: felt252, data: Span<felt252>) {
        let result = call_contract_syscall(token, entry, data).unwrap_syscall();
        assert(result.len() == 1 && *result.at(0) == 1, 'token return');
    }
    /// A day's deposits split by the returned mask, and the corrections it settles.
    #[derive(Copy, Drop)]
    struct Imports {
        credited: u64,
        returned: u64,
        corrections: u64,
    }

    #[generate_trait]
    impl Setup of SetupTrait {
        #[inline(never)]
        fn set_dependencies(ref self: ContractState, token: Target, router: Target, decimals: u8) {
            pinned(token);
            pinned(router);
            let contract_address = token.address;
            assert(contract_address != router.address, 'configuration');
            assert(
                IERC20MetadataDispatcher { contract_address }.decimals() == decimals, 'precision',
            );
            self.token.write(token);
            self.router.write(router);
        }
        #[inline(never)]
        fn set_roles(ref self: ContractState, roles: Roles) {
            assert(roles.operators.len() == 3 && roles.replicas.len() == 3, 'seats');
            self.funder.write(roles.funder);
            self.issuer.write(roles.issuer);
            self.catalog_role.write(roles.catalog);
            self.guardian.write(roles.guardian);
            let mut actors = array![roles.funder, roles.issuer, roles.catalog, roles.guardian];
            for slot in 0_u8..3_u8 {
                let operator = *roles.operators.at(slot.into());
                check_key(operator.key);
                self.set_seat(OPERATOR, slot, operator);
                let address = *roles.replicas.at(slot.into());
                self.set_seat(REPLICA, slot, Seat { address, key: no_key() });
                actors.append(operator.address);
                actors.append(address);
            }
            distinct(actors.span());
        }
        /// Empty accounts, trees and catalog on the day of deployment.
        #[inline(never)]
        fn set_opening(ref self: ContractState, settings: Box<Settings>) {
            let day: u32 = (get_block_timestamp() / settings.clock.day).try_into().unwrap();
            self.first_day.write(day);
            let accounts = empty_root(settings.key_depth);
            self.key_root.write(accounts);
            self.note_root.write(empty_root(settings.note_depth));
            let rest = chain('REST', array![0, 0, 0].span());
            let ledger_root = chain('LEDGER', array![accounts, rest].span());
            self
                .open
                .write(Open { day, sequence: 0, ledger_root, inbox_root: 0, cancelled: false });
            let mut entries = array![];
            for position in 0..settings.nodes {
                entries.append(EntryTrait::vacant(position.try_into().unwrap(), 0, 0, settings));
            }
            self.set_entries(entries.span());
            self.catalog_day.write(day);
            self.catalog_roots.write(day, root_of(entries.span()));
        }
    }

    // One small function for each stored group keeps the contract within the size limit.
    #[generate_trait]
    impl Cells of CellsTrait {
        #[inline(never)]
        fn enter(ref self: ContractState) {
            self.guard.start();
        }
        #[inline(never)]
        fn leave(ref self: ContractState) {
            self.guard.end();
        }
        #[inline(never)]
        fn log(ref self: ContractState, event: Event) {
            self.emit(event);
        }
        #[inline(never)]
        fn set_config(ref self: ContractState, settings: Box<Settings>) {
            let mut fields = array![];
            settings.unbox().serialize(ref fields);
            for position in 0..setting::COUNT {
                self.settings.write(position, *fields.at(position));
            }
        }
        #[inline(never)]
        fn config(self: @ContractState) -> Box<Settings> {
            let mut fields = array![];
            for position in 0..setting::COUNT {
                fields.append(self.settings.read(position));
            }
            let mut fields = fields.span();
            BoxTrait::new(Serde::deserialize(ref fields).unwrap())
        }
        #[inline(never)]
        fn time(self: @ContractState, position: u32) -> u64 {
            self.settings.read(position).try_into().unwrap()
        }
        #[inline(never)]
        fn size(self: @ContractState, position: u32) -> u32 {
            self.settings.read(position).try_into().unwrap()
        }
        #[inline(never)]
        fn state(self: @ContractState) -> Open {
            self.open.read()
        }
        #[inline(never)]
        fn set_state(ref self: ContractState, state: Open) {
            self.open.write(state);
        }
        #[inline(never)]
        fn owed(self: @ContractState) -> Books {
            self.books.read()
        }
        #[inline(never)]
        fn set_owed(ref self: ContractState, books: Books) {
            self.books.write(books);
        }
        #[inline(never)]
        fn lines(self: @ContractState) -> Queues {
            self.queues.read()
        }
        #[inline(never)]
        fn set_lines(ref self: ContractState, queues: Queues) {
            self.queues.write(queues);
        }
        #[inline(never)]
        fn decision_at(self: @ContractState, number: u32) -> Decision {
            assert(number < self.queues.decision_next.read(), 'decision');
            self.decisions.read(number)
        }
        #[inline(never)]
        fn set_decision(ref self: ContractState, number: u32, decision: Decision) {
            self.decisions.write(number, decision);
        }
        #[inline(never)]
        fn member_at(self: @ContractState, index: u32) -> Member {
            assert(index < self.queues.members.read(), 'member');
            self.members.read(index)
        }
        #[inline(never)]
        fn set_member(ref self: ContractState, index: u32, member: Member) {
            self.members.write(index, member);
        }
        #[inline(never)]
        fn request_of(self: @ContractState, index: u32) -> ForcedExit {
            self.forced.read(index)
        }
        #[inline(never)]
        fn set_request(ref self: ContractState, index: u32, request: ForcedExit) {
            self.forced.write(index, request);
        }
        #[inline(never)]
        fn seat_at(self: @ContractState, role: u8, slot: u8) -> Seat {
            self.seats.read((role, slot))
        }
        #[inline(never)]
        fn set_seat(ref self: ContractState, role: u8, slot: u8, seat: Seat) {
            self.seats.write((role, slot), seat);
        }
        #[inline(never)]
        fn pending_seat(self: @ContractState, role: u8, slot: u8) -> Seat {
            self.pending_seats.read((role, slot))
        }
        #[inline(never)]
        fn set_pending_seat(ref self: ContractState, role: u8, slot: u8, seat: Seat) {
            self.pending_seats.write((role, slot), seat);
        }
        #[inline(never)]
        fn set_deposit_state(ref self: ContractState, number: u64, state: u8) {
            self.deposit_state.write(number, state);
        }
        #[inline(never)]
        fn is_marked(self: @ContractState, marker: u256) -> bool {
            self.spent.read(marker)
        }
        #[inline(never)]
        fn mark(ref self: ContractState, marker: u256) {
            self.spent.write(marker, true);
        }
        #[inline(never)]
        fn entry_at(self: @ContractState, position: u32) -> Entry {
            self.entries.read(position)
        }
        #[inline(never)]
        fn set_entries(ref self: ContractState, entries: Span<Entry>) {
            for entry in entries {
                self.entries.write((*entry.node).into(), *entry);
            }
        }
        #[inline(never)]
        fn deposit_at(self: @ContractState, number: u64) -> Deposit {
            let queues = self.lines();
            assert(number < queues.deposit_next, 'deposit');
            let record = self.deposits.read(number);
            let mut state = self.deposit_state.read(number);
            if state == 0 {
                state = if number < queues.deposit_first {
                    CREDITED
                } else {
                    WAITING
                };
            }
            Deposit {
                payer: record.payer,
                amount: record.amount,
                day: record.day,
                target: record.target,
                state,
            }
        }
        #[inline(never)]
        fn decided_number(self: @ContractState, day: u32) -> u32 {
            self.decided.read(day)
        }
        #[inline(never)]
        fn snapshot_of(self: @ContractState, day: u32) -> u256 {
            self.snapshots.read(day)
        }
        #[inline(never)]
        fn note_state(self: @ContractState) -> (u256, u64) {
            (self.note_root.read(), self.note_count.read())
        }
        #[inline(never)]
        fn recorded(self: @ContractState, root: u256) {
            assert(self.note_roots.read(root), 'note root');
        }
        #[inline(never)]
        fn has(self: @ContractState, address: ContractAddress) {
            assert(get_caller_address() == address, 'role');
        }
        #[inline(never)]
        fn only_issuer(self: @ContractState) {
            self.has(self.issuer.read());
        }
        #[inline(never)]
        fn only_funder(self: @ContractState) {
            self.has(self.funder.read());
        }
        #[inline(never)]
        fn only_catalog(self: @ContractState) {
            self.has(self.catalog_role.read());
        }
        #[inline(never)]
        fn set_paused(ref self: ContractState, paused: bool) {
            self.enter();
            self.has(self.guardian.read());
            self.paused.write(paused);
            self.log(Event::PauseSet(PauseSet { paused }));
            self.leave();
        }
    }

    #[generate_trait]
    impl Clocks of ClocksTrait {
        /// Seconds since the open day began. Refuses a moment before it.
        #[inline(never)]
        fn elapsed(self: @ContractState) -> u64 {
            let start = self.effective_at();
            let now = get_block_timestamp();
            assert(now >= start, 'day not started');
            now - start
        }
        /// When the last close took effect, which is when the open day begins.
        #[inline(never)]
        fn effective_at(self: @ContractState) -> u64 {
            self.open.day.read().into() * self.time(setting::DAY)
        }
        #[inline(never)]
        fn lock_of(self: @ContractState, day: u32) -> u64 {
            day.into() * self.time(setting::DAY) + self.time(setting::LOCK)
        }
        #[inline(never)]
        fn deadline(self: @ContractState) -> u64 {
            let grace = self.time(setting::GRACE);
            let close = self.effective_at() + self.time(setting::DAY) + grace;
            let queues = self.lines();
            if queues.decision_head == queues.decision_next {
                return close;
            }
            let award = self.decision_at(queues.decision_head).posted_at + grace;
            if award < close {
                award
            } else {
                close
            }
        }
        #[inline(never)]
        fn frozen(self: @ContractState) -> bool {
            self.frozen_at.read() != 0
        }
        #[inline(never)]
        fn due(self: @ContractState) -> bool {
            get_block_timestamp() >= self.deadline()
        }
        /// Neither frozen nor due for a freeze.
        #[inline(never)]
        fn live(self: @ContractState) {
            assert(!self.frozen(), 'frozen');
            assert(!self.due(), 'freeze due');
        }
        #[inline(never)]
        fn running(self: @ContractState) {
            self.live();
            assert(!self.paused.read(), 'paused');
        }
        /// Deposits, funding and enrolment need every earlier day closed.
        #[inline(never)]
        fn intake(self: @ContractState) {
            self.running();
            assert(self.elapsed() < self.time(setting::ADMISSION_END), 'intake');
        }
        /// Keep the key and note roots of every scheduled lock that has passed. Call this before
        /// changing either root. The grace period limits the loop to a few days.
        #[inline(never)]
        fn cut(ref self: ContractState) {
            if self.frozen() || self.due() {
                return;
            }
            let now = get_block_timestamp();
            let mut day = core::cmp::max(self.cut_next.read(), self.open.day.read());
            while now >= self.lock_of(day) {
                self.keep_roots(day);
                day += 1;
                self.cut_next.write(day);
            }
        }
        #[inline(never)]
        fn keep_roots(ref self: ContractState, day: u32) {
            self.cuts.write(day, self.roots());
        }
        #[inline(never)]
        fn roots(self: @ContractState) -> Cut {
            Cut { key_root: self.key_root.read(), note_root: self.note_root.read() }
        }
        #[inline(never)]
        fn roots_at_lock(self: @ContractState, day: u32) -> Cut {
            if day < self.cut_next.read() {
                self.cuts.read(day)
            } else {
                self.roots()
            }
        }
        /// After a freeze the issuer has one more grace period.
        #[inline(never)]
        fn final_cutoff(self: @ContractState) -> bool {
            get_block_timestamp() >= self.frozen_at.read() + self.time(setting::GRACE)
        }
        #[inline(never)]
        fn issuing(self: @ContractState) {
            self.only_issuer();
            if self.frozen() {
                assert(!self.final_cutoff(), 'final cutoff');
            } else {
                self.live();
            }
        }
    }

    #[generate_trait]
    impl Money of MoneyTrait {
        #[inline(never)]
        fn asset(self: @ContractState) -> ContractAddress {
            let token = self.token.read();
            pinned(token);
            token.address
        }
        /// All money the vault has yet to import or pay, and everything ever paid from the total.
        #[inline(never)]
        fn recorded_sum(self: @ContractState) -> u128 {
            let books = self.owed();
            let mut sum: u128 = 0;
            for part in array![
                books.waiting, books.returned, books.funding, books.corrections, books.total,
                books.tickets,
            ] {
                sum += part.into();
            }
            sum
        }
        /// Refuse to continue while the vault holds less than it owes.
        #[inline(never)]
        fn covered(self: @ContractState) -> Custody {
            let books = self.owed();
            let owed: u256 = (self.recorded_sum() - books.paid_out.into()).into();
            let balance = balance_of(self.asset(), get_contract_address());
            assert(balance >= owed, 'deficit');
            Custody { books, surplus: balance - owed }
        }
        #[inline(never)]
        fn receive(ref self: ContractState, amount: u64) {
            self.covered();
            // Past this no close could state its total in 64 bits, and the vault would stop.
            assert(self.recorded_sum() + amount.into() < 0x10000000000000000, 'total limit');
            let payer = get_caller_address();
            let vault = get_contract_address();
            let data = array![payer.into(), vault.into(), amount.into(), 0];
            self.move(payer, vault, amount, selector!("transfer_from"), data.span());
        }
        /// The caller has checked `covered` before reducing what the vault owes.
        #[inline(never)]
        fn pay(ref self: ContractState, to: ContractAddress, amount: u64) {
            let data = array![to.into(), amount.into(), 0];
            self.move(get_contract_address(), to, amount, selector!("transfer"), data.span());
        }
        #[inline(never)]
        fn move(
            ref self: ContractState,
            from: ContractAddress,
            to: ContractAddress,
            amount: u64,
            entry: felt252,
            data: Span<felt252>,
        ) {
            let token = self.asset();
            let (source, target) = (balance_of(token, from), balance_of(token, to));
            transfer_exact(token, entry, data);
            let value: u256 = amount.into();
            assert(
                balance_of(token, from)
                    + value == source && balance_of(token, to) == target
                    + value,
                'token delta',
            );
        }
        #[inline(never)]
        fn usable(self: @ContractState, to: ContractAddress) {
            assert(
                to.is_non_zero() && to != get_contract_address() && to != self.token.read().address,
                'destination',
            );
        }
        #[inline(never)]
        fn spend(ref self: ContractState, marker: u256) {
            assert(marker != 0 && marker < MODULUS, 'marker');
            assert(!self.is_marked(marker), 'spent');
            self.mark(marker);
        }
    }
    #[inline(never)]
    fn balance_of(contract_address: ContractAddress, account: ContractAddress) -> u256 {
        IERC20Dispatcher { contract_address }.balance_of(account)
    }

    #[generate_trait]
    impl Proofs of ProofsTrait {
        #[inline(never)]
        fn statement(self: @ContractState, kind: u8, words: Span<u256>) -> u256 {
            let mut fields = array![self.context.read(), kind.into()];
            fields.append_span(words);
            chain('STATEMENT', fields.span())
        }
        #[inline(never)]
        fn verify(self: @ContractState, kind: u8, statement: u256, proof: Span<felt252>) {
            let router = self.router.read();
            pinned(router);
            let router = IRouterDispatcher { contract_address: router.address };
            assert(router.verify(kind, statement, proof), 'proof mismatch');
        }
        #[inline(never)]
        fn prove(self: @ContractState, kind: u8, words: Span<u256>, proof: Span<felt252>) {
            self.verify(kind, self.statement(kind, words), proof);
        }
        /// Record the caller's approval and return its slot.
        #[inline(never)]
        fn approve(ref self: ContractState, role: u8, key: felt252) -> u8 {
            let caller = get_caller_address();
            let mut slot = 0_u8;
            let mut bit = 1_u8;
            while self.seat_at(role, slot).address != caller {
                slot += 1;
                bit *= 2;
                assert(slot < 3, 'role');
            }
            self.approvals.write(key, self.approvals.read(key) | bit);
            slot
        }
        #[inline(never)]
        fn approved(self: @ContractState, key: felt252) -> bool {
            let mask = self.approvals.read(key);
            mask == 3 || mask >= 5
        }
        #[inline(never)]
        fn attested(self: @ContractState, key: felt252) {
            assert(self.approved(key), 'replicas');
        }
        #[inline(never)]
        fn confirmed(self: @ContractState, key: felt252, score_root: u256) {
            assert(score_root != 0 && score_root < MODULUS, 'score root');
            assert(self.approved(key), 'operators');
        }
        /// Replacements count from the next close, or at once after a freeze.
        #[inline(never)]
        fn apply_seats(ref self: ContractState) {
            for role in 0_u8..2_u8 {
                for slot in 0_u8..3_u8 {
                    self.apply_seat(role, slot);
                }
            }
        }
        #[inline(never)]
        fn apply_seat(ref self: ContractState, role: u8, slot: u8) {
            let next = self.pending_seat(role, slot);
            if next.address.is_non_zero() {
                self.set_seat(role, slot, next);
                self.set_pending_seat(role, slot, Seat { address: Zero::zero(), key: no_key() });
                self.log(Event::SeatReplaced(SeatReplaced { role, slot, next }));
            }
        }
        /// A replacement may keep the address of its own seat and change only the key.
        #[inline(never)]
        fn unassigned(self: @ContractState, address: ContractAddress, own_role: u8, own_slot: u8) {
            let mut actors = array![
                address, self.funder.read(), self.issuer.read(), self.catalog_role.read(),
                self.guardian.read(),
            ];
            for role in 0_u8..2_u8 {
                for slot in 0_u8..3_u8 {
                    if role != own_role || slot != own_slot {
                        actors.append(self.next_address(role, slot));
                    }
                }
            }
            distinct(actors.span());
        }
        #[inline(never)]
        fn next_address(self: @ContractState, role: u8, slot: u8) -> ContractAddress {
            let pending = self.pending_seat(role, slot).address;
            if pending.is_non_zero() {
                pending
            } else {
                self.seat_at(role, slot).address
            }
        }
    }

    #[generate_trait]
    impl Trees of TreesTrait {
        #[inline(never)]
        fn append(ref self: ContractState, tag: felt252, root: u256, commitments: Span<u256>) {
            self.cut();
            let leaf = chain(tag, array![root].span());
            let (_, position) = self.note_state();
            let mut index = position;
            let mut value = leaf;
            let mut stored = false;
            for level in 0..self.size(setting::NOTE_DEPTH) {
                if index % 2 == 0 {
                    // Only the first left node on the path is needed by later leaves.
                    if !stored {
                        self.set_frontier(level, value);
                        stored = true;
                    }
                    value = node(value, empty_root(level));
                } else {
                    value = node(self.frontier_at(level), value);
                }
                index /= 2;
            }
            assert(index == 0, 'note tree full');
            self.set_notes(value, position + 1);
            self
                .log(
                    Event::LeafAppended(LeafAppended { position, leaf, root: value, commitments }),
                );
        }
        #[inline(never)]
        fn frontier_at(self: @ContractState, level: u32) -> u256 {
            self.frontier.read(level)
        }
        #[inline(never)]
        fn set_frontier(ref self: ContractState, level: u32, value: u256) {
            self.frontier.write(level, value);
        }
        #[inline(never)]
        fn set_notes(ref self: ContractState, root: u256, count: u64) {
            self.note_count.write(count);
            self.note_root.write(root);
            self.note_roots.write(root, true);
        }
        #[inline(never)]
        fn key_node(self: @ContractState, level: u32, index: u32) -> u256 {
            let value = self.key_nodes.read((level, index));
            if value == 0 {
                empty_root(level)
            } else {
                value
            }
        }
        #[inline(never)]
        fn set_key_node(ref self: ContractState, level: u32, index: u32, value: u256) {
            self.key_nodes.write((level, index), value);
        }
        #[inline(never)]
        fn set_key_leaf(ref self: ContractState, index: u32, leaf: u256) -> u256 {
            self.cut();
            let mut position = index;
            let mut value = leaf;
            for level in 0..self.size(setting::KEY_DEPTH) {
                self.set_key_node(level, position, value);
                value =
                    if position % 2 == 0 {
                        node(value, self.key_node(level, position + 1))
                    } else {
                        node(self.key_node(level, position - 1), value)
                    };
                position /= 2;
            }
            self.set_key_root(value);
            value
        }
        #[inline(never)]
        fn set_key_root(ref self: ContractState, root: u256) {
            self.key_replaced_at.write(self.key_root.read(), get_block_timestamp());
            self.key_root.write(root);
        }
        #[inline(never)]
        fn usable_key_root(self: @ContractState, root: u256) {
            if root != self.key_root.read() {
                let replaced = self.key_replaced_at.read(root);
                let overlap = self.time(setting::KEY_OVERLAP);
                assert(replaced != 0 && get_block_timestamp() < replaced + overlap, 'key root');
            }
        }
        /// Prove and store one position's keys. Both enrolment and a change end here.
        #[inline(never)]
        fn set_keys(
            ref self: ContractState,
            index: u32,
            subject: u256,
            epoch: u32,
            keys: Keys,
            proof: Span<felt252>,
        ) {
            check_key(keys.spend);
            check_key(keys.view);
            let fields = array![
                index.into(), subject, epoch.into(), keys.spend.x, keys.spend.y, keys.view.x,
                keys.view.y, keys.recovery,
            ];
            let leaf = chain('KEY', fields.span());
            // A position without a member holds the empty leaf, 0.
            let old_leaf = self.key_node(0, index);
            let words = array![index.into(), old_leaf, leaf, subject, epoch.into()];
            self.prove(KEYS, words.span(), proof);
            let root = self.set_key_leaf(index, leaf);
            self.log(Event::KeysSet(KeysSet { index, subject, epoch, keys, root }));
        }
    }

    #[inline(never)]
    fn root_of(entries: Span<Entry>) -> u256 {
        let mut leaves = array![];
        for entry in entries {
            leaves.append(entry.leaf());
        }
        tree(leaves.span())
    }
    #[inline(never)]
    fn one_node_each(entries: Span<Entry>) {
        let mut rest = entries;
        while let Some(entry) = rest.pop_front() {
            for other in rest {
                assert(*entry.owner == 0 || entry.owner != other.owner, 'one node each');
            }
        }
    }
    #[generate_trait]
    impl CatalogDays of CatalogDaysTrait {
        /// The entries of the day after `catalog_day` when nothing is published for it.
        #[inline(never)]
        fn carried(self: @ContractState) -> Span<Entry> {
            let settings = self.config();
            let mut entries = array![];
            for position in 0..settings.nodes {
                entries.append(self.entry_at(position).carried(settings));
            }
            entries.span()
        }
        #[inline(never)]
        fn catalog_root_at(self: @ContractState, day: u32) -> u256 {
            self.catalog_roots.read(day)
        }
        /// The root of a day, whether or not anything was published for it.
        #[inline(never)]
        fn catalog_root_of(self: @ContractState, day: u32) -> u256 {
            let known = self.catalog_day.read();
            if day <= known {
                self.catalog_root_at(day)
            } else if self.catalog_ended.read() {
                root_of(self.carried())
            } else {
                self.catalog_root_at(known)
            }
        }
        /// Carry the entries forward to `day`. Every close does this, so the gap stays short.
        #[inline(never)]
        fn roll(ref self: ContractState, day: u32) {
            let mut known = self.catalog_day.read();
            if known >= day {
                return;
            }
            let mut root = self.catalog_root_at(known);
            if self.catalog_ended.read() {
                let entries = self.carried();
                root = root_of(entries);
                self.set_entries(entries);
            }
            while known < day {
                known += 1;
                self.set_catalog(known, root, false);
            }
        }
        #[inline(never)]
        fn set_catalog(ref self: ContractState, day: u32, root: u256, ended: bool) {
            self.catalog_roots.write(day, root);
            self.catalog_day.write(day);
            self.catalog_ended.write(ended);
        }
        /// `position` is a member position plus one, or zero for nobody.
        #[inline(never)]
        fn active(self: @ContractState, position: u8) {
            assert(position == 0 || self.member_at(position.into() - 1).active, 'inactive member');
        }
        #[inline(never)]
        fn check_entry(ref self: ContractState, entry: Entry, day: u32, settings: Box<Settings>) {
            let position = entry.node.into();
            let prior = self.entry_at(position);
            entry.check(prior, settings);
            self.active(entry.owner);
            self.active(entry.seeder);
            if entry.phase == CLOSING && prior.phase != CLOSING {
                self.closing_since.write(position, day);
            }
            if entry.phase == ENDED {
                let since = self.closing_since.read(position);
                assert(day >= since + settings.closing_days, 'closing days');
            }
        }
    }

    #[generate_trait]
    impl Days of DaysTrait {
        #[inline(never)]
        fn open_deposits(self: @ContractState, queues: Queues) -> Array<DepositInput> {
            let mut deposits = array![];
            for number in queues.deposit_first..queues.deposit_next {
                let deposit = self.deposit_at(number);
                deposits.append(DepositInput { amount: deposit.amount, target: deposit.target });
            }
            deposits
        }
        /// Enrolments first, then changes, each in order of arrival.
        #[inline(never)]
        fn open_refresh(
            self: @ContractState, queues: Queues, cutoff: u64, size: u32,
        ) -> Array<RefreshInput> {
            let mut refresh = array![];
            let mut index = queues.activated;
            while index < queues.members && self.add_refresh(ref refresh, index, cutoff, size) {
                index += 1;
            }
            let mut change = queues.change_head;
            while change < queues.change_next
                && self.add_refresh(ref refresh, self.changes.read(change), cutoff, size) {
                change += 1;
            }
            refresh
        }
        #[inline(never)]
        fn add_refresh(
            self: @ContractState,
            ref refresh: Array<RefreshInput>,
            index: u32,
            cutoff: u64,
            size: u32,
        ) -> bool {
            let member = self.member_at(index);
            if refresh.len() == size || member.queued_at >= cutoff {
                return false;
            }
            refresh.append(RefreshInput { index, subject: member.subject, view: member.view });
            true
        }
        #[inline(never)]
        fn open_forced(
            self: @ContractState, queues: Queues, cutoff: u64, size: u32,
        ) -> Array<ForcedInput> {
            let mut forced = array![];
            let mut request = queues.forced_head;
            while request < queues.forced_next && forced.len() < size {
                let index = self.forced_queue.read(request);
                let exit = self.request_of(index);
                if exit.requested_at >= cutoff {
                    break;
                }
                forced.append(ForcedInput { index, destination: exit.destination });
                request += 1;
            }
            forced
        }
        #[inline(never)]
        fn open_decisions(
            self: @ContractState, head: u32, cutoff: u64, count: u32,
        ) -> Array<DecisionInput> {
            let mut selected = array![];
            for number in head..head + count {
                let decision = self.decision_at(number);
                assert(decision.posted_at < cutoff, 'late decision');
                selected
                    .append(
                        DecisionInput {
                            number,
                            day: decision.day,
                            kind: decision.kind,
                            amount: decision.amount,
                            snapshot_root: self.snapshot_of(decision.day),
                            score_root: decision.score_root,
                        },
                    );
            }
            selected
        }
        #[inline(never)]
        fn inputs(self: @ContractState, kind: u8, decisions: u32) -> Box<DayInputs> {
            assert(kind == SEAL || kind == MISSED, 'kind');
            let settings = self.config();
            let state = self.state();
            let queues = self.lines();
            let books = self.owed();
            let cutoff = self.lock_of(state.day);
            assert(decisions <= settings.decisions, 'decisions');
            let (roots, inbox_root) = if kind == SEAL {
                (self.roots_at_lock(state.day), state.inbox_root)
            } else {
                (Cut { key_root: 0, note_root: 0 }, 0)
            };
            BoxTrait::new(
                DayInputs {
                    sequence: state.sequence + 1,
                    day: state.day,
                    ledger_root: state.ledger_root,
                    total: books.total,
                    catalog_root: self.catalog_root_of(state.day),
                    key_root: roots.key_root,
                    inbox_root,
                    note_root: roots.note_root,
                    funding: books.funding,
                    deposits: self.open_deposits(queues).span(),
                    refresh: self.open_refresh(queues, cutoff, settings.refresh).span(),
                    forced: self.open_forced(queues, cutoff, settings.forced).span(),
                    decisions: self.open_decisions(queues.decision_head, cutoff, decisions).span(),
                },
            )
        }
        /// Bit `i` is set when marker `i` was spent before this close.
        #[inline(never)]
        fn spent_mask(self: @ContractState, markers: Span<u256>) -> u64 {
            let mut mask = 0_u64;
            let mut bit = 1_u64;
            for marker in markers {
                assert(*marker != 0, 'marker');
                if self.is_marked(*marker) {
                    mask += bit;
                }
                bit *= 2;
            }
            mask
        }
        // The digest of a list without entries is stored, so a quiet day costs less.
        #[inline(never)]
        fn add_lists(self: @ContractState, ref words: Array<u256>, inputs: Box<DayInputs>) {
            let settings = self.config();
            words
                .append(
                    if inputs.deposits.is_empty() {
                        self.no_deposits.read()
                    } else {
                        deposit_list(inputs.deposits, settings.deposits)
                    },
                );
            words
                .append(
                    if inputs.refresh.is_empty() {
                        self.no_refresh.read()
                    } else {
                        refresh_list(inputs.refresh, settings.refresh)
                    },
                );
            words
                .append(
                    if inputs.forced.is_empty() {
                        self.no_forced.read()
                    } else {
                        forced_list(inputs.forced, settings.forced)
                    },
                );
            words
                .append(
                    if inputs.decisions.is_empty() {
                        self.no_decisions.read()
                    } else {
                        decision_list(inputs.decisions, settings.decisions)
                    },
                );
        }
        #[inline(never)]
        fn day_statement(
            self: @ContractState, kind: u8, inputs: Box<DayInputs>, close: Box<Close>,
        ) -> u256 {
            assert(close.markers.len() == self.size(setting::SLOTS), 'markers');
            let numbers = array![
                (inputs.sequence, 64), (inputs.day.into(), 32), (close.tickets_issued, 64),
                (close.returned.into(), 16), (self.spent_mask(close.markers), 8),
            ];
            let totals = array![(inputs.total, 64), (inputs.funding, 64), (close.next_total, 64)];
            let mut words = array![
                pack(numbers.span()), pack(totals.span()), inputs.ledger_root, inputs.catalog_root,
                inputs.key_root, inputs.inbox_root, inputs.note_root, close.next_ledger_root,
                close.batch_root, close.snapshot_root, close.bulletin_root,
            ];
            self.add_lists(ref words, inputs);
            words.append(chain('MARKERS', close.markers));
            self.statement(kind, words.span())
        }
        #[inline(never)]
        fn close_window(self: @ContractState, kind: u8) {
            let elapsed = self.elapsed();
            if kind == SEAL {
                let state = self.state();
                assert(state.inbox_root != 0 && !state.cancelled, 'inbox');
                assert(
                    elapsed >= self.time(setting::CHALLENGE_END)
                        && elapsed < self.time(setting::SEAL_END),
                    'seal window',
                );
            } else {
                assert(elapsed >= self.time(setting::DAY), 'day not over');
            }
        }
        /// Mark the returned deposits and settled decisions, and add up what the close imports.
        #[inline(never)]
        fn import(ref self: ContractState, inputs: Box<DayInputs>, returned: u16) -> Imports {
            let mut mask = returned;
            let mut number = self.lines().deposit_first;
            let mut sums = Imports { credited: 0, returned: 0, corrections: 0 };
            for deposit in inputs.deposits {
                if mask % 2 == 1 {
                    sums.returned += *deposit.amount;
                    self.set_deposit_state(number, RETURNED);
                } else {
                    sums.credited += *deposit.amount;
                }
                mask /= 2;
                number += 1;
            }
            assert(mask == 0, 'returned mask');
            for decision in inputs.decisions {
                sums.corrections += *decision.amount;
                self.settle(*decision.number);
            }
            sums
        }
        #[inline(never)]
        fn settle(ref self: ContractState, number: u32) {
            let decision = self.decision_at(number);
            assert(!decision.settled, 'settled');
            self.set_decision(number, Decision { settled: true, ..decision });
        }
        #[inline(never)]
        fn import_books(ref self: ContractState, sums: Imports, close: Box<Close>) {
            let books = self.owed();
            assert(
                close.next_total
                    + close.tickets_issued == books.total
                    + sums.credited
                    + books.funding
                    + sums.corrections,
                'total',
            );
            assert(close.next_total >= books.paid_out, 'paid out');
            self
                .set_owed(
                    Books {
                        waiting: books.waiting - sums.credited - sums.returned,
                        returned: books.returned + sums.returned,
                        funding: 0,
                        corrections: books.corrections - sums.corrections,
                        total: close.next_total,
                        paid_out: books.paid_out,
                        tickets: books.tickets + close.tickets_issued,
                    },
                );
        }
        #[inline(never)]
        fn advance_queues(ref self: ContractState, inputs: Box<DayInputs>) {
            let mut queues = self.lines();
            for entry in inputs.refresh {
                let index = *entry.index;
                let member = self.member_at(index);
                self.set_member(index, Member { active: true, queued: false, ..member });
                if index == queues.activated {
                    queues.activated += 1;
                } else {
                    queues.change_head += 1;
                }
            }
            for entry in inputs.forced {
                let request = self.request_of(*entry.index);
                self.set_request(*entry.index, ForcedExit { waiting: false, ..request });
                queues.forced_head += 1;
            }
            queues.deposit_first = queues.deposit_next;
            queues.decision_head += inputs.decisions.len();
            self.set_lines(queues);
        }
        #[inline(never)]
        fn accept(ref self: ContractState, kind: u8, close: Box<Close>, proof: Span<felt252>) {
            self.live();
            self.covered();
            self.close_window(kind);
            assert(
                close.next_ledger_root != 0
                    && close.batch_root != 0
                    && close.snapshot_root != 0
                    && close.bulletin_root != 0,
                'empty root',
            );
            let inputs = self.inputs(kind, close.decisions);
            let statement = self.day_statement(kind, inputs, close);
            self.attested(statement_approval(statement));
            self.verify(kind, statement, proof);

            // Every later change depends on what is read above, never the other way round.
            let sums = self.import(inputs, close.returned);
            self.import_books(sums, close);
            self.advance_queues(inputs);
            // A claim can repeat a marker that is spent or used earlier in this close.
            for marker in close.markers {
                self.mark(*marker);
            }
            self.roll(inputs.day);
            self.append('BATCH', close.batch_root, array![].span());
            self.record(inputs.day, inputs.sequence, close);
            self.apply_seats();
            self
                .log(
                    Event::Closed(
                        Closed {
                            sequence: inputs.sequence,
                            day: inputs.day,
                            kind,
                            statement,
                            close: close.unbox(),
                        },
                    ),
                );
        }
        #[inline(never)]
        fn record(ref self: ContractState, day: u32, sequence: u64, close: Box<Close>) {
            let ledger_root = close.next_ledger_root;
            let bulletin_root = close.bulletin_root;
            self.snapshots.write(day, close.snapshot_root);
            self.checkpoints.write(sequence, Checkpoint { day, ledger_root, bulletin_root });
            self
                .set_state(
                    Open { day: day + 1, sequence, ledger_root, inbox_root: 0, cancelled: false },
                );
        }
        #[inline(never)]
        fn enqueue_decision(
            ref self: ContractState, day: u32, kind: u8, amount: u64, score_root: u256,
        ) -> u32 {
            let queues = self.lines();
            let number = queues.decision_next;
            assert(
                self.frozen() || number - queues.decision_head < self.size(setting::DECISIONS),
                'decision queue',
            );
            self.queues.decision_next.write(number + 1);
            let posted_at = get_block_timestamp();
            self
                .post(
                    number, Decision { day, kind, amount, score_root, posted_at, settled: false },
                );
            number
        }
        #[inline(never)]
        fn post(ref self: ContractState, number: u32, decision: Decision) {
            self.set_decision(number, decision);
            let Decision { day, kind, amount, score_root, posted_at: _, settled: _ } = decision;
            self
                .log(
                    Event::DecisionPosted(DecisionPosted { number, day, kind, amount, score_root }),
                );
        }
        #[inline(never)]
        fn ordinary_settled(self: @ContractState, day: u32) {
            let number = self.decided_number(day);
            assert(number != 0 && self.decision_at(number - 1).settled, 'day not settled');
        }
        /// The statement of a late award, its kind, and the funding it imports.
        #[inline(never)]
        fn award_parts(
            self: @ContractState, number: u32, batch_root: u256, bulletin_root: u256,
        ) -> (u256, u8, u64) {
            assert(self.frozen(), 'not frozen');
            let decision = self.decision_at(number);
            let state = self.state();
            let mut kind = LATE_AWARD;
            let mut funding = 0;
            if decision.kind == CORRECTION {
                self.ordinary_settled(decision.day);
                kind = LATE_CORRECTION;
            } else if decision.day == state.day {
                funding = self.owed().funding;
            }
            // Only the unclosed day has no snapshot.
            let words = array![
                number.into(), decision.day.into(), decision.score_root,
                self.snapshot_of(decision.day), state.ledger_root,
                self.catalog_root_of(decision.day), funding.into(), decision.amount.into(),
                batch_root, bulletin_root,
            ];
            (self.statement(kind, words.span()), kind, funding)
        }
    }

    #[generate_trait]
    impl Leaving of LeavingTrait {
        #[inline(never)]
        fn forced_checks(self: @ContractState, exit: Box<Exit>) {
            assert(!self.frozen(), 'frozen');
            assert(exit.position > 0, 'position');
            assert(
                exit.amount == 0 && exit.remainder_root == 0 && exit.note_root == 0, 'forced exit',
            );
            for marker in exit.markers {
                assert(*marker == 0, 'forced exit');
            }
            let index = exit.position - 1;
            assert(self.member_at(index).active, 'inactive member');
            let request = self.request_of(index);
            assert(!request.waiting, 'exit waiting');
            let age = get_block_timestamp() - exit.clock;
            assert(exit.clock > request.clock && age <= self.time(setting::KEY_OVERLAP), 'clock');
        }
        /// Returns the final ledger root and sequence, which only an account exit uses.
        #[inline(never)]
        fn paid_checks(self: @ContractState, exit: Box<Exit>) -> (u256, u64) {
            assert(exit.position == 0 && *exit.markers.at(0) != 0, 'markers');
            let books = self.covered().books;
            assert(exit.amount > 0 && exit.amount <= books.total - books.paid_out, 'amount');
            if exit.source == ACCOUNT {
                let effective = self.effective_at();
                assert(self.frozen() && get_block_timestamp() >= effective, 'not in effect');
                assert(exit.clock >= effective, 'clock');
                assert(exit.note_root == 0, 'note root');
                let state = self.state();
                (state.ledger_root, state.sequence)
            } else {
                assert(exit.source == NOTES, 'source');
                self.recorded(exit.note_root);
                assert(self.frozen() || !self.sealing(), 'day locked');
                (0, 0)
            }
        }
        /// From the scheduled lock until the seal window ends, a seal may list spent markers.
        #[inline(never)]
        fn sealing(self: @ContractState) -> bool {
            let day = self.open.day.read();
            let now = get_block_timestamp();
            now >= self.lock_of(day) && self.elapsed() < self.time(setting::SEAL_END)
        }
        #[inline(never)]
        fn exit_words(
            self: @ContractState, exit: Box<Exit>, final_root: u256, final_sequence: u64,
        ) -> Array<u256> {
            let to: felt252 = exit.destination.into();
            let mut words = array![
                exit.source.into(), final_root, final_sequence.into(), exit.note_root,
                exit.key_root, exit.clock.into(),
            ];
            words.append_span(exit.markers);
            words.append(exit.amount.into());
            words.append(to.into());
            words.append(exit.remainder_root);
            words.append_span(exit.commitments);
            words.append(exit.position.into());
            words
        }
        #[inline(never)]
        fn queue_exit(ref self: ContractState, exit: Box<Exit>) {
            let index = exit.position - 1;
            let destination = exit.destination;
            let requested_at = get_block_timestamp();
            self
                .set_request(
                    index,
                    ForcedExit { destination, clock: exit.clock, requested_at, waiting: true },
                );
            let position = self.queues.forced_next.read();
            self.forced_queue.write(position, index);
            self.queues.forced_next.write(position + 1);
            self.log(Event::ForcedExitQueued(ForcedExitQueued { index, destination }));
        }
        #[inline(never)]
        fn pay_exit(ref self: ContractState, exit: Box<Exit>) {
            for marker in exit.markers {
                if *marker != 0 {
                    self.spend(*marker);
                }
            }
            let books = self.owed();
            self.set_owed(Books { paid_out: books.paid_out + exit.amount, ..books });
            if exit.remainder_root != 0 {
                self.append('EXIT-BATCH', exit.remainder_root, exit.commitments);
            }
            self.pay_out(EXIT, exit.destination, exit.amount, *exit.markers.at(0));
        }
        #[inline(never)]
        fn pay_out(
            ref self: ContractState,
            kind: u8,
            destination: ContractAddress,
            amount: u64,
            marker: u256,
        ) {
            self.pay(destination, amount);
            self.log(Event::Paid(Paid { kind, destination, amount, marker }));
        }
    }

    #[abi(embed_v0)]
    impl Vault of IVault<ContractState> {
        fn profile(self: @ContractState) -> Profile {
            Profile {
                schema: 1,
                settings: self.config().unbox(),
                rules: self.rules.read(),
                context: self.context.read(),
                token: self.token.read(),
                router: self.router.read(),
            }
        }
        fn status(self: @ContractState) -> Status {
            let mode = if self.frozen() {
                FROZEN
            } else if self.due() {
                FREEZE_DUE
            } else if self.paused.read() {
                PAUSED
            } else {
                NORMAL
            };
            let state = self.state();
            Status {
                mode,
                day: state.day,
                sequence: state.sequence,
                effective_at: self.effective_at(),
                deadline: self.deadline(),
                ledger_root: state.ledger_root,
                inbox_root: state.inbox_root,
                cancelled: state.cancelled,
                frozen_at: self.frozen_at.read(),
            }
        }
        fn custody(self: @ContractState) -> Custody {
            self.covered()
        }
        fn checkpoint(self: @ContractState, sequence: u64) -> Checkpoint {
            self.checkpoints.read(sequence)
        }
        fn snapshot_root(self: @ContractState, day: u32) -> u256 {
            self.snapshot_of(day)
        }
        fn catalog_root(self: @ContractState, day: u32) -> u256 {
            self.catalog_root_of(day)
        }
        fn catalog(self: @ContractState) -> (u32, Array<Entry>) {
            let mut entries = array![];
            for position in 0..self.config().nodes {
                entries.append(self.entry_at(position));
            }
            (self.catalog_day.read(), entries)
        }
        fn key_root(self: @ContractState) -> u256 {
            self.key_root.read()
        }
        fn key_leaf(self: @ContractState, index: u32) -> u256 {
            self.key_node(0, index)
        }
        fn note_tree(self: @ContractState) -> (u256, u64) {
            self.note_state()
        }
        fn note_root_recorded(self: @ContractState, root: u256) -> bool {
            self.note_roots.read(root)
        }
        fn is_spent(self: @ContractState, marker: u256) -> bool {
            self.is_marked(marker)
        }
        fn members(self: @ContractState) -> u32 {
            self.queues.members.read()
        }
        fn member(self: @ContractState, index: u32) -> Member {
            self.member_at(index)
        }
        fn forced_exit(self: @ContractState, index: u32) -> ForcedExit {
            self.request_of(index)
        }
        fn deposit_record(self: @ContractState, number: u64) -> Deposit {
            self.deposit_at(number)
        }
        fn decision_queue(self: @ContractState) -> (u32, u32) {
            let queues = self.lines();
            (queues.decision_head, queues.decision_next)
        }
        fn decision(self: @ContractState, number: u32) -> Decision {
            self.decision_at(number)
        }
        fn seat(self: @ContractState, role: u8, slot: u8) -> Seat {
            self.seat_at(role, slot)
        }
        fn day_inputs(self: @ContractState, kind: u8, decisions: u32) -> DayInputs {
            self.inputs(kind, decisions).unbox()
        }
        fn close_statement(self: @ContractState, kind: u8, close: Close) -> u256 {
            self.day_statement(kind, self.inputs(kind, close.decisions), BoxTrait::new(close))
        }
        fn award_statement(
            self: @ContractState, number: u32, batch_root: u256, bulletin_root: u256,
        ) -> u256 {
            let (statement, _, _) = self.award_parts(number, batch_root, bulletin_root);
            statement
        }

        fn deposit(ref self: ContractState, amount: u64, target: u256) -> u64 {
            self.enter();
            self.intake();
            assert(amount >= self.time(setting::MIN_DEPOSIT), 'amount');
            assert(target != 0 && target < MODULUS, 'target');
            let queues = self.lines();
            let number = queues.deposit_next;
            assert(
                number - queues.deposit_first < self.size(setting::DEPOSITS).into(),
                'deposits full',
            );
            self.receive(amount);
            let payer = get_caller_address();
            let day = self.open.day.read();
            self.deposits.write(number, DepositRecord { payer, amount, day, target });
            self.queues.deposit_next.write(number + 1);
            let books = self.owed();
            self.set_owed(Books { waiting: books.waiting + amount, ..books });
            self.log(Event::Deposited(Deposited { number, payer, day, amount, target }));
            self.leave();
            number
        }
        fn refund(ref self: ContractState, number: u64) {
            self.enter();
            let mut books = self.covered().books;
            let deposit = self.deposit_at(number);
            if deposit.state == RETURNED {
                books.returned -= deposit.amount;
            } else {
                assert(deposit.state == WAITING && self.frozen(), 'refund');
                books.waiting -= deposit.amount;
            }
            self.set_owed(books);
            self.set_deposit_state(number, REFUNDED);
            self.pay(deposit.payer, deposit.amount);
            let (payer, amount) = (deposit.payer, deposit.amount);
            self.log(Event::Refunded(Refunded { number, payer, amount }));
            self.leave();
        }
        fn fund_day(ref self: ContractState, day: u32, amount: u64) {
            self.enter();
            self.intake();
            self.only_funder();
            assert(day == self.open.day.read() && amount > 0, 'funding');
            self.receive(amount);
            let books = self.owed();
            self.set_owed(Books { funding: books.funding + amount, ..books });
            self.log(Event::Funded(Funded { day, amount }));
            self.leave();
        }
        fn refund_funding(ref self: ContractState) {
            self.enter();
            let books = self.covered().books;
            // Once a decision exists for the unclosed day, its award imports this money.
            assert(
                self.frozen()
                    && self.final_cutoff()
                    && books.funding > 0
                    && self.decided_number(self.open.day.read()) == 0,
                'refund',
            );
            self.set_owed(Books { funding: 0, ..books });
            self.pay_out(0, self.funder.read(), books.funding, 0);
            self.leave();
        }
        fn publish_catalog(ref self: ContractState, day: u32, entries: Span<Entry>) {
            self.enter();
            self.live();
            self.only_catalog();
            let settings = self.config();
            let today: u32 = (get_block_timestamp() / settings.clock.day).try_into().unwrap();
            assert(
                day == today + 1 && self.catalog_day.read() < day && !entries.is_empty(),
                'catalog day',
            );
            self.roll(today);
            let mut next = array![];
            let mut remaining = entries;
            let mut ended = false;
            for carried in self.carried() {
                let mut entry = *carried;
                if let Some(published) = remaining.get(0) {
                    if *published.node == entry.node {
                        entry = *remaining.pop_front().unwrap();
                        self.check_entry(entry, day, settings);
                    }
                }
                ended = ended || entry.phase == ENDED;
                next.append(entry);
            }
            // Entries out of order, repeated or for a node that does not exist are left over.
            assert(remaining.is_empty(), 'node order');
            one_node_each(next.span());
            self.set_entries(next.span());
            let root = root_of(next.span());
            self.set_catalog(day, root, ended);
            self.log(Event::CatalogPublished(CatalogPublished { day, root, entries }));
            self.leave();
        }
        fn enrol(ref self: ContractState, subject: u256, keys: Keys, proof: Span<felt252>) -> u32 {
            self.enter();
            self.intake();
            self.only_catalog();
            let index = self.queues.members.read();
            assert(index < self.config().members, 'members full');
            assert(subject != 0 && !self.subjects.read(subject), 'subject');
            self.set_keys(index, subject, 1, keys, proof);
            self.subjects.write(subject, true);
            self.queues.members.write(index + 1);
            let queued_at = get_block_timestamp();
            self
                .set_member(
                    index,
                    Member {
                        subject, epoch: 1, view: keys.view, active: false, queued: true, queued_at,
                    },
                );
            self.leave();
            index
        }
        fn change_keys(ref self: ContractState, index: u32, keys: Keys, proof: Span<felt252>) {
            self.enter();
            let mut member = self.member_at(index);
            let queue = !self.frozen();
            assert(!queue || !member.queued, 'key queued');
            member.epoch += 1;
            member.view = keys.view;
            self.set_keys(index, member.subject, member.epoch, keys, proof);
            if queue {
                member.queued = true;
                member.queued_at = get_block_timestamp();
                let position = self.queues.change_next.read();
                self.changes.write(position, index);
                self.queues.change_next.write(position + 1);
            }
            self.set_member(index, member);
            self.leave();
        }

        fn confirm_decision(
            ref self: ContractState, day: u32, kind: u8, amount: u64, score_root: u256,
        ) {
            self.enter();
            self.approve(OPERATOR, decision_approval(day, kind, amount, score_root));
            self.leave();
        }
        fn post_decision(ref self: ContractState, day: u32, score_root: u256) -> u32 {
            self.enter();
            self.issuing();
            let open = self.open.day.read();
            // After a freeze the unclosed day can also be decided, once it has ended.
            assert(
                day >= self.first_day.read() && (day < open || (self.frozen() && day == open)),
                'decision day',
            );
            let end = (day + 1).into() * self.time(setting::DAY);
            assert(get_block_timestamp() >= end, 'decision day');
            assert(self.decided_number(day) == 0, 'decided');
            self.confirmed(decision_approval(day, ORDINARY, 0, score_root), score_root);
            let number = self.enqueue_decision(day, ORDINARY, 0, score_root);
            self.decided.write(day, number + 1);
            self.leave();
            number
        }
        fn replace_decision(ref self: ContractState, number: u32, score_root: u256) {
            self.enter();
            self.issuing();
            let mut decision = self.decision_at(number);
            assert(!decision.settled, 'settled');
            // The open day's proof may already use a decision that arrived before its lock.
            let cutoff = self.lock_of(self.open.day.read());
            assert(
                decision.posted_at >= cutoff || get_block_timestamp() < cutoff, 'decision locked',
            );
            decision.score_root = score_root;
            let key = decision_approval(decision.day, decision.kind, decision.amount, score_root);
            self.confirmed(key, score_root);
            self.post(number, decision);
            self.leave();
        }
        fn approve_correction(ref self: ContractState, day: u32, amount: u64, score_root: u256) {
            self.enter();
            self.only_issuer();
            assert(amount > 0, 'amount');
            let key = decision_approval(day, CORRECTION, amount, score_root);
            self.correction_approved.write(key, true);
            self.leave();
        }
        fn fund_correction(
            ref self: ContractState, day: u32, amount: u64, score_root: u256,
        ) -> u32 {
            self.enter();
            self.intake();
            self.only_funder();
            let key = decision_approval(day, CORRECTION, amount, score_root);
            assert(self.correction_approved.read(key), 'not approved');
            self.correction_approved.write(key, false);
            self.ordinary_settled(day);
            self.confirmed(key, score_root);
            self.receive(amount);
            let books = self.owed();
            self.set_owed(Books { corrections: books.corrections + amount, ..books });
            let number = self.enqueue_decision(day, CORRECTION, amount, score_root);
            self.leave();
            number
        }

        fn attest_inbox(ref self: ContractState, day: u32, inbox_root: u256) {
            self.enter();
            self.approve(REPLICA, inbox_approval(day, inbox_root));
            self.leave();
        }
        fn attest(ref self: ContractState, statement: u256) {
            self.enter();
            self.approve(REPLICA, statement_approval(statement));
            self.leave();
        }
        fn lock(ref self: ContractState, inbox_root: u256) {
            self.enter();
            self.running();
            self.only_catalog();
            let state = self.state();
            let elapsed = self.elapsed();
            assert(
                elapsed >= self.time(setting::LOCK) && elapsed < self.time(setting::LOCK_END),
                'lock window',
            );
            assert(state.inbox_root == 0, 'locked');
            assert(inbox_root != 0 && inbox_root < MODULUS, 'inbox');
            self.attested(inbox_approval(state.day, inbox_root));
            self.set_state(Open { inbox_root, ..state });
            self.log(Event::Locked(Locked { day: state.day, inbox_root }));
            self.leave();
        }
        fn challenge(ref self: ContractState, proof: Span<felt252>) {
            self.enter();
            self.live();
            let state = self.state();
            assert(state.inbox_root != 0 && !state.cancelled, 'inbox');
            assert(self.elapsed() < self.time(setting::CHALLENGE_END), 'challenge window');
            let mut words = array![state.day.into(), state.inbox_root];
            for slot in 0_u8..3_u8 {
                let key = self.seat_at(OPERATOR, slot).key;
                words.append(key.x);
                words.append(key.y);
            }
            self.prove(CHALLENGE, words.span(), proof);
            self.set_state(Open { cancelled: true, ..state });
            self.log(Event::Cancelled(Cancelled { day: state.day }));
            self.leave();
        }
        fn seal(ref self: ContractState, close: Close, proof: Span<felt252>) {
            self.enter();
            self.accept(SEAL, BoxTrait::new(close), proof);
            self.leave();
        }
        fn close_missed(ref self: ContractState, close: Close, proof: Span<felt252>) {
            self.enter();
            self.accept(MISSED, BoxTrait::new(close), proof);
            self.leave();
        }

        fn collect(
            ref self: ContractState,
            note_root: u256,
            marker: u256,
            amount: u64,
            destination: ContractAddress,
            proof: Span<felt252>,
        ) {
            self.enter();
            let books = self.covered().books;
            self.recorded(note_root);
            self.usable(destination);
            assert(amount > 0 && amount <= books.tickets, 'amount');
            let to: felt252 = destination.into();
            let words = array![note_root, marker, amount.into(), to.into()];
            self.prove(COLLECT, words.span(), proof);
            self.spend(marker);
            self.set_owed(Books { tickets: books.tickets - amount, ..books });
            self.pay_out(COLLECT, destination, amount, marker);
            self.leave();
        }
        fn exit(ref self: ContractState, exit: Exit, proof: Span<felt252>) {
            self.enter();
            let exit = BoxTrait::new(exit);
            let places = self.size(setting::EXIT_NOTES);
            assert(exit.markers.len() == places && exit.commitments.len() == places, 'markers');
            assert(exit.clock <= get_block_timestamp(), 'clock');
            self.usable_key_root(exit.key_root);
            self.usable(exit.destination);
            let (final_root, final_sequence) = if exit.source == FORCED {
                self.forced_checks(exit);
                (0, 0)
            } else {
                self.paid_checks(exit)
            };
            self.prove(EXIT, self.exit_words(exit, final_root, final_sequence).span(), proof);
            if exit.source == FORCED {
                self.queue_exit(exit);
            } else {
                self.pay_exit(exit);
            }
            self.leave();
        }

        fn pause(ref self: ContractState) {
            self.set_paused(true);
        }
        fn resume(ref self: ContractState) {
            self.set_paused(false);
        }
        fn freeze(ref self: ContractState) {
            self.enter();
            assert(!self.frozen(), 'frozen');
            assert(self.due(), 'not due');
            self.frozen_at.write(get_block_timestamp());
            self.apply_seats();
            self.log(Event::Freeze(Freeze { day: self.open.day.read() }));
            self.leave();
        }
        fn award(
            ref self: ContractState,
            number: u32,
            batch_root: u256,
            bulletin_root: u256,
            proof: Span<felt252>,
        ) {
            self.enter();
            assert(batch_root != 0 && bulletin_root != 0, 'empty root');
            let (statement, kind, funding) = self.award_parts(number, batch_root, bulletin_root);
            self.settle(number);
            self.attested(statement_approval(statement));
            self.verify(kind, statement, proof);
            let amount = self.decision_at(number).amount;
            let books = self.owed();
            self
                .set_owed(
                    Books {
                        funding: books.funding - funding,
                        corrections: books.corrections - amount,
                        total: books.total + funding + amount,
                        ..books,
                    },
                );
            self.append('BATCH', batch_root, array![].span());
            self.log(Event::Awarded(Awarded { number, statement, batch_root, bulletin_root }));
            self.leave();
        }
        fn replace(ref self: ContractState, role: u8, slot: u8, next: Seat) {
            self.enter();
            assert(slot < 3 && (role == OPERATOR || role == REPLICA), 'seat');
            if role == OPERATOR {
                check_key(next.key);
            } else {
                assert(next.key == no_key(), 'key');
            }
            let version = self.seat_version.read((role, slot));
            let address: felt252 = next.address.into();
            let fields = array![
                role.into(), slot.into(), version.into(), address.into(), next.key.x, next.key.y,
            ];
            let key = approval('SEAT', fields.span());
            assert(self.approve(role, key) != slot, 'own seat');
            if self.approved(key) {
                self.unassigned(next.address, role, slot);
                self.seat_version.write((role, slot), version + 1);
                self.set_pending_seat(role, slot, next);
                if self.frozen() {
                    self.apply_seats();
                }
            }
            self.leave();
        }
    }
}
