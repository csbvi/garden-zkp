//! Protocol settings. The rules hash covers every field, in this order.
use crate::hashing::chain;

/// Field order follows `rules_order` in protocol/v1/profile.json.
#[derive(Copy, Drop, Serde, PartialEq)]
pub struct Settings {
    pub members: u32,
    pub nodes: u32,
    pub slots: u32,
    pub deposits: u32,
    pub refresh: u32,
    pub forced: u32,
    pub decisions: u32,
    pub exit_notes: u32,
    pub key_depth: u32,
    pub slot_depth: u32,
    pub note_depth: u32,
    pub fee_min_bps: u16,
    pub fee_max_bps: u16,
    pub payback_min_bps: u16,
    pub payback_max_bps: u16,
    pub no_round_days: u16,
    pub release_days: u32,
    pub closing_days: u32,
    pub decimals: u8,
    pub min_deposit: u64,
    pub min_order: u64,
    pub replicas: u8,
    pub required: u8,
    pub operators: u8,
    pub promises: u8,
    pub confirmations: u8,
    pub clock: Clock,
}
/// Seconds. Each offset counts from the start of a day and is the first moment after its phase.
#[derive(Copy, Drop, Serde, PartialEq)]
pub struct Clock {
    pub day: u64,
    pub admission_end: u64,
    pub lock: u64,
    pub lock_end: u64,
    pub challenge_end: u64,
    pub seal_end: u64,
    pub grace: u64,
    pub key_overlap: u64,
}
pub const DAILY: Clock = Clock {
    day: 86400,
    admission_end: 72000,
    lock: 75600,
    lock_end: 77400,
    challenge_end: 79200,
    seal_end: 82800,
    grace: 172800,
    key_overlap: 3600,
};
pub const SHORT: Clock = Clock {
    day: 10800,
    admission_end: 3600,
    lock: 3600,
    lock_end: 3900,
    challenge_end: 4200,
    seal_end: 10200,
    grace: 21600,
    key_overlap: 1800,
};
/// The version 1 profile. Development may use smaller sizes with either clock.
pub const FULL: Settings = Settings {
    members: 128,
    nodes: 8,
    slots: 8,
    deposits: 16,
    refresh: 16,
    forced: 19,
    decisions: 2,
    exit_notes: 8,
    key_depth: 7,
    slot_depth: 3,
    note_depth: 32,
    fee_min_bps: 800,
    fee_max_bps: 2000,
    payback_min_bps: 1000,
    payback_max_bps: 5000,
    no_round_days: 800,
    release_days: 0,
    closing_days: 30,
    decimals: 6,
    min_deposit: 100000,
    min_order: 1000,
    replicas: 3,
    required: 2,
    operators: 3,
    promises: 3,
    confirmations: 2,
    clock: DAILY,
};

// Places of single settings in that order.
pub const SLOTS: u32 = 2;
pub const DEPOSITS: u32 = 3;
pub const DECISIONS: u32 = 6;
pub const EXIT_NOTES: u32 = 7;
pub const KEY_DEPTH: u32 = 8;
pub const NOTE_DEPTH: u32 = 10;
pub const MIN_DEPOSIT: u32 = 19;
pub const DAY: u32 = 26;
pub const ADMISSION_END: u32 = 27;
pub const LOCK: u32 = 28;
pub const LOCK_END: u32 = 29;
pub const CHALLENGE_END: u32 = 30;
pub const SEAL_END: u32 = 31;
pub const GRACE: u32 = 32;
pub const KEY_OVERLAP: u32 = 33;
pub const COUNT: u32 = 34;

#[inline(never)]
fn padded(count: u32, depth: u32) -> bool {
    let mut size = 1_u32;
    for _ in 0..depth {
        size *= 2;
    }
    count > 0 && count <= size && (depth == 0 || count > size / 2)
}

#[generate_trait]
pub impl SettingsImpl of SettingsTrait {
    #[inline(never)]
    fn rules(self: @Settings) -> u256 {
        let mut fields = array![];
        self.serialize(ref fields);
        let mut words = array![];
        for field in fields {
            words.append(field.into());
        }
        chain('RULES', words.span())
    }
    /// Refuse sizes that do not fit the packed statement fields.
    #[inline(never)]
    fn check(self: @Settings) {
        let s = *self;
        assert(s.clock == DAILY || s.clock == SHORT, 'clock');
        assert(s.members < 256 && s.key_depth <= 8 && padded(s.members, s.key_depth), 'members');
        assert(s.nodes > 0 && s.nodes <= 64, 'nodes');
        assert(s.slots <= 8 && s.slot_depth <= 3 && padded(s.slots, s.slot_depth), 'slots');
        assert(s.deposits > 0 && s.deposits <= 16, 'deposits');
        assert(s.refresh > 0 && s.refresh <= 31, 'refresh');
        // Seven closes must be able to serve every position.
        assert(s.forced <= 31 && s.forced * 7 >= s.members, 'forced');
        assert(s.decisions > 0 && s.decisions <= 8, 'decisions');
        assert(s.exit_notes > 0 && s.exit_notes <= 16, 'exit notes');
        assert(s.note_depth > 0 && s.note_depth <= 32, 'note depth');
        // The duration formula is defined over this range of fees.
        assert(s.fee_min_bps == 800 && s.fee_max_bps == 2000, 'fees');
        assert(s.payback_min_bps <= s.payback_max_bps && s.payback_max_bps <= 10000, 'payback');
        assert(s.min_deposit > 0, 'policy');
        assert(
            s.replicas == 3
                && s.required == 2
                && s.operators == 3
                && s.promises == 3
                && s.confirmations == 2,
            'quorum',
        );
    }
}
