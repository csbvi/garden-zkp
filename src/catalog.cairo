//! Public catalog entries and the rules between one day's entry and the next.
use crate::hashing::{chain, pack};
use crate::settings::Settings;

pub const NONE: u8 = 0;
pub const OPEN: u8 = 1;
pub const CLOSING: u8 = 2;
pub const ENDED: u8 = 3;

/// `owner` and `seeder` hold the member position plus one, or zero.
#[derive(Copy, Drop, Serde, PartialEq, Debug)]
pub struct Entry {
    pub node: u8,
    pub owner: u8,
    pub round: u32,
    pub seeder: u8,
    pub fee: u16,
    pub payback: u16,
    pub duration: u16,
    pub release: u32,
    pub phase: u8,
}

#[generate_trait]
pub impl EntryImpl of EntryTrait {
    #[inline(never)]
    fn vacant(node: u8, owner: u8, round: u32, settings: Box<Settings>) -> Entry {
        Entry {
            node,
            owner,
            round,
            seeder: 0,
            fee: 0,
            payback: 0,
            duration: settings.no_round_days,
            release: 0,
            phase: NONE,
        }
    }
    #[inline(never)]
    fn word(self: @Entry) -> u256 {
        pack(
            array![
                ((*self.node).into(), 8), ((*self.owner).into(), 8), ((*self.round).into(), 32),
                ((*self.seeder).into(), 8), ((*self.fee).into(), 16), ((*self.payback).into(), 16),
                ((*self.duration).into(), 16), ((*self.release).into(), 32),
                ((*self.phase).into(), 8),
            ]
                .span(),
        )
    }
    #[inline(never)]
    fn leaf(self: @Entry) -> u256 {
        chain('ENTRY', array![self.word()].span())
    }
    /// The entry of the following day when nothing is published for it.
    #[inline(never)]
    fn carried(self: @Entry, settings: Box<Settings>) -> Entry {
        if *self.phase == ENDED {
            Self::vacant(*self.node, 0, *self.round, settings)
        } else {
            *self
        }
    }
    /// Check a published entry against the previous day's. The caller checks that members are
    /// active, that owners are distinct and that a closing round has waited long enough.
    #[inline(never)]
    fn check(self: @Entry, last: Entry, settings: Box<Settings>) {
        let (next, prior) = (*self, last);
        assert(next.node == prior.node && next.phase <= ENDED, 'entry');
        if next.phase == NONE {
            assert(prior.phase == NONE || prior.phase == ENDED, 'phase');
            assert(prior.phase == NONE || next.owner == 0, 'owner');
            assert(next == Self::vacant(next.node, next.owner, prior.round, settings), 'vacant');
        } else if next.phase == OPEN && prior.phase != OPEN {
            assert(prior.phase == NONE || prior.phase == ENDED, 'phase');
            assert(prior.phase == NONE || next.owner == prior.owner, 'owner');
            assert(next.round > prior.round, 'round');
            assert(next.owner != 0 && next.seeder != 0, 'owner');
            assert(next.fee >= settings.fee_min_bps && next.fee <= settings.fee_max_bps, 'fee');
            assert(
                next.payback >= settings.payback_min_bps
                    && next.payback <= settings.payback_max_bps,
                'payback',
            );
            assert(
                next.duration == duration(next.fee) && next.release == settings.release_days,
                'terms',
            );
        } else {
            // Phases advance one at a time, and the terms of a running round are fixed.
            assert(
                prior.phase == OPEN
                    && next.phase <= CLOSING || prior.phase == CLOSING
                    && next.phase >= CLOSING,
                'phase',
            );
            assert(next == Entry { phase: next.phase, ..prior }, 'terms');
        }
    }
}

/// Vesting days for a fee from 800 to 2,000 basis points.
pub fn duration(fee: u16) -> u16 {
    let fee: u32 = fee.into();
    (125 + ((2000 - fee) * 675 + 600) / 1200).try_into().unwrap()
}

pub impl EntryPacking of starknet::storage_access::StorePacking<Entry, felt252> {
    #[inline(never)]
    fn pack(value: Entry) -> felt252 {
        value.word().try_into().unwrap()
    }
    #[inline(never)]
    fn unpack(value: felt252) -> Entry {
        let mut rest: u256 = value.into();
        let node = take(ref rest, 0x100);
        let owner = take(ref rest, 0x100);
        let round = take(ref rest, 0x100000000);
        let seeder = take(ref rest, 0x100);
        let fee = take(ref rest, 0x10000);
        let payback = take(ref rest, 0x10000);
        let duration = take(ref rest, 0x10000);
        let release = take(ref rest, 0x100000000);
        Entry {
            node: node.try_into().unwrap(),
            owner: owner.try_into().unwrap(),
            round: round.try_into().unwrap(),
            seeder: seeder.try_into().unwrap(),
            fee: fee.try_into().unwrap(),
            payback: payback.try_into().unwrap(),
            duration: duration.try_into().unwrap(),
            release: release.try_into().unwrap(),
            phase: rest.try_into().unwrap(),
        }
    }
}
#[inline(never)]
fn take(ref rest: u256, size: u256) -> u256 {
    let (quotient, value) = DivRem::div_rem(rest, size.try_into().unwrap());
    rest = quotient;
    value
}
