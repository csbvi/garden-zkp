//! The public side of one Node Pool: its totals, and what they become each week. No member is here.
use starknet::storage_access::StorePacking;

pub const ONE: u256 = 0x1000000000000000000000000; // 2^96
const SPLIT: u256 = 0x10000000000000000000000000000; // 2^112
pub const UNIT: u128 = 1000000000000; // LP units for the first atom
const P32: u256 = 0x100000000;
const P64: u256 = 0x10000000000000000;
const P128: u256 = 0x100000000000000000000000000000000;

/// What a member receives of a node's credit, in basis points, for each Zone.
const PAYBACK: [u64; 4] = [1200, 2700, 4200, 5600];
/// The part of a locked amount that stays locked over a week, times 2^96, rounded up each day.
const WEEK: [u256; 4] = [
    0xe4ab0b0e12535a8546206bf4, 0xf28789a5666c44caf94d0c4f, 0xf7f6fbf6f83b7b82c8dcb8e0,
    0xfb8daf93d4a13641cd43f11a,
];

#[derive(Copy, Drop, Serde)]
pub struct Node {
    pub zone: u8, // of the operator, 0 to 3
    pub g: u64,
    pub held: u64,
    pub waiting: u64, // net stakes of this week
    pub fees: u64,
    pub lp: u128,
    pub own: u128, // LP of the operator
    pub locked: u64 // locked part of the operator's LP
}

#[derive(Copy, Drop, starknet::Store)]
pub struct Slots {
    a: felt252,
    b: felt252,
    c: felt252,
}

pub impl Packing of StorePacking<Node, Slots> {
    fn pack(value: Node) -> Slots {
        assert(value.lp.into() < ONE && value.own.into() < ONE, 'LP limit');
        Slots {
            a: join(
                array![
                    (value.g.into(), P64), (value.held.into(), P64), (value.waiting.into(), P64),
                    (value.zone.into(), P32),
                ],
            ),
            b: join(array![(value.lp.into(), ONE), (value.fees.into(), P64)]),
            c: join(array![(value.own.into(), ONE), (value.locked.into(), P64)]),
        }
    }
    fn unpack(value: Slots) -> Node {
        let a: u256 = value.a.into();
        let b: u256 = value.b.into();
        let c: u256 = value.c.into();
        Node {
            g: low(a.low),
            held: high(a.low),
            waiting: low(a.high),
            zone: high(a.high).try_into().unwrap(),
            lp: (b % ONE).low,
            fees: low((b / ONE).low),
            own: (c % ONE).low,
            locked: low((c / ONE).low),
        }
    }
}

fn low(x: u128) -> u64 {
    (x % 0x10000000000000000).try_into().unwrap()
}
fn high(x: u128) -> u64 {
    (x / 0x10000000000000000).try_into().unwrap()
}
/// Values below their sizes, the first in the lowest bits.
fn join(parts: Array<(u256, u256)>) -> felt252 {
    let mut parts = parts.span();
    let mut word: u256 = 0;
    while let Some(part) = parts.pop_back() {
        let (value, size) = *part;
        assert(value < size, 'too wide');
        word = word * size + value;
    }
    word.try_into().unwrap()
}

/// What the contract saves for a node at the end of a week, as the circuits read it.
#[derive(Copy, Drop, Serde)]
pub struct Saved {
    pub node: u32,
    pub epoch: u32,
    pub g: u64,
    pub price_g: u64,
    pub lp: u128,
    pub price_lp: u128,
    pub runs: (u256, u256, u256, u256),
}

#[derive(Copy, Drop, starknet::Store)]
pub struct Words {
    a: felt252,
    b: felt252,
    c: felt252,
    d: felt252,
}

pub impl SavedPacking of StorePacking<Saved, Words> {
    fn pack(value: Saved) -> Words {
        let (one, two, three, four) = value.runs;
        Words {
            a: join(
                array![
                    (value.g.into(), P64), (value.price_g.into(), P64), (value.epoch.into(), P32),
                    (value.node.into(), P32),
                ],
            ),
            b: join(array![(value.lp.into(), ONE), (value.price_lp.into(), ONE)]),
            c: join(array![(one, SPLIT), (two, SPLIT)]),
            d: join(array![(three, SPLIT), (four, SPLIT)]),
        }
    }
    fn unpack(value: Words) -> Saved {
        let a: u256 = value.a.into();
        let b: u256 = value.b.into();
        let c: u256 = value.c.into();
        let d: u256 = value.d.into();
        Saved {
            g: low(a.low),
            price_g: high(a.low),
            epoch: (a.high % 0x100000000).try_into().unwrap(),
            node: (a.high / 0x100000000).try_into().unwrap(),
            lp: (b % ONE).low,
            price_lp: (b / ONE).low,
            runs: (c % SPLIT, c / SPLIT, d % SPLIT, d / SPLIT),
        }
    }
}

#[generate_trait]
pub impl SavedImpl of SavedTrait {
    /// The first four words of the record. The fifth is known only when the week ends.
    fn words(self: Saved) -> Array<u256> {
        let packed = SavedPacking::pack(self);
        array![packed.a.into(), packed.b.into(), packed.c.into(), packed.d.into()]
    }
    /// LP for an amount at the price of the last record. Every claim of a week pays the same.
    fn burned(self: Saved, amount: u64) -> u128 {
        up(amount.into() * self.lp.into(), self.g.into()).try_into().unwrap()
    }
}

pub fn up(a: u256, b: u256) -> u256 {
    (a + b - 1) / b
}

/// Ends a week: ages what is locked, pays the award, admits the stakes at one price and shares
/// half of their fees. Returns the new record and its fifth word.
#[inline(never)]
pub fn week(ref node: Node, last: Saved, award: u64, zone: u8) -> (Saved, u256) {
    let (one, two, three, four) = last.runs;
    let [w1, w2, w3, w4] = WEEK;
    let runs = [up(one * w1, ONE), up(two * w2, ONE), up(three * w3, ONE), up(four * w4, ONE)];
    node.zone = zone;
    node.locked = up(node.locked.into() * *WEEK.span()[zone.into()], ONE).try_into().unwrap();

    let pay = if node.lp == 0 {
        0
    } else {
        let share: u128 = (*PAYBACK.span()[zone.into()]).into();
        (award.into() * share / 10000).try_into().unwrap()
    };
    let first = rise(ref node, pay);
    let released = core::cmp::min(node.held, award - pay);
    let credit = award - pay + released;
    let (price_g, price_lp) = price(node);
    let minted = bought(credit, price_g, price_lp);
    node.held -= released;
    node.g += credit;
    node.lp += minted;
    node.own += minted;
    node.locked += credit;

    let (price_g, price_lp) = price(node);
    node.lp += bought(node.waiting, price_g, price_lp);
    node.g += node.waiting;
    let half = node.fees / 2;
    node.held += half;
    let shared = node.fees - half;
    let second = rise(ref node, shared);
    node.waiting = 0;
    node.fees = 0;

    let [a, b, c, d] = runs;
    let more = first + second;
    let saved = Saved {
        node: last.node,
        epoch: last.epoch + 1,
        g: node.g,
        price_g,
        lp: node.lp,
        price_lp,
        runs: (a + more, b + more, c + more, d + more),
    };
    (saved, second)
}

fn price(node: Node) -> (u64, u128) {
    if node.lp == 0 {
        (1, UNIT)
    } else {
        (node.g, node.lp)
    }
}
fn bought(amount: u64, price_g: u64, price_lp: u128) -> u128 {
    let value: u256 = amount.into() * price_lp.into();
    (value / price_g.into()).try_into().unwrap()
}
/// Adds value to every LP. All of it starts locked, the operator's part too.
fn rise(ref node: Node, amount: u64) -> u256 {
    if amount == 0 {
        return 0;
    }
    let each = up(amount.into() * ONE, node.lp.into());
    node.g += amount;
    node.locked += up(node.own.into() * each, ONE).try_into().unwrap();
    each
}
