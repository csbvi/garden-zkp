//! BN254 Poseidon hashing and packing, as defined in protocol/v1.
use garaga::hashes::poseidon_bn254::poseidon_hash_2;
use crate::constants::{EMPTY, SEEDS};

/// The BN254 scalar modulus. A value at or above it is refused, never reduced.
pub const MODULUS: u256 = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

/// `P(a, b)`. The Garaga function reduces silently, so both inputs are checked first.
#[inline(never)]
pub fn node(a: u256, b: u256) -> u256 {
    assert(a < MODULUS && b < MODULUS, 'field');
    poseidon_hash_2(a, b)
}

/// `H(tag, x1 ... xn)`.
#[inline(never)]
pub fn chain(tag: felt252, words: Span<u256>) -> u256 {
    let mut state = seed(tag, words.len());
    for word in words {
        assert(*word < MODULUS, 'field');
        state = poseidon_hash_2(state, *word);
    }
    state
}

/// `P(tag, n)`, stored for the version 1 sizes and computed for smaller ones.
#[inline(never)]
fn seed(tag: felt252, size: u32) -> u256 {
    for entry in SEEDS.span() {
        let (known, length, value) = *entry;
        if known == tag && length == size {
            return value;
        }
    }
    node(tag.into(), size.into())
}

/// Join unsigned fields of the given widths, the first in the lowest bits.
#[inline(never)]
pub fn pack(mut fields: Span<(u64, u8)>) -> u256 {
    let mut word: u256 = 0;
    while let Some(field) = fields.pop_back() {
        let (value, bits) = *field;
        let size: u128 = if bits == 8 {
            0x100
        } else if bits == 16 {
            0x10000
        } else if bits == 32 {
            0x100000000
        } else {
            assert(bits == 64, 'width');
            0x10000000000000000
        };
        assert(value.into() < size, 'field width');
        word = word * size.into() + value.into();
    }
    assert(word < MODULUS, 'field');
    word
}

/// Pack 64-bit amounts three per word, or 8-bit positions into one word.
#[inline(never)]
pub fn pack_all(mut values: Span<u64>, bits: u8, per_word: u32) -> Array<u256> {
    let mut words = array![];
    while !values.is_empty() {
        let mut fields = array![];
        while fields.len() < per_word {
            match values.pop_front() {
                Some(value) => fields.append((*value, bits)),
                None => { break; },
            }
        }
        words.append(pack(fields.span()));
    }
    words
}

/// Root of `2^level` empty leaves.
#[inline(never)]
pub fn empty_root(level: u32) -> u256 {
    *EMPTY.span().at(level)
}

/// Root over `leaves`, padded with empty leaves to the next power of two.
#[inline(never)]
pub fn tree(leaves: Span<u256>) -> u256 {
    let mut row = leaves;
    let mut level = 0;
    while row.len() > 1 {
        let mut above: Array<u256> = array![];
        while let Some(left) = row.pop_front() {
            let right = match row.pop_front() {
                Some(right) => *right,
                None => empty_root(level),
            };
            above.append(node(*left, right));
        }
        row = above.span();
        level += 1;
    }
    let root = row.at(0);
    *root
}
