//! Every encoding the vault computes, against the values in protocol/v1/vectors.json.
//! scripts/vectors.py writes the data file.
use sepolia_asset::catalog::duration;
use sepolia_asset::hashing::{MODULUS, chain, empty_root, node, pack, tree};
use sepolia_asset::lists::{decision_list, deposit_list, forced_list, refresh_list};
use sepolia_asset::protocol::{DecisionInput, DepositInput, ForcedInput, Point, RefreshInput};
use sepolia_asset::settings::{Settings, SettingsTrait};
use snforge_std::fs::{FileTrait, read_txt};

fn take<T, +Serde<T>>(ref rows: Span<felt252>) -> T {
    Serde::deserialize(ref rows).unwrap()
}
fn words(ref rows: Span<felt252>) -> Array<u256> {
    let mut words = array![];
    for _ in 0..take::<u32>(ref rows) {
        words.append(take(ref rows));
    }
    words
}
/// The rows of one section, and how many there are.
fn section(place: u32) -> (Span<felt252>, u32) {
    let data = read_txt(@FileTrait::new("tests/vectors.txt"));
    let mut rows = data.span();
    for _ in 0..place {
        let size: u32 = take(ref rows);
        rows = rows.slice(size, rows.len() - size);
    }
    let _size: u32 = take(ref rows);
    let count = take(ref rows);
    assert!(count > 0);
    (rows, count)
}

#[test]
fn chains_match_the_model() {
    let (mut rows, count) = section(0);
    for _ in 0..count {
        let tag = take(ref rows);
        let words = words(ref rows);
        assert_eq!(chain(tag, words.span()), take(ref rows));
    }
}

#[test]
fn lists_match_the_model() {
    let (mut rows, count) = section(1);
    for _ in 0..count {
        let tag = take(ref rows);
        let words = words(ref rows);
        assert_eq!(list(tag, words.span()), take(ref rows));
    }
}

#[test]
fn rules_match_the_model() {
    let (mut rows, count) = section(2);
    for _ in 0..count {
        let _short: u32 = take(ref rows);
        let settings: Settings = take(ref rows);
        settings.check();
        assert_eq!(settings.rules(), take(ref rows));
    }
}

#[test]
fn trees_match_the_model() {
    let (mut rows, count) = section(3);
    for _ in 0..count {
        let depth: u32 = take(ref rows);
        let leaves = words(ref rows);
        let mut root = tree(leaves.span());
        let mut level = 0;
        let mut width = 1;
        while width < leaves.len() {
            width *= 2;
            level += 1;
        }
        while level < depth {
            root = node(root, empty_root(level));
            level += 1;
        }
        assert_eq!(root, take(ref rows));
    }
}

#[test]
fn packing_match_the_model() {
    let (mut rows, count) = section(4);
    for _ in 0..count {
        let mut fields = array![];
        for _ in 0..take::<u32>(ref rows) {
            fields.append((take(ref rows), take(ref rows)));
        }
        assert_eq!(pack(fields.span()), take(ref rows));
    }
}

#[test]
fn field_limits_match_the_model() {
    let (mut rows, count) = section(5);
    for _ in 0..count {
        let value: u256 = take(ref rows);
        let accepted: u8 = take(ref rows);
        assert_eq!(value < MODULUS, accepted == 1);
    }
}

fn field(word: u256, first: u256, size: u256) -> u256 {
    word / first % size
}
/// Rebuild the typed entries from the padded words, then hash them with the vault's own code.
fn list(tag: felt252, words: Span<u256>) -> u256 {
    if tag == 'DEPOSITS' {
        let size = 16;
        let mut items = array![];
        for place in 0_u32..size {
            let shift = if place % 3 == 0 {
                1
            } else if place % 3 == 1 {
                0x10000000000000000
            } else {
                0x100000000000000000000000000000000
            };
            let amount = field(*words.at(place / 3), shift, 0x10000000000000000);
            let target = *words.at(words.len() - size + place);
            items.append(DepositInput { amount: amount.try_into().unwrap(), target });
        }
        deposit_list(items.span(), size)
    } else if tag == 'DECISIONS' {
        let mut items = array![];
        for place in 0..words.len() / 3 {
            let head = *words.at(3 * place);
            if head != 0 {
                items
                    .append(
                        DecisionInput {
                            number: (field(head, 1, 0x100000000) - 1).try_into().unwrap(),
                            day: field(head, 0x100000000, 0x100000000).try_into().unwrap(),
                            kind: field(head, 0x10000000000000000, 0x100).try_into().unwrap(),
                            amount: field(head, 0x1000000000000000000, 0x10000000000000000)
                                .try_into()
                                .unwrap(),
                            snapshot_root: *words.at(3 * place + 1),
                            score_root: *words.at(3 * place + 2),
                        },
                    );
            }
        }
        decision_list(items.span(), words.len() / 3)
    } else if tag == 'REFRESH' {
        let size = (words.len() - 1) / 3;
        let mut items = array![];
        for (place, index) in positions(*words.at(0)) {
            let first = 1 + place * 3;
            let view = Point { x: *words.at(first + 1), y: *words.at(first + 2) };
            items.append(RefreshInput { index, subject: *words.at(first), view });
        }
        refresh_list(items.span(), size)
    } else if tag == 'FORCED' {
        let mut items = array![];
        for (place, index) in positions(*words.at(0)) {
            // Some samples are above every address. The vault cannot hold those.
            let to: Option<felt252> = (*words.at(1 + place)).try_into();
            match to.unwrap_or(-1).try_into() {
                Some(destination) => items.append(ForcedInput { index, destination }),
                None => { return chain(tag, words); },
            }
        }
        forced_list(items.span(), words.len() - 1)
    } else {
        // The vault hashes markers as they are.
        assert_eq!(tag, 'MARKERS');
        chain(tag, words)
    }
}
fn positions(word: u256) -> Array<(u32, u32)> {
    let mut found = array![];
    let mut rest = word;
    let mut place = 0;
    while rest != 0 {
        let position: u32 = (rest % 0x100).try_into().unwrap();
        found.append((place, position - 1));
        rest /= 0x100;
        place += 1;
    }
    found
}

#[test]
fn empty_roots_follow_from_each_other() {
    assert_eq!(empty_root(0), 0);
    for level in 0_u32..32 {
        assert_eq!(empty_root(level + 1), node(empty_root(level), empty_root(level)));
    }
}
#[test]
fn durations_match_the_formula() {
    assert_eq!(duration(2000), 125);
    assert_eq!(duration(800), 800);
    assert_eq!(duration(1500), 406);
}
#[test]
#[should_panic(expected: 'field')]
fn a_word_at_the_modulus_is_refused() {
    chain('REST', array![0, MODULUS, 0].span());
}
#[test]
#[should_panic(expected: 'field')]
fn a_leaf_at_the_modulus_is_refused() {
    node(1, MODULUS);
}
#[test]
#[should_panic(expected: 'field width')]
fn a_field_wider_than_its_place_is_refused() {
    pack(array![(256, 8)].span());
}
