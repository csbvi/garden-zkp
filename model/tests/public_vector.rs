//! Check the shared public input vector without reducing a word modulo either field.
use serde_json::Value;
use std::fmt::Write;

fn word(decimal: &str) -> Option<[u128; 2]> {
    if decimal.is_empty() || decimal.len() > 78 || (decimal.starts_with('0') && decimal != "0") {
        return None;
    }
    // Four base-2^64 digits allow multiply-and-add with a checked wide carry.
    let mut digits = [0_u64; 4];
    for c in decimal.bytes() {
        if !c.is_ascii_digit() {
            return None;
        }
        let mut carry = u128::from(c - b'0');
        for digit in &mut digits {
            let product = 10 * u128::from(*digit) + carry;
            *digit = product as u64;
            carry = product >> 64;
        }
        if carry != 0 {
            return None;
        }
    }
    Some([0, 2].map(|i| u128::from(digits[i]) | (u128::from(digits[i + 1]) << 64)))
}

#[test]
fn close_vector_matches_ordered_limbs_and_bytes() {
    let manifest: Value =
        serde_json::from_str(include_str!("../../protocol/local-v1.json")).unwrap();
    let vector: Value =
        serde_json::from_str(include_str!("../../protocol/close-vector.json")).unwrap();
    let fields = manifest["statement"]["fields"].as_array().unwrap();
    let record = vector["record"].as_object().unwrap();
    assert_eq!(record.len(), fields.len());
    let mut bytes = String::new();
    let mut limbs = Vec::new();
    for field in fields {
        let key = field[0].as_str().unwrap();
        let kind = field[1].as_str().unwrap();
        let [low, high] = word(record[key].as_str().unwrap()).unwrap();
        let wide = match kind {
            "u256" => true,
            "address" => {
                assert!(
                    (high, low) > (0, 0) && (high, low) < ((1_u128 << 123) - 1, u128::MAX - 255)
                );
                true
            }
            "felt252" => {
                assert!((high, low) < ((1_u128 << 123) + (17_u128 << 64), 1));
                true
            }
            _ => {
                let bits = kind.strip_prefix('u').unwrap().parse::<u32>().unwrap();
                assert!(high == 0 && low.leading_zeros() >= 128 - bits);
                false
            }
        };
        for limb in [low, high].into_iter().take(1 + usize::from(wide)) {
            limbs.push(limb.to_string());
            write!(bytes, "{limb:032x}").unwrap();
        }
    }
    assert_eq!(vector["limbs"], serde_json::json!(limbs));
    assert_eq!(vector["bytes"], bytes);
}

#[test]
fn unsigned_word_has_no_aliases() {
    assert_eq!(word("0"), Some([0, 0]));
    assert_eq!(word("1"), Some([1, 0]));
    assert_eq!(
        word("340282366920938463463374607431768211456"),
        Some([0, 1])
    );
    assert_eq!(
        word("115792089237316195423570985008687907853269984665640564039457584007913129639935"),
        Some([u128::MAX; 2])
    );
    for bad in [
        "",
        "01",
        "-1",
        "1 ",
        "115792089237316195423570985008687907853269984665640564039457584007913129639936",
    ] {
        assert!(word(bad).is_none());
    }
}
