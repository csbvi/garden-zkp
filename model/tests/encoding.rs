use ark_ff::{AdditiveGroup, Field};
use vault_model::encoding::*;
use vault_model::field::*;
use vault_model::jubjub::{self, Point};
use vault_model::poseidon::{pair, poseidon};

#[test]
fn circomlib_reference_values() {
    let hash = |n: u64| poseidon(&(1..=n).map(fr).collect::<Vec<_>>()).to_string();
    // From circomlib's own Poseidon tests.
    assert_eq!(
        hash(2),
        "7853200120776062878684798364095072458815029376092732009249414926327459813530"
    );
    assert_eq!(
        hash(4),
        "18821383157269793795438455681495246036402687001665670618754263018637548127333"
    );
}

#[test]
fn values_at_or_above_the_modulus_are_refused() {
    let modulus = "21888242871839275222246405745257275088548364400416034343698204186575808495617";
    assert!(parse(modulus).is_err());
    assert!(from_big(&(big(-fr(1u64)) + 1u32)).is_err());
    assert_eq!(from_big(&big(-fr(1u64))), Ok(-fr(1u64)));
    for text in ["", "01", "+1", "-1", " 1", "1.0"] {
        assert!(parse(text).is_err(), "{text:?}");
    }
}

#[test]
fn packing_is_low_bits_first_and_bounded() {
    assert_eq!(pack(&[(8, 3), (64, 5)]), Ok(fr(3u64 + (5 << 8))));
    assert!(pack(&[(8, 256)]).is_err());
    assert!(pack(&[(64, 0), (64, 0), (64, 0), (62, 0)]).is_err());
}

#[test]
fn every_path_climbs_to_the_root() {
    for count in [0usize, 1, 5, 8] {
        let leaves: Vec<_> = (1..=count as u64).map(fr).collect();
        for index in 0..8 {
            let leaf = leaves.get(index).copied().unwrap_or(Fr::ZERO);
            let path = path(&leaves, 3, index);
            assert_eq!(climb(leaf, index, &path), root(&leaves, 3));
            assert_ne!(climb(leaf + fr(1u64), index, &path), root(&leaves, 3));
        }
    }
    assert_eq!(root(&[], 1), pair(Fr::ZERO, Fr::ZERO));
}

#[test]
fn altered_ciphertext_does_not_open() {
    let key = [fr(5u64), fr(6u64)];
    let words: Vec<_> = (0..7u64).map(fr).collect();
    let sealed = encrypt(&words, key, record_nonce(1, 1));
    assert_eq!(decrypt(&sealed, 7, key, record_nonce(1, 1)), Ok(words));
    assert!(decrypt(&sealed, 7, key, record_nonce(1, 2)).is_err());
    assert!(decrypt(&sealed, 6, key, record_nonce(1, 1)).is_err());
    for i in 0..sealed.len() {
        let mut altered = sealed.clone();
        altered[i] += fr(1u64);
        assert!(decrypt(&altered, 7, key, record_nonce(1, 1)).is_err());
    }
}

#[test]
fn signatures_bind_key_and_message() {
    let secret = jubjub::scalar(fr(77u64));
    let (key, message) = (jubjub::public(&secret), fr(9u64));
    let good = jubjub::sign(&secret, message);
    assert!(key.valid() && jubjub::verify(key, message, good));
    assert!(!jubjub::verify(key, message + fr(1u64), good));
    assert!(!jubjub::verify(key.plus(key), message, good));
    let mut high = good;
    high.s = Fr::from(big(good.s) + jubjub::order());
    assert!(!jubjub::verify(key, message, high));
    // The identity would accept a signature made without a secret.
    assert!(!jubjub::verify(Point::IDENTITY, message, good));
    assert!(!Point(Fr::ZERO, -Fr::ONE).valid());
}
