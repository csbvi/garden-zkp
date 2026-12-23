use vault_model::encoding::Settings;
use vault_model::{story, vectors};

/// `vault-model vectors` writes the published file.
#[test]
fn published_vectors_are_current() {
    let published = include_str!("../../protocol/v1/vectors.json");
    assert!(format!("{:#}\n", vectors::all()) == published);
}

/// The compact size runs the same histories, with the same reasons.
#[test]
fn compact_histories_agree() {
    let reasons = |shape| {
        let steps = story::rejections(shape);
        let outcomes = |s: story::Step| s.report["outcomes"].clone();
        steps.into_iter().map(outcomes).collect::<Vec<_>>()
    };
    assert_eq!(
        reasons(&Settings::profile("daily")),
        reasons(&Settings::compact())
    );
    let balances = |shape| {
        let last = story::story(shape).steps.pop().expect("step");
        let after = &last.report["after"];
        ["total", "paid out"].map(|k| after[k].clone())
    };
    assert_eq!(
        balances(&Settings::profile("daily")),
        balances(&Settings::compact())
    );
}
