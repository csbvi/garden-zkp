use serde_json::{json, Value};
use std::process::Command;

#[test]
fn trace_reproduces_both_scales() {
    let out = Command::new(env!("CARGO_BIN_EXE_vault-model"))
        .output()
        .unwrap();
    assert!(out.status.success());
    let trace: Value = serde_json::from_slice(&out.stdout).unwrap();
    let a = &trace["reference"];
    let b = &trace["rehearsal"];
    assert_eq!(a["fees"], json!(["900000", "600000"]));
    assert_eq!(
        a["awards"],
        json!(["80000000", "9000000", "6000000", "5000000", "9900000000"])
    );
    assert_eq!(
        a["vested"],
        json!(["0", "12315", "1490147", "1502463", "1502463", "2500000", "5000000"])
    );
    assert_eq!(b["fees"], json!(["9000", "6000"]));
    assert_eq!(
        b["awards"],
        json!(["800000", "90000", "60000", "50000", "99000000"])
    );
    assert_eq!(
        b["vested"],
        json!(["0", "123", "14901", "15024", "15024", "25000", "50000"])
    );
    assert_eq!(
        b["freeze"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (&r["L"], &r["T"], &r["actual"]))
            .collect::<Vec<_>>(),
        vec![
            (&json!("100355000"), &json!("0"), &json!("100355000")),
            (&json!("100343000"), &json!("12000"), &json!("100355000")),
            (&json!("100343000"), &json!("0"), &json!("100343000")),
            (&json!("100335000"), &json!("0"), &json!("100335000"))
        ]
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        include_str!("../fixtures/expected.json")
    );
}
