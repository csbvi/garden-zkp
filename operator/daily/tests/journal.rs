use daily::journal::{Journal, Stopped};

/// A step that is repeated after a stop must get past what it already wrote.
#[test]
fn writing_the_same_again_is_no_change() {
    let name = format!("daily-journal-{}", std::process::id());
    let folder = std::env::temp_dir().join(name);
    let start = || {
        let journal = Journal::open(&folder).unwrap();
        journal.limit.set(Some(1));
        journal
    };
    let first = start().write("opening", &7).unwrap_err();
    let again = start().write("opening", &7);
    let other = start().write("opening", &8).unwrap_err();
    std::fs::remove_dir_all(&folder).unwrap();
    assert_eq!(first.downcast::<Stopped>().unwrap().0, "opening");
    assert!(again.is_ok());
    assert!(other.is::<Stopped>());
}
