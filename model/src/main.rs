use vault_model::encoding::Settings;
use vault_model::{replay, story, vectors};

const USAGE: &str = "usage: vault-model vectors
       vault-model closes [compact]
       vault-model witness [compact] NAME
       vault-model report [compact] NAME
       vault-model inputs [compact] CIRCUIT
       vault-model replay < HISTORIES";

/// Every step of the story and of the rejections that `circuit` proves.
fn steps(settings: &Settings, circuit: &str) -> Vec<story::Step> {
    let mut steps = story::story(settings).steps;
    steps.extend(story::rejections(settings));
    steps.extend(story::openings(settings));
    steps.retain(|s| matches!(&s.witness, Some((name, _)) if *name == circuit));
    steps
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut args: Vec<_> = args.iter().map(String::as_str).collect();
    let mut settings = Settings::profile("daily");
    if args.get(1) == Some(&"compact") {
        args.remove(1);
        settings = Settings::compact();
    }
    let find = |name: &str| {
        let step = steps(&settings, "close")
            .into_iter()
            .find(|s| s.name == name);
        step.unwrap_or_else(|| {
            eprintln!("no close named {name:?}; see `vault-model closes`");
            std::process::exit(2);
        })
    };
    match args[..] {
        ["vectors"] => println!("{:#}", vectors::all()),
        ["closes"] => steps(&settings, "close")
            .iter()
            .for_each(|s| println!("{}", s.name)),
        ["witness", name] => println!("{}", find(name).witness.expect("a close").1),
        ["inputs", circuit] => {
            for (_, input) in steps(&settings, circuit).iter().flat_map(|s| &s.witness) {
                println!("{input}");
            }
        }
        ["report", name] => println!("{:#}", find(name).report),
        ["replay"] => {
            for line in std::io::stdin().lines() {
                let line = line.expect("standard input");
                println!("{}", replay::history(&line).expect("a readable history"));
            }
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}
