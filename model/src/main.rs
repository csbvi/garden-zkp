use vault_model::rules::Shape;
use vault_model::{replay, story, vectors};

const USAGE: &str = "usage: vault-model vectors
       vault-model closes [compact]
       vault-model witness [compact] NAME
       vault-model report [compact] NAME
       vault-model replay < HISTORIES";

/// Every close of the story and of the rejections.
fn closes(shape: Shape) -> Vec<story::Step> {
    let mut steps = story::story(shape).steps;
    steps.extend(story::rejections(shape));
    steps.retain(|s| s.witness.is_some());
    steps
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut args: Vec<_> = args.iter().map(String::as_str).collect();
    let mut shape = Shape::profile();
    if args.get(1) == Some(&"compact") {
        args.remove(1);
        shape = Shape::compact();
    }
    let find = |name: &str| {
        let step = closes(shape).into_iter().find(|s| s.name == name);
        step.unwrap_or_else(|| {
            eprintln!("no close named {name:?}; see `vault-model closes`");
            std::process::exit(2);
        })
    };
    match args[..] {
        ["vectors"] => println!("{:#}", vectors::all()),
        ["closes"] => closes(shape).iter().for_each(|s| println!("{}", s.name)),
        ["witness", name] => println!("{}", find(name).witness.expect("a close")),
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
