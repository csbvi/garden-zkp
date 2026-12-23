//! Read a circuit and write the plan that every operator follows.

use std::{fs::File, io::BufWriter, path::PathBuf, time::Instant};

use clap::Parser;
use witness::{circuit, plan::Plan};

#[derive(Parser)]
struct Cli {
    /// The main circom file, compiled as with `circom --O2`
    circuit: PathBuf,
    /// Where to write the plan
    out: PathBuf,
    /// Debugging: also check every `===` and `assert` during the run
    #[arg(long)]
    checks: bool,
}

fn main() -> eyre::Result<()> {
    let cli = Cli::parse();
    let start = Instant::now();
    let operations = circuit::read(&cli.circuit, cli.checks)?;
    let read = start.elapsed().as_secs_f64();
    let plan = Plan::new(operations)?;
    bincode::serialize_into(BufWriter::new(File::create(&cli.out)?), &plan)?;
    let mut report = serde_json::json!(plan.summary());
    report["read_seconds"] = read.into();
    report["plan_seconds"] = (start.elapsed().as_secs_f64() - read).into();
    println!("{report}");
    Ok(())
}
