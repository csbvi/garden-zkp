//! One operator, or the party that shares an input between them.

use std::{
    fs::{File, OpenOptions},
    io::{BufReader, BufWriter, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use ark_bn254::Fr;
use clap::{Parser, Subcommand};
use co_circom_types::{Input, SharedWitness, split_input};
use eyre::{Context, Result, ensure, eyre};
use mpc_net::{
    Network,
    tls::{NetworkConfig, NetworkConfigFile, TlsNetwork},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use witness::{
    plan::Plan,
    proof::Key,
    run::{self, CONNECTIONS},
    wire::Counted,
};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Split an input into OUT0, OUT1 and OUT2, one for each operator
    Share {
        plan: PathBuf,
        input: PathBuf,
        out: String,
    },
    /// Compute this operator's share of the witness
    Witness {
        config: PathBuf,
        plan: PathBuf,
        input: PathBuf,
        out: PathBuf,
    },
    /// Prove a shared witness. Writes nothing unless the proof verifies.
    Prove {
        config: PathBuf,
        key: PathBuf,
        witness: PathBuf,
        proof: PathBuf,
        public: PathBuf,
    },
    /// Check a proof
    Verify {
        key: PathBuf,
        proof: PathBuf,
        public: PathBuf,
    },
}

#[derive(Deserialize)]
struct Config {
    network: NetworkConfigFile,
}

fn connect<const COUNT: usize>(path: &Path) -> Result<[Counted<TlsNetwork>; COUNT]> {
    let text = std::fs::read_to_string(path).wrap_err_with(|| path.display().to_string())?;
    let config: Config = toml::from_str(&text)?;
    let nets = TlsNetwork::networks(NetworkConfig::try_from(config.network)?)?;
    Ok(nets.map(Counted::new))
}

fn open(path: &Path) -> Result<BufReader<File>> {
    let file = File::open(path).wrap_err_with(|| path.display().to_string())?;
    Ok(BufReader::new(file))
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    // The error would quote the value that it could not read.
    bincode::deserialize_from(open(path)?).map_err(|_| eyre!("cannot read {}", path.display()))
}

/// Create a file with a share, which only this user may read.
fn secret(path: &Path) -> Result<BufWriter<File>> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options
        .open(path)
        .wrap_err_with(|| path.display().to_string())?;
    Ok(BufWriter::new(file))
}

fn main() -> Result<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| eyre!("no cryptography provider"))?;
    match Cli::parse().command {
        Command::Share { plan, input, out } => {
            let plan: Plan = read(&plan)?;
            let input: Input = serde_json::from_reader(open(&input)?)
                .map_err(|_| eyre!("the input is not a JSON object"))?;
            let shares = split_input::<Fr>(input, &plan.public_inputs)
                .map_err(|_| eyre!("the input has a value that is no field element"))?;
            for (id, share) in shares.into_iter().enumerate() {
                // Fail here and not at an operator.
                run::inputs(&plan, share.clone(), id)?;
                let mut file = secret(Path::new(&format!("{out}{id}")))?;
                bincode::serialize_into(&mut file, &share)?;
                file.flush()?;
            }
        }
        Command::Witness {
            config,
            plan,
            input,
            out,
        } => {
            let plan: Plan = read(&plan)?;
            let nets = connect::<CONNECTIONS>(&config)?;
            let inputs = run::inputs(&plan, read(&input)?, nets[0].id())?;
            let start = Instant::now();
            let witness = run::run(&plan, inputs, &nets)?;
            let seconds = start.elapsed().as_secs_f64();
            let mut file = secret(&out)?;
            bincode::serialize_into(&mut file, &witness)?;
            file.flush()?;
            let sum = |of: fn(&Counted<_>) -> u64| nets.iter().map(of).sum::<u64>();
            println!(
                "{}",
                json!({
                    "operator": nets[0].id(),
                    "seconds": seconds,
                    "dependent_trips": nets[0].trips(),
                    "messages": sum(Counted::messages),
                    "sent_bytes": sum(Counted::bytes),
                })
            );
        }
        Command::Prove {
            config,
            key,
            witness,
            proof,
            public,
        } => {
            let key = Key::read(open(&key)?)?;
            let witness: SharedWitness<Fr, _> = read(&witness)?;
            let (result, words) = key.prove(witness, &connect::<2>(&config)?)?;
            serde_json::to_writer(File::create(&proof)?, &result)?;
            let words: Vec<String> = words.iter().map(decimal).collect();
            serde_json::to_writer(File::create(&public)?, &words)?;
        }
        Command::Verify { key, proof, public } => {
            let words: Vec<String> = serde_json::from_reader(open(&public)?)?;
            let public: Vec<Fr> = words
                .iter()
                .map(|x| x.parse().map_err(|()| eyre!("no field element")))
                .collect::<Result<_>>()?;
            ensure!(
                public.iter().map(decimal).eq(words),
                "a public value is not canonical"
            );
            Key::read(open(&key)?)?.verify(serde_json::from_reader(open(&proof)?)?, &public)?;
            println!("the proof verifies");
        }
    }
    Ok(())
}

/// ark writes zero as an empty string.
fn decimal(value: &Fr) -> String {
    let text = value.to_string();
    if text.is_empty() {
        "0".to_string()
    } else {
        text
    }
}
