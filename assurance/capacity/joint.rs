//! Operators of a three-party Groth16 proof, built on the co-snarks library.
//!
//! The released command compiles the circuit again in every operator for every
//! witness. This program compiles once to a file. One process then runs one
//! operator, or several on separate threads that share the compiled circuit and
//! the proving key. Operators exchange every protocol message over sockets in
//! both cases, and no operator reads another's shares.
//!
//! A configuration with a `key_path` uses TLS. The library's TLS proves only
//! the listening side's identity, so it does not yet stop a stranger from
//! dialling in. Benchmark use only.
//!
//! `run.sh` builds this inside the pinned co-snarks source and its lock file.

use std::{
    fs::File,
    io::{BufReader, BufWriter},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Instant,
};

use ark_bn254::Fr;
use clap::{Parser, Subcommand};
use co_circom::{
    Bn254, CheckElement, CircomGroth16Proof, CircomReduction, CoCircomCompiler,
    CoCircomCompilerParsed, CompilerConfig, ConstraintMatrices, Groth16ZKey, ProvingKey,
    Rep3CoGroth16, Rep3SharedInput, SimplificationLevel, VMConfig,
};
use co_circom_types::CompressedRep3SharedWitness;
use color_eyre::eyre::{self, Context, eyre};
use mpc_net::{ConnectionStats, Network, tcp, tls};
use num_traits::Zero;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Compile a circuit once, for every operator and every day
    Compile {
        circuit: PathBuf,
        level: u8,
        out: PathBuf,
    },
    /// Extend INPUT.<id>.shared to OUT<id> for each configured operator
    Witness {
        circuit: PathBuf,
        input: String,
        out: String,
        configs: Vec<PathBuf>,
    },
    /// Prove WITNESS<id>, writing OUT<id>.json and PUBLIC<id>.json
    Prove {
        key: PathBuf,
        witness: String,
        out: String,
        public: String,
        configs: Vec<PathBuf>,
    },
}

#[derive(Deserialize)]
struct Config<T> {
    network: T,
}

enum Link {
    Tcp(tcp::TcpNetwork),
    Tls(tls::TlsNetwork),
}

/// A connection that counts what this operator sends.
struct Wire {
    link: Link,
    bytes: AtomicU64,
    messages: AtomicU64,
}

impl Wire {
    fn new(link: Link) -> Self {
        Self {
            link,
            bytes: AtomicU64::new(0),
            messages: AtomicU64::new(0),
        }
    }

    fn inner(&self) -> &dyn Network {
        match &self.link {
            Link::Tcp(net) => net,
            Link::Tls(net) => net,
        }
    }
}

impl Network for Wire {
    fn id(&self) -> usize {
        self.inner().id()
    }

    fn send(&self, to: usize, data: &[u8]) -> eyre::Result<()> {
        self.bytes.fetch_add(data.len() as u64 + 8, Relaxed);
        self.messages.fetch_add(1, Relaxed);
        self.inner().send(to, data)
    }

    fn recv(&self, from: usize) -> eyre::Result<Vec<u8>> {
        self.inner().recv(from)
    }

    fn get_connection_stats(&self) -> ConnectionStats {
        self.inner().get_connection_stats()
    }
}

fn connect(path: &Path) -> eyre::Result<[Wire; 2]> {
    let text = std::fs::read_to_string(path)?;
    let links = if text.contains("key_path") {
        let file: Config<tls::NetworkConfigFile> = toml::from_str(&text)?;
        let config = tls::NetworkConfig::try_from(file.network)?;
        tls::TlsNetwork::networks::<2>(config)?.map(Link::Tls)
    } else {
        let file: Config<tcp::NetworkConfig> = toml::from_str(&text)?;
        tcp::TcpNetwork::networks::<2>(file.network)?.map(Link::Tcp)
    };
    Ok(links.map(Wire::new))
}

fn open(path: impl AsRef<Path>) -> eyre::Result<BufReader<File>> {
    let path = path.as_ref();
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    Ok(BufReader::new(file))
}

fn create(path: impl AsRef<Path>) -> eyre::Result<BufWriter<File>> {
    let path = path.as_ref();
    let file = File::create(path).with_context(|| format!("creating {}", path.display()))?;
    Ok(BufWriter::new(file))
}

/// Run `work` for every configured operator at the same time. `work` returns
/// the seconds spent in the protocol itself.
fn operators(
    configs: &[PathBuf],
    work: impl Fn(&[Wire; 2]) -> eyre::Result<f64> + Sync,
) -> eyre::Result<Vec<Value>> {
    if configs.is_empty() {
        eyre::bail!("name at least one operator configuration");
    }
    let one = |path: &PathBuf| -> eyre::Result<Value> {
        let nets = connect(path).with_context(|| format!("connecting {}", path.display()))?;
        let seconds = work(&nets)?;
        let total = |pick: fn(&Wire) -> &AtomicU64| -> u64 {
            nets.iter().map(|net| pick(net).load(Relaxed)).sum()
        };
        Ok(json!({
            "operator": nets[0].id(),
            "seconds": seconds,
            "sent_bytes": total(|net| &net.bytes),
            "messages": total(|net| &net.messages),
        }))
    };
    std::thread::scope(|scope| {
        let one = &one;
        let threads: Vec<_> = configs
            .iter()
            .map(|path| {
                // Templates nest deeply, and a thread's default stack is small.
                let thread = std::thread::Builder::new().stack_size(256 << 20);
                thread.spawn_scoped(scope, move || {
                    // The others would wait for a failed operator until the
                    // network timeout, so the whole process stops with it.
                    one(path).unwrap_or_else(|error| {
                        eprintln!("{}: {error:?}", path.display());
                        std::process::exit(1)
                    })
                })
            })
            .collect::<Result<_, _>>()?;
        threads
            .into_iter()
            .map(|thread| thread.join().map_err(|_| eyre!("an operator stopped")))
            .collect()
    })
}

fn main() -> eyre::Result<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| eyre!("no cryptography provider"))?;
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        report(info);
        std::process::exit(1);
    }));
    let start = Instant::now();
    let result = match Cli::parse().command {
        Command::Compile {
            circuit,
            level,
            out,
        } => {
            let config = CompilerConfig {
                simplification: match level {
                    1 => SimplificationLevel::O1,
                    2 => SimplificationLevel::O2(usize::MAX),
                    _ => eyre::bail!("level must be 1 or 2"),
                },
                ..CompilerConfig::default()
            };
            let parsed = CoCircomCompiler::<Bn254>::parse(circuit, config)?;
            bincode::serialize_into(create(out)?, &parsed)?;
            json!({ "seconds": start.elapsed().as_secs_f64() })
        }
        Command::Witness {
            circuit,
            input,
            out,
            configs,
        } => {
            let circuit: CoCircomCompilerParsed<Fr> = bincode::deserialize_from(open(circuit)?)?;
            let load = start.elapsed().as_secs_f64();
            let operators = operators(&configs, |nets| {
                let id = nets[0].id();
                let shares: Rep3SharedInput<Fr> =
                    serde_json::from_reader(open(format!("{input}.{id}.shared"))?)?;
                let begin = Instant::now();
                let witness = co_circom::generate_witness_rep3(
                    &circuit,
                    shares,
                    VMConfig::default(),
                    &nets[0],
                    &nets[1],
                )?;
                let seconds = begin.elapsed().as_secs_f64();
                let witness = CompressedRep3SharedWitness::from(witness);
                bincode::serialize_into(create(format!("{out}{id}"))?, &witness)?;
                Ok(seconds)
            })?;
            json!({ "load_seconds": load, "operators": operators })
        }
        Command::Prove {
            key,
            witness,
            out,
            public,
            configs,
        } => {
            let key = Groth16ZKey::<Bn254>::from_reader(open(key)?, CheckElement::No)?;
            let (matrices, key): (ConstraintMatrices<Fr>, ProvingKey<Bn254>) = key.into();
            let load = start.elapsed().as_secs_f64();
            let operators = operators(&configs, |nets| {
                let id = nets[0].id();
                let shares: CompressedRep3SharedWitness<Fr> =
                    bincode::deserialize_from(open(format!("{witness}{id}"))?)?;
                let shares = co_circom::uncompress_shared_witness(shares, &nets[0])?;
                let words: Vec<String> = shares
                    .public_inputs
                    .iter()
                    .skip(1)
                    .map(|word| {
                        if word.is_zero() {
                            "0".to_string()
                        } else {
                            word.to_string()
                        }
                    })
                    .collect();
                let begin = Instant::now();
                let proof = Rep3CoGroth16::<Bn254>::prove::<_, CircomReduction>(
                    &nets[0], &nets[1], &key, &matrices, shares,
                )?;
                let seconds = begin.elapsed().as_secs_f64();
                serde_json::to_writer(
                    create(format!("{out}{id}.json"))?,
                    &CircomGroth16Proof::from(proof),
                )?;
                serde_json::to_writer(create(format!("{public}{id}.json"))?, &words)?;
                Ok(seconds)
            })?;
            json!({ "load_seconds": load, "operators": operators })
        }
    };
    println!("{result}");
    Ok(())
}
