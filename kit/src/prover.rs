//! Proofs, made by the witness program that circom wrote, rapidsnark and Garaga.
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use starknet_rust::core::types::Felt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use vault_model::encoding::Settings;

/// One folder per circuit, as `operator/daily/circuits.py` builds them.
#[derive(Clone, Debug)]
pub struct Prover {
    folder: PathBuf,
    size: &'static str,
}

/// The argument of the vault's `proof`, and how long it took.
#[derive(Clone, Debug)]
pub struct Proof {
    pub words: Vec<Felt>,
    pub seconds: f64,
}

/// A folder that goes away with this value.
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(program: &str, args: &[&Path]) -> Result<()> {
    let done = Command::new(program).args(args).output();
    let done = done.with_context(|| format!("{program} is not installed"))?;
    let text = [done.stdout, done.stderr].concat();
    let text = String::from_utf8_lossy(&text);
    ensure!(done.status.success(), "{program} failed\n{text}");
    Ok(())
}

impl Prover {
    pub fn new(folder: PathBuf, settings: &Settings) -> Self {
        // The circuits are built at one development size and the full one.
        let size = match settings.get("capacity.members") {
            4 => "small",
            _ => "full",
        };
        Self { folder, size }
    }
    pub fn circuit(&self, name: &str) -> PathBuf {
        self.folder.join(match name {
            "keys" => name.to_string(),
            _ => format!("{name}_{}", self.size),
        })
    }

    pub fn prove(&self, name: &str, input: &Value) -> Result<Proof> {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let start = Instant::now();
        let circuit = self.circuit(name);
        let full = circuit.file_name().context("circuit")?.to_string_lossy();
        let program = circuit.join(format!("{full}_main_js"));
        let count = COUNT.fetch_add(1, Ordering::Relaxed);
        let scratch = format!("vault-proof-{}-{count}", std::process::id());
        let work = Scratch(std::env::temp_dir().join(scratch));
        fs::create_dir(&work.0)?;
        let [given, witness, proof, public] =
            ["input.json", "witness.wtns", "proof.json", "public.json"].map(|f| work.0.join(f));

        fs::write(&given, input.to_string())?;
        let code = program.join(format!("{full}_main.wasm"));
        let script = program.join("generate_witness.js");
        run("node", &[&script, &code, &given, &witness])?;
        let [key, check] = ["circuit.zkey", "vk.json"].map(|f| circuit.join("keys").join(f));
        run("rapidsnark", &[&key, &witness, &proof, &public])?;
        let seen: Value = serde_json::from_slice(&fs::read(&public)?)?;
        ensure!(
            seen[0] == input["statement"],
            "the proof is for another statement"
        );

        // Garaga needs the name of the curve, which rapidsnark leaves out, and
        // takes the first key that looks right, so the order matters.
        let made: Value = serde_json::from_slice(&fs::read(&proof)?)?;
        let [a, b, c] = ["pi_a", "pi_b", "pi_c"].map(|p| &made[p]);
        let named = format!(r#"{{"pi_a":{a},"pi_b":{b},"pi_c":{c},"curve":"bn128"}}"#);
        fs::write(&proof, named)?;
        let flags = "calldata --system groth16 --format snforge --vk";
        let mut args: Vec<_> = flags.split(' ').map(Path::new).collect();
        args.extend([&check, Path::new("--proof"), &proof]);
        args.extend([Path::new("--public-inputs"), &public]);
        args.extend([Path::new("--output-path"), &work.0]);
        run("garaga", &args)?;
        let words = fs::read_to_string(work.0.join("proof_calldata.txt"))?;
        let words = words.split_whitespace().map(|w| Ok(w.parse()?));
        Ok(Proof {
            words: words.collect::<Result<_>>()?,
            seconds: start.elapsed().as_secs_f64(),
        })
    }
}
