//! Compare the prover's witness with ordinary circom, value by value.
//!
//! `check CIRCUIT LEVEL INPUT WITNESS [ONE_WAY_MS...]` runs the prover's VM
//! once without secrets and then as three operators, once for each delay, and
//! compares every value with WITNESS, a file from `snarkjs wtns export json`.
//! It prints what it found and fails on any difference. The operators are
//! threads that exchange real messages. Each message carries the longest chain
//! of messages before it, so `hops` is the number of one-way trips that wait
//! for each other. With `-` for WITNESS it only counts, without the operators.

use std::{
    collections::BTreeMap,
    fs::File,
    str::FromStr,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering::SeqCst},
        mpsc::{Receiver, Sender, channel},
    },
    time::{Duration, Instant},
};

use ark_bn254::{Bn254, Fr};
use circom_mpc_compiler::{CoCircomCompiler, CompilerConfig, SimplificationLevel};
use circom_mpc_vm::{
    Rep3VmType,
    mpc_vm::{Rep3WitnessExtension, VMConfig, depth},
};
use color_eyre::eyre;
use mpc_core::protocols::rep3::{combine_field_elements, share_field_element};
use mpc_net::{ConnectionStats, Network};
use serde_json::{Value, json};

type Message = (Instant, u64, Vec<u8>);
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Both connections of an operator share one count: the VM uses them in turn.
struct Net<'a> {
    id: usize,
    delay: Duration,
    to: BTreeMap<usize, Mutex<Sender<Message>>>,
    from: BTreeMap<usize, Mutex<Receiver<Message>>>,
    chain: &'a AtomicU64,
    messages: &'a AtomicU64,
    bytes: &'a AtomicU64,
}

impl Network for Net<'_> {
    fn id(&self) -> usize {
        self.id
    }

    fn send(&self, to: usize, data: &[u8]) -> eyre::Result<()> {
        self.messages.fetch_add(1, SeqCst);
        self.bytes.fetch_add(data.len() as u64, SeqCst);
        let message = (
            Instant::now() + self.delay,
            self.chain.load(SeqCst) + 1,
            data.to_vec(),
        );
        self.to[&to].lock().unwrap().send(message)?;
        Ok(())
    }

    fn recv(&self, from: usize) -> eyre::Result<Vec<u8>> {
        let (due, chain, data) = self.from[&from].lock().unwrap().recv()?;
        // A sleep overshoots by more than a short delay is long.
        while let Some(left) = due.checked_duration_since(Instant::now()) {
            if left > Duration::from_millis(3) {
                std::thread::sleep(left - Duration::from_millis(2));
            } else {
                std::hint::spin_loop();
            }
        }
        self.chain.fetch_max(chain, SeqCst);
        Ok(data)
    }

    fn get_connection_stats(&self) -> ConnectionStats {
        ConnectionStats::new(self.id, BTreeMap::new())
    }
}

fn nets<'a>(delay: Duration, [chain, messages, bytes]: [&'a [AtomicU64]; 3]) -> Vec<Net<'a>> {
    let mut nets: Vec<_> = (0..3)
        .map(|id| Net {
            id,
            delay,
            to: BTreeMap::new(),
            from: BTreeMap::new(),
            chain: &chain[id],
            messages: &messages[id],
            bytes: &bytes[id],
        })
        .collect();
    for a in 0..3 {
        for b in (0..3).filter(|b| *b != a) {
            let (send, receive) = channel();
            nets[a].to.insert(b, Mutex::new(send));
            nets[b].from.insert(a, Mutex::new(receive));
        }
    }
    nets
}

fn flat(value: &Value, out: &mut Vec<Fr>) {
    match value {
        Value::Array(rows) => rows.iter().for_each(|row| flat(row, out)),
        Value::String(word) => out.push(Fr::from_str(word).expect("a field element")),
        word => out.push(Fr::from_str(&word.to_string()).expect("a field element")),
    }
}

fn read(path: &str) -> Result<Value> {
    Ok(serde_json::from_reader(std::io::BufReader::new(
        File::open(path)?,
    ))?)
}

fn compare(name: &str, got: &[Fr], want: &[Fr], out: &mut Value) -> bool {
    let wrong: Vec<_> = (0..want.len().max(got.len()))
        .filter(|i| got.get(*i) != want.get(*i))
        .collect();
    out[format!("{name}_wrong")] = json!(wrong.len());
    if let Some(first) = wrong.first() {
        out[format!("{name}_first_wrong")] = json!(first);
    }
    wrong.is_empty()
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let [_, circuit, level, input, witness, delays @ ..] = args.as_slice() else {
        return Err("check CIRCUIT LEVEL INPUT WITNESS [ONE_WAY_MS...]".into());
    };
    let config = CompilerConfig {
        simplification: match level.as_str() {
            "1" => SimplificationLevel::O1,
            _ => SimplificationLevel::O2(usize::MAX),
        },
        ..CompilerConfig::default()
    };
    let circuit = CoCircomCompiler::<Bn254>::parse(circuit, config)?;
    let mut want = vec![];
    if witness != "-" {
        flat(&read(witness)?, &mut want);
    }

    // The prover looks a single value up by its bare name, without an index.
    let given = read(input)?;
    let mut input = BTreeMap::new();
    for (name, size) in circuit.inputs() {
        let mut values = vec![];
        flat(&given[&name], &mut values);
        if values.len() != size {
            return Err(format!("{name} takes {size} values, not {}", values.len()).into());
        }
        if size == 1 {
            input.insert(name, values[0]);
        } else {
            for (i, value) in values.into_iter().enumerate() {
                input.insert(format!("{name}[{i}]"), value);
            }
        }
    }

    let mut out = json!({});
    let (vm, count) = depth::build(&circuit);
    let secrets = input
        .iter()
        .map(|(name, value)| (name.clone(), depth::secret(*value)))
        .collect();
    let run = vm.run(secrets, 0)?.into_shared_witness();
    let plain = [run.public_inputs, run.witness].concat();
    out["values"] = json!(plain.len());
    let count = count.borrow().clone();
    out["operations"] = json!(count.operations);
    out["hops_in_order"] = json!(count.in_order);
    out["hops_batched"] = json!(count.ready);
    out["largest_batch"] = json!(count.starts.values().max());
    if witness == "-" {
        println!("{out}");
        return Ok(());
    }
    let mut good = compare("plain", &plain, &want, &mut out);

    let mut shares = [BTreeMap::new(), BTreeMap::new(), BTreeMap::new()];
    for (name, value) in &input {
        let split = share_field_element(*value, &mut rand::thread_rng());
        for (shares, share) in shares.iter_mut().zip(split) {
            shares.insert(name.clone(), Rep3VmType::Arithmetic(share));
        }
    }
    let mut runs = vec![];
    for delay in std::iter::once(0.0).chain(delays.iter().map(|x| x.parse().expect("milliseconds")))
    {
        let clock = || [const { AtomicU64::new(0) }; 3];
        let (chain, messages, bytes) = (clock(), clock(), clock());
        let clocks = [&chain[..], &messages[..], &bytes[..]];
        let duration = Duration::from_secs_f64(delay / 1000.0);
        let first = nets(duration, clocks);
        let second = nets(duration, clocks);
        let begin = Instant::now();
        let parts = std::thread::scope(|scope| {
            let threads: Vec<_> = first
                .iter()
                .zip(&second)
                .zip(&shares)
                .map(|((net0, net1), shares)| {
                    let thread = std::thread::Builder::new().stack_size(256 << 20);
                    let circuit = &circuit;
                    thread
                        .spawn_scoped(scope, move || {
                            let config = VMConfig::default();
                            let vm = Rep3WitnessExtension::new(net0, net1, circuit, config)?;
                            Ok::<_, eyre::Report>(vm.run(shares.clone(), 0)?.into_shared_witness())
                        })
                        .expect("a thread")
                })
                .collect();
            threads
                .into_iter()
                .map(|t| t.join().expect("an operator stopped"))
                .collect::<eyre::Result<Vec<_>>>()
        })?;
        let seconds = begin.elapsed().as_secs_f64();
        let secret =
            combine_field_elements(&parts[0].witness, &parts[1].witness, &parts[2].witness);
        let joint = [parts[0].public_inputs.clone(), secret].concat();
        good &= compare("joint", &joint, &want, &mut out);
        let most = |x: &[AtomicU64]| x.iter().map(|x| x.load(SeqCst)).max();
        out["hops"] = json!(most(&chain));
        out["messages"] = json!(most(&messages));
        out["sent_bytes"] = json!(most(&bytes));
        runs.push(json!({ "one_way_ms": delay, "seconds": seconds }));
    }
    out["runs"] = json!(runs);
    println!("{out}");
    if good {
        Ok(())
    } else {
        Err("the prover's witness differs from ordinary circom".into())
    }
}
