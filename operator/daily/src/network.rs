//! A local Starknet network with the real contracts. All keys are the network's
//! own test keys.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use starknet_rust::core::types::Felt;
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use vault_kit::chain::{Chain, Key};
use vault_kit::felts::Args;
use vault_kit::files;
use vault_kit::member::Place;
use vault_kit::prover::Prover;
use vault_model::encoding::Settings;
use vault_model::jubjub;
use vault_model::vault::Draw;

/// In the order the router takes its classes.
const CIRCUITS: [&str; 6] = ["close", "collect", "exit", "challenge", "keys", "award"];
/// Ten minutes into the first day.
const START: u64 = 20_833 * 86_400 + 600;

/// The accounts of the roles, and where everything is.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Network {
    pub place: Place,
    pub token: Felt,
    /// The folder that `build.py` filled.
    pub built: PathBuf,
    pub funder: Key,
    pub issuer: Key,
    pub catalog: Key,
    pub guardian: Key,
    pub operators: Vec<Key>,
    pub replicas: Vec<Key>,
    /// Accounts without a role. The first holds every test token.
    pub others: Vec<Key>,
    process: u32,
}

/// The key with which an operator promises a slot. Synthetic, like every key here.
pub fn promise_key(operator: usize) -> num_bigint::BigUint {
    Draw::new(&format!("operator {operator}")).scalar()
}

/// A built class for the local network. It takes the Sierra version from
/// `contract_class_version`, where every class has 0.1.0, and would then count
/// old Cairo steps instead of the gas of a public network.
fn sierra(path: &Path) -> Result<Value> {
    let mut class: Value = files::read(path)?.with_context(|| path.display().to_string())?;
    let program = class["sierra_program"].as_array().context("not a class")?;
    let numbers = program.iter().take(3).map(|number| {
        let number = Felt::from_hex(number.as_str().context("not a class")?)?;
        Ok(number.to_string())
    });
    let version = numbers.collect::<Result<Vec<_>>>()?.join(".");
    class["contract_class_version"] = version.into();
    Ok(class)
}

/// One request that only the local network understands.
fn control(port: u16, method: &str, params: Value) -> Result<Value> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    write!(
        stream,
        "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    let (_, answer) = answer.split_once("\r\n\r\n").context("no answer")?;
    let answer: Value = serde_json::from_str(answer)?;
    ensure!(answer["error"].is_null(), "{method}: {}", answer["error"]);
    Ok(answer["result"].clone())
}

impl Network {
    pub fn open(folder: &Path) -> Result<Self> {
        files::read(&folder.join("network.json"))?.context("no network was started here")
    }
    fn port(&self) -> Result<u16> {
        let port = self.place.rpc.trim_end_matches("/rpc").rsplit(':').next();
        Ok(port.context("port")?.parse()?)
    }

    /// Starts the network and deploys the vault with these settings.
    pub fn start(
        folder: &Path,
        built: &Path,
        settings: &Path,
        clock: &str,
        port: u16,
    ) -> Result<Self> {
        let given: Value = files::read(settings)?.context("no settings")?;
        let vault = &given["vault"];
        let value = |name: &str| {
            let found = vault["settings"].get(name);
            found.or(vault["clocks"][clock].get(name))?.as_u64()
        };
        let values: Option<_> = Settings::names().map(value).collect();
        let settings = Settings::new(values.context("a setting is missing")?);
        let settings = settings.map_err(anyhow::Error::msg)?;

        fs::create_dir_all(folder)?;
        let log = fs::File::create(folder.with_extension("log"))?;
        let account = folder.join("account.json");
        files::write(
            &account,
            &sierra(&built.join("contracts/Account.sierra.json"))?,
        )?;
        let mut process = Command::new("starknet-devnet")
            .args(["--seed", "1", "--accounts", "16", "--chain-id", "TESTNET"])
            .args(["--start-time", &START.to_string(), "--timeout", "600"])
            .args(["--port", &port.to_string(), "--account-class-custom"])
            .arg(account)
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .stdin(Stdio::null())
            .spawn()
            .context("starknet-devnet is not installed")?;
        let made = Self::deploy(folder, built, &settings, port, process.id());
        if made.is_err() {
            process.kill()?;
        }
        made
    }

    fn deploy(
        folder: &Path,
        built: &Path,
        settings: &Settings,
        port: u16,
        process: u32,
    ) -> Result<Self> {
        let mut tries = 0;
        let accounts = loop {
            match control(port, "devnet_getPredeployedAccounts", json!({})) {
                Ok(accounts) => break accounts,
                Err(e) if tries == 300 => return Err(e.context("the network does not answer")),
                Err(_) => std::thread::sleep(Duration::from_millis(200)),
            }
            tries += 1;
        };
        let accounts = accounts.as_array().context("accounts")?.iter().map(|a| {
            let felt =
                |name: &str| anyhow::Ok(Felt::from_hex(a[name].as_str().context("account")?)?);
            Ok(Key {
                address: felt("address")?,
                key: felt("private_key")?,
            })
        });
        let accounts: Vec<_> = accounts.collect::<Result<_>>()?;
        let owner = accounts[10];
        let rpc = format!("http://127.0.0.1:{port}/rpc");
        let chain = Chain::new(&rpc, Felt::ZERO, 0)?;
        let declare = |folder: &Path, name: &str| -> Result<Felt> {
            let class = sierra(&folder.join(format!("{name}.sierra.json")))?;
            let casm = fs::read(folder.join(format!("{name}.casm.json")))?;
            let hash = chain.declare(&owner, class.to_string().as_bytes(), &casm);
            hash.with_context(|| format!("{}/{name}", folder.display()))
        };

        let prover = Prover::new(built.into(), settings);
        declare(&prover.circuit("keys"), "library")?;
        let verifiers = CIRCUITS.map(|name| declare(&prover.circuit(name), "verifier"));
        let verifiers = verifiers.into_iter().collect::<Result<Vec<_>>>()?;
        let different: BTreeSet<_> = verifiers.iter().collect();
        ensure!(
            different.len() == CIRCUITS.len(),
            "two circuits have the same verifier"
        );
        let contracts = built.join("contracts");
        let classes = ["TestAsset", "ProofRouter", "GardenVault"].map(|n| declare(&contracts, n));
        let [asset, router, vault] = classes;
        let (asset, router, vault) = (asset?, router?, vault?);
        let token = chain.deploy(&owner, asset, 1, Args::new().felt(owner.address))?;
        let routes = chain.deploy(&owner, router, 1, Args::new().felts(&verifiers))?;

        let mut args = Args::new()
            .felt(token)
            .felt(asset)
            .felt(routes)
            .felt(router);
        for value in settings.values() {
            args = args.felt(*value);
        }
        for role in &accounts[..4] {
            args = args.felt(role.address);
        }
        let seat = |args: Args, (i, k): &(usize, Key)| {
            args.felt(k.address).point(jubjub::public(&promise_key(*i)))
        };
        let operators: Vec<_> = accounts[4..7].iter().copied().enumerate().collect();
        let replicas: Vec<_> = accounts[7..10].iter().map(|k| k.address).collect();
        let args = args.list(&operators, seat).felts(&replicas);
        let vault = chain.deploy(&owner, vault, 1, args).context("vault")?;
        let first = chain.height()?;

        let network = Self {
            place: Place { rpc, vault, first },
            token,
            built: fs::canonicalize(built)?,
            funder: accounts[0],
            issuer: accounts[1],
            catalog: accounts[2],
            guardian: accounts[3],
            operators: accounts[4..7].to_vec(),
            replicas: accounts[7..10].to_vec(),
            others: accounts[10..].to_vec(),
            process,
        };
        files::write(&folder.join("place.json"), &network.place)?;
        files::write(&folder.join("network.json"), &network)?;
        Ok(network)
    }

    /// Moves the clock forward to `time`, in seconds, and makes a block.
    pub fn move_to(&self, time: u64) -> Result<()> {
        let now = self.place.chain()?.now()?;
        ensure!(time > now, "the network is already at {now}");
        let params = json!({"time": time, "generate_block": true});
        control(self.port()?, "devnet_setTime", params)?;
        let now = self.place.chain()?.now()?;
        ensure!(now >= time, "the network stays at {now}");
        Ok(())
    }
    /// The whole network as it is now, for `load`.
    pub fn save(&self) -> Result<Value> {
        control(self.port()?, "devnet_dump", json!({}))
    }
    pub fn load(&self, saved: &Value) -> Result<()> {
        control(self.port()?, "devnet_load", json!({"dump": saved})).map(|_| ())
    }
    pub fn stop(&self) -> Result<()> {
        let id = self.process.to_string();
        let name = Command::new("ps")
            .args(["-p", &id, "-o", "comm="])
            .output()?
            .stdout;
        let ours = String::from_utf8_lossy(&name).contains("starknet-devnet");
        ensure!(ours, "the network is not running");
        Command::new("kill").arg(id).status()?;
        Ok(())
    }
}
