//! The networks a vault can run on: a local one, a local copy of Starknet
//! Sepolia, and Sepolia itself. The same code deploys to each.
use crate::release::{classes, Deployment, Operator, Release};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use starknet_rust::core::types::Felt;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use vault_kit::chain::{address, call, deployment, Chain, Key, STRK};
use vault_kit::felts::{felt, Args};
use vault_kit::files;
use vault_kit::member::{random, Place};
use vault_model::encoding::Settings;
use vault_model::field::ascii;
use vault_model::poseidon::pair;
use vault_model::vault::Draw;

/// A public server of Starknet Sepolia. Most others refuse a request as large as
/// the declaration of a verifier.
const SEPOLIA: &str = "https://starknet-sepolia.drpc.org";
/// The server from which a copy reads the state of Sepolia, piece by piece. It
/// allows more requests, but no large ones.
const ORIGIN: &str = "https://starknet-sepolia-rpc.publicnode.com";
/// Ten minutes into the first day of the local network.
const START: u64 = 20_833 * 86_400 + 600;
/// The STRK that each new account gets for its transactions: funder, issuer,
/// catalog, guardian, three operators, three replicas and four members. The
/// first operator submits every close. It is enough for the whole story when gas
/// costs 25 gFri.
const BUDGET: [u64; 14] = [2, 2, 15, 2, 60, 2, 2, 2, 2, 2, 20, 20, 20, 20];

/// The accounts of the roles, and where everything is. It holds every key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Network {
    pub deployment: Deployment,
    /// The folder that `build.py` filled.
    pub built: PathBuf,
    /// Pays for the deployment and holds every test token.
    pub payer: Key,
    pub funder: Key,
    pub issuer: Key,
    pub catalog: Key,
    pub guardian: Key,
    pub operators: Vec<Key>,
    pub replicas: Vec<Key>,
    /// Accounts without a role.
    pub members: Vec<Key>,
    /// The STRK that each account got, in this order.
    pub budget: Vec<u64>,
    /// Sepolia or its copy. What was done there cannot be undone.
    pub public: bool,
    /// The local network, when there is one.
    process: Option<u32>,
}

/// The key with which an operator promises a slot.
pub fn promise_key(operator: &Key) -> num_bigint::BigUint {
    let secret = vault_kit::felts::fr(operator.key);
    Draw::from(pair(secret, ascii("promise"))).scalar()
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

/// Thousandths of STRK as text.
pub fn strk(thousandths: u64) -> String {
    format!("{}.{:03} STRK", thousandths / 1000, thousandths % 1000)
}

impl Network {
    pub fn open(folder: &Path) -> Result<Self> {
        files::read(&folder.join("network.json"))?.context("no vault was deployed from here")
    }
    fn port(&self) -> Result<u16> {
        let rpc = &self.deployment.place.rpc;
        let port = rpc.trim_end_matches("/rpc").rsplit(':').next();
        Ok(port.context("port")?.parse()?)
    }

    /// Starts a network on this computer and deploys a vault with these
    /// settings. `copy` starts it from the present state and prices of Sepolia.
    pub fn start(
        folder: &Path,
        built: &Path,
        settings: &Settings,
        port: u16,
        copy: bool,
    ) -> Result<Self> {
        fs::create_dir_all(folder)?;
        let log = fs::File::create(folder.with_extension("log"))?;
        let account = folder.join("account.json");
        let made = classes(built, settings, true)?;
        let class = made.iter().find(|c| c.name == "Account");
        fs::write(&account, &class.context("account")?.sierra)?;
        let mut command = Command::new("starknet-devnet");
        command
            .args(["--seed", "1", "--accounts", "1"])
            .args(["--state-archive-capacity", "full"])
            .args(["--initial-balance", "10000000000000000000000"])
            .args(["--timeout", "600", "--port", &port.to_string()])
            .arg("--account-class-custom")
            .arg(account);
        match copy {
            true => {
                let prices = Chain::new(ORIGIN, Felt::ZERO, 0)?.prices()?;
                let names = [
                    "--gas-price-fri",
                    "--data-gas-price-fri",
                    "--l2-gas-price-fri",
                ];
                for (name, price) in names.iter().zip(prices) {
                    command.args([name, &price.to_string().as_str()]);
                }
                command.args(["--fork-network", ORIGIN]);
            }
            false => {
                command.args(["--chain-id", "TESTNET", "--start-time", &START.to_string()]);
            }
        }
        let mut process = command
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .stdin(Stdio::null())
            .spawn()
            .context("starknet-devnet is not installed")?;
        let id = Some(process.id());
        let rpc = format!("http://127.0.0.1:{port}/rpc");
        let made = first_account(port)
            .and_then(|payer| Self::deploy(folder, built, settings, rpc, payer, copy, id));
        if made.is_err() {
            process.kill()?;
        }
        made
    }

    /// Deploys to Sepolia, and only what was approved. `payer` pays for it and
    /// for the new accounts of all roles.
    pub fn sepolia(folder: &Path, built: &Path, approved: &Release, payer: Key) -> Result<Self> {
        let settings = approved.settings()?;
        let release = Release::new(&settings, &classes(built, &settings, false)?)?;
        ensure!(
            release == *approved,
            "the build is not the approved release"
        );
        Self::deploy(folder, built, &settings, SEPOLIA.into(), payer, true, None)
    }

    /// Whatever is there already stays, so this can be run again after a stop.
    fn deploy(
        folder: &Path,
        built: &Path,
        settings: &Settings,
        rpc: String,
        payer: Key,
        public: bool,
        process: Option<u32>,
    ) -> Result<Self> {
        ensure!(
            !folder.join("network.json").exists(),
            "{} has a vault",
            folder.display()
        );
        let made = classes(built, settings, process.is_some())?;
        let release = Release::new(settings, &made)?;
        let chain = Chain::new(&rpc, Felt::ZERO, 0)?;
        let left = || chain.strk(payer.address);
        let start = left()?;

        for class in &made {
            let before = left()?;
            chain
                .declare(&payer, &class.sierra, &class.casm)
                .with_context(|| class.name)?;
            let paid = before.saturating_sub(left()?);
            println!("declared {:<14}{:>14}", class.name, strk(paid));
        }

        let class = release.class("Account")?;
        let keys = accounts(folder, class)?;
        let mut calls = vec![];
        // A copy counts too much gas for the library that Sepolia already has.
        let budget = BUDGET.map(|n| {
            if public && process.is_some() {
                4 * n
            } else {
                n
            }
        });
        for (key, whole) in keys.iter().zip(budget) {
            if chain.class_at(key.address)?.is_none() {
                calls.push(deployment(class, &owner_of(key)));
                let amount = u128::from(whole) * 10u128.pow(18);
                let args = Args::new().felt(key.address).felt(amount).felt(0u64);
                calls.push(call(STRK, "transfer", args));
            }
        }
        if !calls.is_empty() {
            chain.submit(&payer, calls).context("accounts")?;
        }

        let mut deployment = Deployment {
            place: Place {
                rpc,
                vault: Felt::ZERO,
                first: 0,
            },
            token: Felt::ZERO,
            router: Felt::ZERO,
            holder: payer.address,
            funder: keys[0].address,
            issuer: keys[1].address,
            catalog: keys[2].address,
            guardian: keys[3].address,
            operators: keys[4..7].iter().map(Operator::new).collect(),
            replicas: keys[7..10].iter().map(|k| k.address).collect(),
            release,
        };
        let deploy = |name: &str, args: &Args, release: &Release| {
            let made = chain.deploy(&payer, release.class(name)?, args);
            made.with_context(|| name.to_string())
        };
        let release = deployment.release.clone();
        deployment.token = deploy("TestAsset", &deployment.token_args(), &release)?;
        deployment.router = deploy("ProofRouter", &deployment.router_args()?, &release)?;
        deployment.place.vault = deploy("GardenVault", &deployment.vault_args()?, &release)?;
        deployment.place.first = chain.born(deployment.place.vault)?;

        let given: u64 = budget.iter().sum::<u64>() * 1000;
        println!(
            "the deployment took {} from {:#x}, with {} for the {} accounts",
            strk(start.saturating_sub(left()?)),
            payer.address,
            strk(given),
            keys.len()
        );
        let network = Self {
            built: fs::canonicalize(built)?,
            payer,
            funder: keys[0],
            issuer: keys[1],
            catalog: keys[2],
            guardian: keys[3],
            operators: keys[4..7].to_vec(),
            replicas: keys[7..10].to_vec(),
            members: keys[10..].to_vec(),
            budget: budget.to_vec(),
            public,
            process,
            deployment,
        };
        files::write(&folder.join("deployment.json"), &network.deployment)?;
        files::write(&folder.join("network.json"), &network)?;
        Ok(network)
    }

    /// Waits until `time`, in seconds, or moves the clock of a local network.
    pub fn move_to(&self, time: u64) -> Result<()> {
        let chain = self.deployment.place.chain()?;
        while chain.now()? < time {
            match self.process {
                Some(_) => {
                    let params = json!({"time": time, "generate_block": true});
                    control(self.port()?, "devnet_setTime", params)?;
                }
                None => std::thread::sleep(Duration::from_secs(5)),
            }
        }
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
        let Some(id) = self.process else {
            bail!("a public network cannot be stopped");
        };
        let id = id.to_string();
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

/// The account that a local network starts with.
fn first_account(port: u16) -> Result<Key> {
    let mut tries = 0;
    let accounts = loop {
        match control(port, "devnet_getPredeployedAccounts", json!({})) {
            Ok(accounts) => break accounts,
            Err(e) if tries == 300 => return Err(e.context("the network does not answer")),
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
        tries += 1;
    };
    let read = |name: &str| {
        let value = accounts[0][name].as_str().context("account")?;
        anyhow::Ok(Felt::from_hex(value)?)
    };
    Ok(Key {
        address: read("address")?,
        key: read("private_key")?,
    })
}

/// The argument of an account's constructor.
fn owner_of(key: &Key) -> Args {
    Args::new().felt(key.public())
}

/// New accounts with keys of their own. They are written down before anything
/// is paid to them, and stay the same when the deployment is run again.
fn accounts(folder: &Path, class: Felt) -> Result<Vec<Key>> {
    let file = folder.join("accounts.json");
    if let Some(keys) = files::read(&file)? {
        return Ok(keys);
    }
    let new = |_| {
        let mut key = Key {
            address: Felt::ZERO,
            key: felt(random()?),
        };
        key.address = address(class, &owner_of(&key));
        Ok(key)
    };
    let keys: Vec<Key> = BUDGET.iter().map(new).collect::<Result<_>>()?;
    fs::create_dir_all(folder)?;
    fs::set_permissions(folder, fs::Permissions::from_mode(0o700))?;
    files::write(&file, &keys)?;
    Ok(keys)
}
