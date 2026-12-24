//! What a deployment consists of, and the check that a network holds exactly it.
use crate::network::promise_key;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use starknet_rust::core::types::Felt;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use vault_kit::chain::{address, class_hash, Chain, Key};
use vault_kit::felts::Args;
use vault_kit::files;
use vault_kit::member::Place;
use vault_kit::prover::Prover;
use vault_model::encoding::Settings;
use vault_model::field::Fr;
use vault_model::jubjub::{public, Point};
use vault_model::text;

/// In the order the router takes its classes.
const CIRCUITS: [&str; 6] = ["close", "collect", "exit", "challenge", "keys", "award"];
/// The library that every verifier calls, the contracts, and the account of
/// every role and member.
const LIBRARY: &str = "library";
const CONTRACTS: [&str; 4] = ["Account", "TestAsset", "ProofRouter", "GardenVault"];
/// The circuit that proves each kind of statement, from kind 1.
const KINDS: [usize; 8] = [0, 0, 1, 2, 3, 4, 5, 5];

/// The contracts and settings of a vault, before anybody operates it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub settings: BTreeMap<String, u64>,
    pub classes: BTreeMap<String, Felt>,
}

/// A built class as a network takes it.
pub struct Class {
    pub name: &'static str,
    pub sierra: Vec<u8>,
    pub casm: Vec<u8>,
}

/// The settings in a file like `circuits/small.json`, with one of its clocks.
pub fn settings(path: &Path, clock: &str) -> Result<Settings> {
    let given: Value = files::read(path)?.context("no settings")?;
    let vault = &given["vault"];
    let value = |name: &str| {
        let found = vault["settings"].get(name);
        found.or(vault["clocks"][clock].get(name))?.as_u64()
    };
    let values: Option<_> = Settings::names().map(value).collect();
    Settings::new(values.context("a setting is missing")?).map_err(anyhow::Error::msg)
}

/// Everything that `build.py` made, in the order of declaration. `local` is for
/// starknet-devnet. It takes the Sierra version from `contract_class_version`,
/// where every class has 0.1.0, and would then count old Cairo steps instead of
/// the gas of a public network. The change gives the classes other hashes.
pub fn classes(built: &Path, settings: &Settings, local: bool) -> Result<Vec<Class>> {
    let prover = Prover::new(built.into(), settings);
    let read = |name: &'static str, path: PathBuf| {
        let missing = || path.display().to_string();
        let mut sierra = fs::read(path.with_extension("sierra.json")).with_context(missing)?;
        if local {
            let mut class: Value = serde_json::from_slice(&sierra)?;
            class["contract_class_version"] = version(&class)?.into();
            sierra = class.to_string().into();
        }
        let casm = fs::read(path.with_extension("casm.json")).with_context(missing)?;
        Ok(Class { name, sierra, casm })
    };
    let library = [(LIBRARY, prover.circuit("keys").join(LIBRARY))];
    let verifiers = CIRCUITS.map(|name| (name, prover.circuit(name).join("verifier")));
    let contracts = CONTRACTS.map(|name| (name, built.join("contracts").join(name)));
    let all = library.into_iter().chain(verifiers).chain(contracts);
    all.map(|(name, path)| read(name, path)).collect()
}

/// The version of the compiler's intermediate language that a class is in.
fn version(class: &Value) -> Result<String> {
    let program = class["sierra_program"].as_array().context("not a class")?;
    let numbers = program.iter().take(3).map(|number| {
        let number = Felt::from_hex(number.as_str().context("not a class")?)?;
        Ok(number.to_string())
    });
    Ok(numbers.collect::<Result<Vec<_>>>()?.join("."))
}

impl Release {
    pub fn new(settings: &Settings, classes: &[Class]) -> Result<Self> {
        let hash = |class: &Class| Ok((class.name.to_string(), class_hash(&class.sierra)?));
        let classes: BTreeMap<_, _> = classes.iter().map(hash).collect::<Result<_>>()?;
        let different: BTreeSet<_> = classes.values().collect();
        ensure!(
            different.len() == classes.len(),
            "two circuits have the same verifier"
        );
        let names = Settings::names().map(str::to_string);
        Ok(Self {
            settings: names.zip(settings.values().iter().copied()).collect(),
            classes,
        })
    }
    pub fn settings(&self) -> Result<Settings> {
        let value = |name| self.settings.get(name).copied();
        let values: Option<_> = Settings::names().map(value).collect();
        Settings::new(values.context("a setting is missing")?).map_err(anyhow::Error::msg)
    }
    pub fn class(&self, name: &str) -> Result<Felt> {
        let class = self.classes.get(name);
        class.copied().with_context(|| format!("no class {name}"))
    }
}

/// Who holds one of the operators' seats.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Operator {
    pub address: Felt,
    /// The public key of its promises.
    #[serde(with = "text")]
    pub x: Fr,
    #[serde(with = "text")]
    pub y: Fr,
}

impl Operator {
    pub fn new(key: &Key) -> Self {
        let Point(x, y) = public(&promise_key(key));
        let address = key.address;
        Self { address, x, y }
    }
}

/// Everything public about one deployed vault. The file also says where the
/// vault is, for the member tool.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Deployment {
    #[serde(flatten)]
    pub place: Place,
    pub release: Release,
    pub token: Felt,
    pub router: Felt,
    /// Who received every test token.
    pub holder: Felt,
    pub funder: Felt,
    pub issuer: Felt,
    pub catalog: Felt,
    pub guardian: Felt,
    pub operators: Vec<Operator>,
    pub replicas: Vec<Felt>,
}

impl Deployment {
    /// The constructor arguments of the token, the router and the vault. The
    /// vault's contain both addresses.
    pub fn token_args(&self) -> Args {
        Args::new().felt(self.holder)
    }
    pub fn router_args(&self) -> Result<Args> {
        let verifiers = CIRCUITS.map(|name| self.release.class(name));
        Ok(Args::new().felts(&verifiers.into_iter().collect::<Result<Vec<_>>>()?))
    }
    pub fn vault_args(&self) -> Result<Args> {
        let mut args = Args::new()
            .felt(self.token)
            .felt(self.release.class("TestAsset")?)
            .felt(self.router)
            .felt(self.release.class("ProofRouter")?);
        for value in self.release.settings()?.values() {
            args = args.felt(*value);
        }
        for role in [self.funder, self.issuer, self.catalog, self.guardian] {
            args = args.felt(role);
        }
        let seat = |args: Args, o: &Operator| args.felt(o.address).point(Point(o.x, o.y));
        Ok(args.list(&self.operators, seat).felts(&self.replicas))
    }

    /// An address commits to the class and to every constructor argument. So if
    /// each contract has its class at the address that follows from this file,
    /// it was made with exactly these settings and roles.
    pub fn check(&self) -> Result<()> {
        let chain = self.place.chain()?;
        let contracts = [
            ("TestAsset", self.token, self.token_args()),
            ("ProofRouter", self.router, self.router_args()?),
            ("GardenVault", self.place.vault, self.vault_args()?),
        ];
        for (name, at, args) in contracts {
            let class = self.release.class(name)?;
            ensure!(
                at == address(class, &args),
                "{name} at {at:#x} has other arguments"
            );
            ensure!(
                chain.class_at(at)? == Some(class),
                "{name} at {at:#x} has another class"
            );
        }
        for (kind, circuit) in KINDS.iter().enumerate() {
            let args = Args::new().felt(kind as u64 + 1);
            let found = chain.read(self.router, "verifier", args)?.felt()?;
            let name = CIRCUITS[*circuit];
            ensure!(
                found == self.release.class(name)?,
                "another verifier for {name}"
            );
        }
        let public = chain.public()?;
        ensure!(
            public.settings == self.release.settings()?,
            "other settings"
        );
        ensure!(
            chain.profile()?.token == self.token,
            "the vault has another token"
        );
        ensure!(
            chain.born(self.place.vault)? == self.place.first,
            "the vault was deployed in another block"
        );
        Ok(())
    }
}
