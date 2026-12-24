//! What the program must remember between two steps. Every random value follows
//! from one secret and a name, so work done again gives the same result.
use anyhow::{Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use starknet_rust::core::types::{Call, Felt};
use std::cell::Cell;
use std::path::{Path, PathBuf};
use vault_kit::chain::{Chain, Key, Receipt};
use vault_kit::files;
use vault_kit::member::random;
use vault_model::field::{ascii, Fr};
use vault_model::poseidon::pair;
use vault_model::text;
use vault_model::vault::Draw;

pub struct Journal {
    folder: PathBuf,
    secret: Fr,
    /// Stops the program after this many lasting changes. For tests.
    pub limit: Cell<Option<u64>>,
}

/// The program reached its limit with this change.
#[derive(Debug)]
pub struct Stopped(pub String);

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "stopped after {}", self.0)
    }
}
impl std::error::Error for Stopped {}

#[derive(Serialize, Deserialize)]
struct Secret(#[serde(with = "text")] Fr);

/// A transaction that may be on its way. All attempts share a nonce, so at most
/// one of them can happen.
#[derive(Serialize, Deserialize)]
struct Sent {
    nonce: Felt,
    attempts: Vec<Felt>,
    done: bool,
}

impl Journal {
    pub fn open(folder: &Path) -> Result<Self> {
        let path = folder.join("secret.json");
        if !path.exists() {
            files::write(&path, &Secret(random()?))?;
        }
        let Secret(secret) = files::read(&path)?.context("secret")?;
        Ok(Self {
            folder: folder.into(),
            secret,
            limit: Cell::new(None),
        })
    }
    pub fn draw(&self, name: &str) -> Draw {
        Draw::from(pair(self.secret, ascii(name)))
    }

    /// Call after every change that outlives the program.
    pub fn changed(&self, what: &str) -> Result<()> {
        match self.limit.get() {
            Some(1) => return Err(Stopped(what.into()).into()),
            left => self.limit.set(left.map(|n| n - 1)),
        }
        Ok(())
    }
    pub fn read<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        files::read(&self.folder.join(format!("{name}.json")))
    }
    /// Writing what is there already is no change.
    pub fn write(&self, name: &str, value: &impl Serialize) -> Result<()> {
        let value = serde_json::to_value(value)?;
        if self.read(name)?.as_ref() == Some(&value) {
            return Ok(());
        }
        files::write(&self.folder.join(format!("{name}.json")), &value)?;
        self.changed(name)
    }

    pub fn is_done(&self, name: &str) -> Result<bool> {
        let sent: Option<Sent> = self.read(&format!("sent/{name}"))?;
        Ok(sent.is_some_and(|s| s.done))
    }
    /// Makes a transaction happen once, however often the program stops on the way.
    pub fn once(&self, chain: &Chain, name: &str, who: &Key, calls: Vec<Call>) -> Result<Receipt> {
        let file = format!("sent/{name}");
        let mut sent: Option<Sent> = self.read(&file)?;
        let resend = sent.is_some();
        let mut receipt = None;
        for tx in sent.iter().flat_map(|s| &s.attempts) {
            match chain.outcome(*tx) {
                Ok(found) => receipt = receipt.or(found),
                Err(refused) => {
                    std::fs::remove_file(self.folder.join(format!("{file}.json")))?;
                    return Err(refused.context(name.to_string()));
                }
            }
        }
        if receipt.is_none() {
            let nonce = sent.as_ref().map(|s| s.nonce);
            let made = chain.send(who, calls, nonce, |nonce, tx| {
                let sent = sent.get_or_insert(Sent {
                    nonce,
                    attempts: vec![],
                    done: false,
                });
                sent.attempts.push(tx);
                files::write(&self.folder.join(format!("{file}.json")), sent)?;
                match resend {
                    true => Ok(()),
                    false => self.changed(&file),
                }
            });
            receipt = Some(made.with_context(|| name.to_string())?);
            self.changed(&file)?;
        }
        let mut sent = sent.context("sent")?;
        sent.done = true;
        self.write(&file, &sent)?;
        receipt.context("receipt")
    }
}
