//! The way members hand things to the operators. Here it is a folder. A private
//! intake can replace it without a change to what is sent.
use crate::files;
use anyhow::{bail, ensure, Context, Result};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use starknet_rust::core::types::Felt;
use std::path::PathBuf;
use vault_model::encoding::{promise, KeyLeaf};
use vault_model::field::{ascii, big, from_big, small, Fr};
use vault_model::jubjub::{self, Point, Signature};
use vault_model::leaving::Public;
use vault_model::poseidon::wide;
use vault_model::text;
use vault_model::vault::Placed;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Request {
    /// The catalog role submits it while places are limited.
    Enrol {
        keys: KeyLeaf,
        proof: Vec<Felt>,
    },
    /// Says who a deposit is for. The vault shows only its target.
    Deposit {
        member: usize,
        #[serde(with = "text")]
        salt: Fr,
    },
    Order(Box<Placed>),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Reply {
    Done,
    /// The slot that holds the order, promised by every operator.
    Slot {
        slot: u64,
        #[serde(with = "text")]
        leaf: Fr,
        promises: Vec<Signature>,
    },
    Refused(String),
}

/// An order with the slot that every operator promised it. If the locked day
/// leaves it out, this is what contests the lock.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Promised {
    pub placed: Placed,
    pub day: u64,
    pub slot: u64,
    #[serde(with = "text")]
    pub leaf: Fr,
    pub promises: Vec<Signature>,
}

impl Promised {
    /// Checks that the reply promises exactly this order.
    pub fn new(placed: Placed, reply: Reply, public: &Public, keys: &[Point]) -> Result<Self> {
        let (slot, leaf, promises) = match reply {
            Reply::Slot {
                slot,
                leaf,
                promises,
            } => (slot, leaf, promises),
            other => bail!("no promise: {other:?}"),
        };
        ensure!(
            leaf == placed.leaf(public.ctx, public.shape.nodes),
            "the operators promised another order"
        );
        let day = small(placed.order.day).context("day")?;
        let message = promise(public.ctx, day, slot, leaf).hash();
        let mut each = keys.iter().zip(&promises);
        let all =
            keys.len() == promises.len() && each.all(|(k, s)| jubjub::verify(*k, message, *s));
        ensure!(all, "a promise is missing");
        Ok(Self {
            placed,
            day,
            slot,
            leaf,
            promises,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Desk(pub PathBuf);

impl Desk {
    fn request(&self, id: &str) -> PathBuf {
        self.0.join(format!("requests/{id}.json"))
    }
    fn reply(&self, id: &str) -> PathBuf {
        self.0.join(format!("replies/{id}.json"))
    }

    /// Sending the same request twice has no further effect.
    pub fn send(&self, request: &Request) -> Result<String> {
        let text = serde_json::to_vec(request)?;
        let words: Vec<_> = text.chunks(31).map(BigUint::from_bytes_be).collect();
        let words = words.iter().map(|w| from_big(w).expect("31 bytes"));
        let id = wide(ascii("REQUEST"), &words.collect::<Vec<_>>());
        let id = format!("{:064x}", big(id));
        if !self.request(&id).exists() {
            files::write(&self.request(&id), request)?;
        }
        Ok(id)
    }
    pub fn answer(&self, id: &str) -> Result<Option<Reply>> {
        files::read(&self.reply(id))
    }

    /// Requests without an answer, oldest first. `None` is one nobody can read.
    pub fn waiting(&self) -> Result<Vec<(String, Option<Request>)>> {
        let Ok(folder) = std::fs::read_dir(self.0.join("requests")) else {
            return Ok(vec![]);
        };
        let mut out = vec![];
        for file in folder {
            let file = file?;
            let (path, sent) = (file.path(), file.metadata()?.modified()?);
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let id = name.strip_suffix(".json").unwrap_or_default();
            let named = id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit());
            if named && !self.reply(id).exists() {
                let request = files::read(&path).unwrap_or_default();
                out.push((sent, id.to_string(), request));
            }
        }
        out.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        Ok(out.into_iter().map(|(_, id, r)| (id, r)).collect())
    }
    pub fn settle(&self, id: &str, reply: &Reply) -> Result<()> {
        ensure!(self.request(id).exists(), "no request {id}");
        files::write(&self.reply(id), reply)
    }
}
