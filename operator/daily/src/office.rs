//! What the operators decide outside the protocol, as files in one folder:
//! `funding/DAY.json`, `catalog/DAY.json` and `scores/NAME.json`.
use anyhow::{Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::path::PathBuf;
use vault_kit::files;
use vault_model::encoding::Entry;

/// Contribution points for one day, by member position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scores {
    pub day: u64,
    pub points: Vec<u64>,
    /// New money for a correction of a day that is already paid.
    pub correction: Option<u64>,
}

/// The backers' part of what an owner earns when a round names none, 20%.
fn payback() -> u64 {
    2_000
}

/// One node's terms for a day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Terms {
    /// A new round. Members are named by position.
    Round {
        node: u64,
        owner: u64,
        seeder: u64,
        number: u64,
        fee: u64,
        #[serde(default = "payback")]
        payback: u64,
    },
    /// The next phase of the current round: 2 closing or 3 ended.
    Phase { node: u64, phase: u64 },
}

impl Terms {
    pub fn entry(&self, shape: &vault_model::rules::Shape, before: &[Entry]) -> Result<Entry> {
        Ok(match *self {
            Self::Round {
                node,
                owner,
                seeder,
                number,
                fee,
                payback,
            } => Entry::round(shape, node, owner + 1, number, seeder + 1, fee, payback),
            Self::Phase { node, phase } => Entry {
                phase,
                ..*before.get(node as usize).context("no such node")?
            },
        })
    }
}

#[derive(Clone, Debug)]
pub struct Office(pub PathBuf);

impl Office {
    fn file(&self, kind: &str, name: &str) -> PathBuf {
        self.0.join(format!("{kind}/{name}.json"))
    }
    fn read<T: DeserializeOwned>(&self, kind: &str, name: &str) -> Result<Option<T>> {
        files::read(&self.file(kind, name))
    }
    pub fn funding(&self, day: u64) -> Result<Option<u64>> {
        self.read("funding", &day.to_string())
    }
    pub fn catalog(&self, day: u64) -> Result<Option<Vec<Terms>>> {
        self.read("catalog", &day.to_string())
    }
    pub fn fund(&self, day: u64, amount: u64) -> Result<()> {
        files::write(&self.file("funding", &day.to_string()), &amount)
    }
    pub fn publish(&self, day: u64, terms: &[Terms]) -> Result<()> {
        files::write(&self.file("catalog", &day.to_string()), &terms)
    }
    pub fn score(&self, name: &str, scores: &Scores) -> Result<()> {
        files::write(&self.file("scores", name), scores)
    }
    /// Every decision so far by file name, corrections included.
    pub fn scores(&self) -> Result<Vec<(String, Scores)>> {
        let Ok(folder) = std::fs::read_dir(self.0.join("scores")) else {
            return Ok(vec![]);
        };
        let mut out = vec![];
        for file in folder {
            let path = file?.path();
            if path.extension().is_some_and(|x| x == "json") {
                let name = path.file_stem().unwrap_or_default().to_string_lossy();
                let scores: Option<Scores> = files::read(&path)?;
                out.extend(scores.map(|s| (name.to_string(), s)));
            }
        }
        out.sort_by_key(|(name, s)| (s.day, s.correction.is_some(), name.clone()));
        Ok(out)
    }
}
