//! The published bulletins. Each folder stands for one replica and holds every
//! bulletin under its root, so nobody has to trust the folder.
use crate::files;
use anyhow::{bail, ensure, Context, Result};
use std::path::{Path, PathBuf};
use vault_model::encoding::{depth, root};
use vault_model::field::Fr;
use vault_model::text::Text;
use vault_model::vault::Bulletin;

#[derive(Clone, Debug)]
pub struct Archive(pub Vec<PathBuf>);

fn bulletin(folder: &Path, root: Fr) -> PathBuf {
    folder.join(format!("bulletins/{root}.json"))
}

/// What one replica holds under this root, once its contents are checked.
fn held(folder: &Path, root: Fr) -> Result<Bulletin> {
    let found: Option<Bulletin> = files::read(&bulletin(folder, root))?;
    let found = found.context("missing")?;
    ensure!(found.hash() == root, "damaged");
    Ok(found)
}

impl Archive {
    /// The bulletin from the first folder that has it undamaged.
    pub fn bulletin(&self, root: Fr) -> Result<Bulletin> {
        let mut faults = vec![];
        for folder in &self.0 {
            match held(folder, root) {
                Ok(found) => return Ok(found),
                Err(fault) => faults.push(format!("{}: {fault:#}", folder.display())),
            }
        }
        bail!(
            "unrecoverable: no archive folder holds bulletin {root}\n{}",
            faults.join("\n")
        )
    }
}

/// Keeps a bulletin and says whether it is new. A replica refuses a second one with the same attempt value,
/// because two records would then share a keystream.
pub fn keep(folder: &Path, new: &Bulletin) -> Result<bool> {
    let root = new.hash();
    let attempt = folder.join(format!("attempts/{}.json", new.attempt));
    match files::read::<String>(&attempt)? {
        Some(other) => ensure!(
            other == root.to_string(),
            "the attempt value was used before"
        ),
        None => files::write(&attempt, &root.to_string())?,
    }
    let missing = held(folder, root).is_err();
    if missing {
        files::write(&bulletin(folder, root), new)?;
    }
    Ok(missing)
}

/// Keeps the leaves of a day's slots, so members can check theirs.
pub fn keep_slots(folder: &Path, day: u64, leaves: &[Fr]) -> Result<Fr> {
    files::write(
        &folder.join(format!("slots/{day}.json")),
        &leaves.to_vec().write(),
    )?;
    Ok(root(leaves, depth(leaves.len())))
}
