//! Files that a restart can trust: each is complete or absent.
use anyhow::{Context, Result};
use serde::{de::DeserializeOwned, Serialize};
use std::fs;
use std::path::Path;

/// `None` when there is no such file.
pub fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let text = match fs::read(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        text => text.with_context(|| path.display().to_string())?,
    };
    let value = serde_json::from_slice(&text);
    value.with_context(|| path.display().to_string()).map(Some)
}

pub fn write(path: &Path, value: &impl Serialize) -> Result<()> {
    let folder = path.parent().context("a file in a folder")?;
    fs::create_dir_all(folder)?;
    let draft = path.with_extension("draft");
    let mut file = fs::File::create(&draft)?;
    serde_json::to_writer(&mut file, value)?;
    file.sync_all()?;
    fs::rename(draft, path)?;
    Ok(())
}
