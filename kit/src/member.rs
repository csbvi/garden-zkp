//! One member's secrets.
use crate::chain::Key;
use anyhow::Result;
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use starknet_rust::core::types::Felt;
use std::io::Read;
use vault_model::encoding::subject;
use vault_model::field::{fr, from_big, Fr};
use vault_model::poseidon::pair;
use vault_model::text;
use vault_model::vault::{Draw, Member};

/// Where the vault is.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Place {
    pub rpc: String,
    pub vault: Felt,
    /// The block of its deployment.
    pub first: u64,
}

impl Place {
    pub fn chain(&self) -> Result<crate::chain::Chain> {
        crate::chain::Chain::new(&self.rpc, self.vault, self.first)
    }
}

/// A new secret from the computer's own source.
pub fn random() -> Result<Fr> {
    let mut bytes = [0; 31];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    from_big(&BigUint::from_bytes_be(&bytes)).map_err(anyhow::Error::msg)
}

/// All a member has to keep. Every other secret follows from the seed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Backup {
    pub place: Place,
    #[serde(with = "text")]
    pub seed: Fr,
    pub account: Key,
}

impl Backup {
    /// The marker key, the same in every epoch.
    pub fn nk(&self) -> Fr {
        Draw::from(pair(self.seed, fr(0u64))).field()
    }
    pub fn b(&self) -> Fr {
        subject(self.nk()).hash()
    }
    /// The keys of one epoch, counted from 1.
    pub fn member(&self, index: usize, epoch: u64) -> Member {
        let mut draw = Draw::from(pair(self.seed, fr(epoch)));
        Member {
            nk: self.nk(),
            epoch,
            ..Member::new(index, &mut draw)
        }
    }
}
