//! A member's record as its member reads it. `Vault::close` writes it.
use crate::encoding::{decrypt, fields, record_nonce};
use crate::field::{Fr, Result};
use crate::rules::{Shape, LEAVE};
use ark_ff::AdditiveGroup;

/// An order of the member, and what became of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Done {
    pub action: u64,
    pub reason: u64,
    pub amount: u64,
    /// Destination of a withdrawal or the claimed note.
    pub other: Fr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Daily {
    pub cash: u64,
    pub lp: Vec<u64>,
    pub fees: Vec<u64>,
    /// For each decision, the shares by node and the member's own share.
    pub awards: Vec<(Vec<u64>, u64)>,
    /// By slot.
    pub orders: Vec<Option<Done>>,
    pub forced: Option<(u64, Fr)>,
}

/// Opens a record. `number` counts closes, or is the decision of a late award.
pub fn open(shape: &Shape, cipher: &[Fr], key: [Fr; 2], number: u64, kind: u64) -> Result<Daily> {
    let (nodes, decisions) = (shape.nodes, shape.decisions);
    let amounts = 1 + 2 * nodes + decisions * (nodes + 1);
    let first = amounts.div_ceil(3);
    let length = (first + 2 * shape.slots + 2).next_multiple_of(3);
    let words = decrypt(cipher, length, key, record_nonce(number, kind))?;

    let values: Vec<_> = words[..first].iter().flat_map(|w| fields(*w)).collect();
    let (account, awards) = values[..amounts].split_at(1 + 2 * nodes);
    let award = |a: &[u64]| (a[..nodes].to_vec(), a[nodes]);
    let mut pairs = words[first..].chunks_exact(2).map(|pair| {
        let [action, reason, amount] = fields(pair[0]);
        let other = pair[1];
        (pair[0] != Fr::ZERO).then_some(Done {
            action,
            reason,
            amount,
            other,
        })
    });
    let orders = pairs.by_ref().take(shape.slots).collect();
    let forced = pairs.next().flatten().filter(|d| d.action == LEAVE);
    Ok(Daily {
        cash: account[0],
        lp: account[1..=nodes].to_vec(),
        fees: account[1 + nodes..].to_vec(),
        awards: awards.chunks(nodes + 1).map(award).collect(),
        orders,
        forced: forced.map(|d| (d.amount, d.other)),
    })
}
