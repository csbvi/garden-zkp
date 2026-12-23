//! Digests of the statement lists. Each list is padded with zeros to its full length.
use crate::hashing::{chain, pack, pack_all};
use crate::protocol::{DecisionInput, DepositInput, ForcedInput, RefreshInput};

#[inline(never)]
pub fn deposit_list(items: Span<DepositInput>, size: u32) -> u256 {
    let mut amounts = array![];
    let mut targets = array![];
    for item in items {
        amounts.append(*item.amount);
        targets.append(*item.target);
    }
    while amounts.len() < size {
        amounts.append(0);
        targets.append(0);
    }
    let mut words = pack_all(amounts.span(), 64, 3);
    words.append_span(targets.span());
    chain('DEPOSITS', words.span())
}
#[inline(never)]
pub fn refresh_list(items: Span<RefreshInput>, size: u32) -> u256 {
    let mut positions = array![];
    let mut fields = array![];
    for item in items {
        positions.append((*item.index + 1).into());
        fields.append(*item.subject);
        fields.append(*item.view.x);
        fields.append(*item.view.y);
    }
    while positions.len() < size {
        positions.append(0);
        fields.append_span(array![0, 0, 0].span());
    }
    let mut words = pack_all(positions.span(), 8, size);
    words.append_span(fields.span());
    chain('REFRESH', words.span())
}
#[inline(never)]
pub fn forced_list(items: Span<ForcedInput>, size: u32) -> u256 {
    let mut positions = array![];
    let mut fields = array![];
    for item in items {
        positions.append((*item.index + 1).into());
        let destination: felt252 = (*item.destination).into();
        fields.append(destination.into());
    }
    while positions.len() < size {
        positions.append(0);
        fields.append(0);
    }
    let mut words = pack_all(positions.span(), 8, size);
    words.append_span(fields.span());
    chain('FORCED', words.span())
}
#[inline(never)]
pub fn decision_list(items: Span<DecisionInput>, size: u32) -> u256 {
    let mut words = array![];
    for item in items {
        let fields = array![
            ((*item.number + 1).into(), 32), ((*item.day).into(), 32), ((*item.kind).into(), 8),
            (*item.amount, 64),
        ];
        words.append(pack(fields.span()));
        words.append(*item.snapshot_root);
        words.append(*item.score_root);
    }
    while words.len() < size * 3 {
        words.append(0);
    }
    chain('DECISIONS', words.span())
}
