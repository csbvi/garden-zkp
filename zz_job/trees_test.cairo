use local_entry::trees::{IModelDispatcher, IModelDispatcherTrait};
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare};

const WORD: u256 = 0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef;

fn model() -> IModelDispatcher {
    let (contract_address, _) = declare("Model")
        .unwrap()
        .contract_class()
        .deploy(@array![])
        .unwrap();
    IModelDispatcher { contract_address }
}
fn words(count: u32) -> Array<u256> {
    let mut out = array![];
    for i in 0..count {
        out.append(WORD + i.into());
    }
    out
}
fn small(count: u32) -> Array<u64> {
    let mut out = array![];
    for i in 0..count {
        let value: u64 = i.into();
        out.append(value + 1);
    }
    out
}
#[test]
fn model_chain_raw() {
    model().chain(words(109).span());
}
#[test]
fn model_chain_packed() {
    model().chain(words(68).span());
}
#[test]
fn model_pack() {
    assert(model().pack(small(28).span()).len() == 7, 'width');
}
#[test]
fn model_append() {
    model().append(WORD);
}
#[test]
fn model_set_key() {
    model().set_key(77, words(8).span());
}
#[test]
fn model_publish_fields() {
    model().publish(small(72).span());
}
#[test]
fn model_publish_packed() {
    model().publish_packed(small(72).span());
}
