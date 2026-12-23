/// Fixed-supply integration asset. All amounts are integer micro-units.
#[starknet::contract]
pub mod TestAsset {
    use openzeppelin_token::erc20::{ERC20Component, ERC20HooksEmptyImpl};
    use starknet::{ContractAddress, get_tx_info};

    const ISSUANCE: u256 = 1_000_000_000;
    component!(path: ERC20Component, storage: units, event: Units);

    #[storage]
    struct Storage {
        #[substorage(v0)]
        units: ERC20Component::Storage,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        #[flat]
        Units: ERC20Component::Event,
    }

    impl Precision of ERC20Component::ImmutableConfig {
        const DECIMALS: u8 = 6;
    }

    #[abi(embed_v0)]
    impl Token = ERC20Component::ERC20MixinImpl<ContractState>;
    impl Internals = ERC20Component::InternalImpl<ContractState>;

    #[constructor]
    fn constructor(ref self: ContractState, recipient: ContractAddress) {
        assert(get_tx_info().unbox().chain_id == 'SN_SEPOLIA', 'Sepolia only');
        self.units.initializer("Test Units", "TST");
        self.units.mint(recipient, ISSUANCE);
    }
}

pub mod catalog;
pub mod constants;
pub mod hashing;
pub mod lists;
pub mod protocol;
pub mod router;
pub mod settings;
pub mod vault;
