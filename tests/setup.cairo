//! The constructor, the router and the limits on sizes.
use sepolia_asset::hashing::chain;
use sepolia_asset::protocol::{IVaultDispatcherTrait, Point, Roles, Seat, Target};
use sepolia_asset::router::{
    IRouterDispatcher, IRouterDispatcherTrait, IRouterSafeDispatcher, IRouterSafeDispatcherTrait,
};
use sepolia_asset::settings::{Clock, DAILY, FULL, SHORT, Settings, SettingsTrait};
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare, start_cheat_chain_id_global};
use crate::support::{
    FIRST_DAY, FUNDER, OPERATORS, account, arguments, asset, point, proof, refused, roles,
    root_with, router, setup, small,
};

fn deploy(
    token: Target, router: Target, settings: Settings, roles: Roles,
) -> Result<(), Array<felt252>> {
    let class = declare("GardenVault").unwrap().contract_class();
    class.deploy(@arguments(token, router, settings, roles)).map(|_deployed| ())
}

#[test]
fn both_profiles_deploy_and_start_empty() {
    for clock in array![DAILY, SHORT] {
        let settings = Settings { clock, ..FULL };
        let t = setup(settings);
        let profile = t.vault.profile();
        assert!(profile.settings == settings);
        assert_eq!((profile.schema, profile.rules, profile.context), (1, settings.rules(), t.ctx));
        let status = t.vault.status();
        assert_eq!((status.day, status.sequence, status.frozen_at), (FIRST_DAY, 0, 0));
        let accounts = root_with(array![].span(), 7);
        let rest = chain('REST', array![0, 0, 0].span());
        assert_eq!(status.ledger_root, chain('LEDGER', array![accounts, rest].span()));
        assert_eq!(t.vault.key_root(), accounts);
        assert_eq!(t.vault.custody().surplus, 0);
    }
    // Another clock is another set of rules.
    assert!(FULL.rules() != Settings { clock: SHORT, ..FULL }.rules());
}

#[test]
fn a_vault_deploys_only_on_the_test_network_with_pinned_dependencies() {
    let settings = small(DAILY);
    let (token, router) = (asset(), router());
    start_cheat_chain_id_global('SN_MAIN');
    refused(deploy(token, router, settings, roles()), 'Sepolia only');
    start_cheat_chain_id_global('SN_SEPOLIA');
    let nowhere = account(5);
    let zero = account(0);
    let cases = array![
        (Target { class_hash: router.class_hash, ..token }, router, 'dependency class'),
        (token, Target { class_hash: token.class_hash, ..router }, 'dependency class'),
        (Target { address: nowhere, ..token }, router, 'dependency class'),
        (token, Target { address: zero, ..router }, 'empty dependency'),
        (Target { class_hash: 0.try_into().unwrap(), ..token }, router, 'empty dependency'),
        (token, token, 'configuration'),
    ];
    for (token, router, reason) in cases {
        refused(deploy(token, router, settings, roles()), reason);
    }
    refused(deploy(token, router, Settings { decimals: 18, ..settings }, roles()), 'precision');
    deploy(token, router, settings, roles()).unwrap();
}

#[test]
fn roles_must_be_present_and_distinct() {
    let (token, router, settings) = (asset(), router(), small(DAILY));
    let seat = |id: felt252, key: Point| Seat { address: account(id), key };
    let mut cases = array![];
    cases.append((Roles { funder: account(0), ..roles() }, 'empty role'));
    cases.append((Roles { issuer: account(FUNDER), ..roles() }, 'overlapping roles'));
    let mine = account(OPERATORS);
    cases
        .append(
            (
                Roles { replicas: array![mine, account(1), account(2)].span(), ..roles() },
                'overlapping roles',
            ),
        );
    cases.append((Roles { replicas: array![account(1), account(2)].span(), ..roles() }, 'seats'));
    let two = array![seat(1, point(1)), seat(2, point(3))];
    cases.append((Roles { operators: two.span(), ..roles() }, 'seats'));
    let keyless = array![seat(1, point(1)), seat(2, point(3)), seat(3, Point { x: 0, y: 0 })];
    cases.append((Roles { operators: keyless.span(), ..roles() }, 'key'));
    let identity = array![seat(1, point(1)), seat(2, point(3)), seat(3, Point { x: 0, y: 1 })];
    cases.append((Roles { operators: identity.span(), ..roles() }, 'key'));
    while let Some((roles, reason)) = cases.pop_front() {
        refused(deploy(token, router, settings, roles), reason);
    }
}

#[test]
fn sizes_outside_the_statement_layout_are_refused() {
    let (token, router, good) = (asset(), router(), small(DAILY));
    let mut cases = array![
        (Settings { clock: Clock { grace: 5, ..DAILY }, ..good }, 'clock'),
        (Settings { members: 5, ..good }, 'members'),
        // Depth 2 would hold two members, but depth 1 already does.
        (Settings { members: 2, ..good }, 'members'),
        (Settings { members: 256, key_depth: 8, forced: 31, ..good }, 'members'),
        (Settings { nodes: 0, ..good }, 'nodes'),
        (Settings { slots: 9, ..good }, 'slots'),
        (Settings { slots: 3, ..good }, 'slots'),
        (Settings { deposits: 0, ..good }, 'deposits'),
        (Settings { deposits: 17, ..good }, 'deposits'),
        (Settings { refresh: 32, ..good }, 'refresh'),
        (Settings { members: 8, key_depth: 3, ..good }, 'forced'),
        (Settings { decisions: 0, ..good }, 'decisions'),
        (Settings { exit_notes: 0, ..good }, 'exit notes'),
        (Settings { note_depth: 33, ..good }, 'note depth'),
        (Settings { fee_min_bps: 799, ..good }, 'fees'),
        (Settings { payback_max_bps: 10001, ..good }, 'payback'),
        (Settings { payback_min_bps: 5001, ..good }, 'payback'),
        (Settings { required: 1, ..good }, 'quorum'),
    ];
    while let Some((settings, reason)) = cases.pop_front() {
        refused(deploy(token, router, settings, roles()), reason);
    }
}

#[test]
#[feature("safe_dispatcher")]
fn the_router_sends_each_kind_to_its_own_circuit() {
    let class = declare("ProofRouter").unwrap().contract_class();
    let circuits: Array<felt252> = array![6, 11, 12, 13, 14, 15, 16];
    let (address, _) = class.deploy(@circuits).unwrap();
    let router = IRouterDispatcher { contract_address: address };
    // Close, close, collect, exit, challenge, keys, award, award.
    for (kind, class) in array![
        (0, 0), (1, 11), (2, 11), (3, 12), (4, 13), (5, 14), (6, 15), (7, 16), (8, 16), (9, 0),
    ] {
        assert_eq!(router.verifier(kind), class.try_into().unwrap());
    }
    refused(class.deploy(@array![5, 11, 12, 13, 14, 15]), 'circuits');
    refused(class.deploy(@array![6, 11, 12, 13, 0, 15, 16]), 'empty circuit');
    let Target { address, class_hash: _ } = crate::support::router();
    let router = IRouterSafeDispatcher { contract_address: address };
    refused(router.verify(0, 5, proof(5)), 'kind');
    refused(router.verify(9, 5, proof(5)), 'kind');
    assert!(router.verify(1, 5, proof(5)).unwrap());
    assert!(!router.verify(1, 5, proof(6)).unwrap());
}

/// The exit proof opens the end of the rules hash to read the day length.
#[test]
fn the_day_length_and_seven_more_settings_end_the_rules() {
    let mut fields = array![];
    FULL.serialize(ref fields);
    let mut end = fields.span().slice(fields.len() - 8, 8);
    let (day, _rest): (u64, [u64; 7]) = Serde::deserialize(ref end).unwrap();
    assert_eq!(day, DAILY.day);
    assert!(end.is_empty());
}
