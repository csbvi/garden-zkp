//! The heaviest calls the full profile allows. `snforge test limits --gas-report` shows their cost
//! without the pairing check, which the stand-in verifier leaves out.
use sepolia_asset::catalog::Entry;
use sepolia_asset::protocol::{
    Close, Exit, IVaultDispatcherTrait, MISSED, NOTES, OPERATOR, Point, REPLICA, SEAL, Seat,
};
use sepolia_asset::settings::{DAILY, FULL};
use crate::support::{CATALOG, FIRST_DAY, OPERATORS, REPLICAS, Steps, T, account, point, setup};

fn full_exit(t: T, source: u8, first: u256) -> Exit {
    let used = if source == NOTES {
        8
    } else {
        0
    };
    let mut markers = array![];
    for place in 0_u32..8 {
        markers.append(if place < used {
            first + place.into()
        } else {
            0
        });
    }
    Exit { markers: markers.span(), ..t.leave(source, 1, 1_000, t.time(2, 0)) }
}

#[test]
fn the_heaviest_day_closes() {
    let t = setup(FULL);
    t.deposit(1_000_000);
    // Nineteen active members ask to leave, and sixteen more join on the same day.
    for index in 0_u32..19 {
        t.enrol(index);
    }
    t.miss(0);
    t.miss(1);
    for index in 0_u32..19 {
        let request = t.request(index, t.time(2, 0));
        t.exit(Exit { markers: full_exit(t, 3, 0).markers, ..request });
    }
    for index in 19_u32..35 {
        t.enrol(index);
    }
    for _ in 0_u32..16 {
        t.deposit(100_000);
    }
    t.fund(5);
    t.decide(0, 555);
    t.decide(1, 555);
    let spent = Exit { remainder_root: 71, ..full_exit(t, NOTES, 900) };
    t.exit(spent);
    let mut entries = array![];
    for node in 0_u8..8 {
        entries
            .append(
                Entry {
                    node,
                    owner: node + 1,
                    round: 1,
                    seeder: node + 2,
                    fee: 800,
                    payback: 2000,
                    duration: 800,
                    release: 0,
                    phase: 1,
                },
            );
    }
    t.by(CATALOG).vault.publish_catalog(FIRST_DAY + 3, entries.span());
    for slot in 0_u8..3 {
        for other in 0_u8..3 {
            if other != slot {
                let key = point(90 + slot.into());
                let next = Seat { address: account(5000 + slot.into()), key };
                t.by(OPERATORS + other.into()).vault.replace(OPERATOR, slot, next);
                let next = Seat { address: account(6000 + slot.into()), key: Point { x: 0, y: 0 } };
                t.by(REPLICAS + other.into()).vault.replace(REPLICA, slot, next);
            }
        }
    }
    t.lock(2, 9);
    t.at(2, DAILY.challenge_end);
    let inputs = t.vault.day_inputs(SEAL, 2);
    assert_eq!((inputs.deposits.len(), inputs.refresh.len(), inputs.forced.len()), (16, 16, 19));
    // Every marker is already spent, and every deposit goes back.
    let plan = t.plan(2, 0);
    let next_total = plan.next_total - 1_600_000;
    t.close(SEAL, Close { returned: 0xffff, markers: spent.markers, next_total, ..plan });
    assert_eq!(t.vault.member(34).active, true);
    assert_eq!(t.vault.day_inputs(MISSED, 0).forced.len(), 0);
}
