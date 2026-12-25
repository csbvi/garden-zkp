use starknet_rust::core::types::Felt;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use vault_kit::archive::{keep, Archive};
use vault_kit::chain::{Chain, Key};
use vault_kit::intake::{Desk, Promised, Reply, Request};
use vault_kit::member::{Backup, Place};
use vault_model::encoding::{promise, Settings};
use vault_model::field::{fr, small};
use vault_model::jubjub;
use vault_model::story::{Ask, World};
use vault_model::vault::{Draw, Placed, Today};

/// A folder that goes away with this value.
struct Scratch(PathBuf);
impl Scratch {
    fn new(name: &str) -> Self {
        let name = format!("kit-{name}-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn one_good_replica_is_enough_and_none_is_reported() {
    let scratch = Scratch::new("archive");
    let mut world = World::new(&Settings::compact(), 1);
    let bulletin = world.close("quiet day", Today::default()).bulletin;
    let folders = ["a", "b"].map(|f| scratch.0.join(f));
    for folder in &folders {
        assert!(keep(folder, &bulletin).unwrap());
        assert!(!keep(folder, &bulletin).unwrap());
    }
    let archive = Archive(folders.to_vec());
    let damage = |folder: &PathBuf| {
        let mut other = bulletin.clone();
        other.accounts[0] = fr(1u64);
        let path = folder.join(format!("bulletins/{}.json", bulletin.root));
        fs::write(path, serde_json::to_vec(&other).unwrap()).unwrap();
    };
    damage(&folders[0]);
    assert_eq!(archive.bulletin(bulletin.root).unwrap(), bulletin);
    damage(&folders[1]);
    let lost = archive.bulletin(bulletin.root).unwrap_err().to_string();
    assert!(lost.contains("unrecoverable") && lost.contains("damaged"));
    // A replica that lost a bulletin takes it again.
    assert!(keep(&folders[1], &bulletin).unwrap());
    assert_eq!(archive.bulletin(bulletin.root).unwrap(), bulletin);
}

#[test]
fn a_replica_refuses_a_second_bulletin_of_one_attempt() {
    let scratch = Scratch::new("attempt");
    let mut world = World::new(&Settings::compact(), 1);
    let mut bulletin = world.close("quiet day", Today::default()).bulletin;
    keep(&scratch.0, &bulletin).unwrap();
    bulletin.rest = fr(1u64);
    assert!(keep(&scratch.0, &bulletin).is_err());
}

#[test]
fn a_request_is_answered_once() {
    let scratch = Scratch::new("intake");
    let desk = Desk(scratch.0.clone());
    let salt = |n: u64| Request::Deposit {
        member: 1,
        salt: fr(n),
    };
    let first = desk.send(&salt(1)).unwrap();
    let second = desk.send(&salt(2)).unwrap();
    assert_eq!(desk.send(&salt(1)).unwrap(), first);
    assert_eq!(desk.waiting().unwrap().len(), 2);
    desk.settle(&first, &Reply::Done).unwrap();
    let waiting = desk.waiting().unwrap();
    assert_eq!(waiting.iter().map(|w| &w.0).collect::<Vec<_>>(), [&second]);
    assert!(desk.answer(&first).unwrap().is_some());
}

#[test]
fn an_unreadable_request_does_not_hide_the_others() {
    let scratch = Scratch::new("unreadable");
    let desk = Desk(scratch.0.clone());
    let good = Request::Deposit {
        member: 1,
        salt: fr(1u64),
    };
    let good = desk.send(&good).unwrap();
    let bad = "ab".repeat(32);
    let folder = scratch.0.join("requests");
    fs::write(folder.join(format!("{bad}.json")), "{").unwrap();
    fs::write(folder.join("x.json"), "{}").unwrap();
    let mut waiting = desk.waiting().unwrap();
    waiting.sort_by_key(|w| w.1.is_none());
    let waiting: Vec<_> = waiting.iter().map(|w| (&w.0, w.1.is_some())).collect();
    assert_eq!(waiting, [(&good, true), (&bad, false)]);
    desk.settle(&bad, &Reply::Refused("unreadable".into()))
        .unwrap();
    assert_eq!(desk.waiting().unwrap().len(), 1);
}

#[test]
fn a_promise_needs_every_operator_and_this_order() {
    let mut draw = Draw::new("operators");
    let secrets = [(); 3].map(|_| draw.scalar());
    let keys: Vec<_> = secrets.iter().map(jubjub::public).collect();
    let mut world = World::new(&Settings::compact(), 1);
    let order = |world: &mut World| world.place(Ask::default()).unwrap();
    let (placed, other) = (order(&mut world), order(&mut world));
    let public = &world.vault.public;
    let leaf = placed.leaf(public.ctx, public.shape.nodes);
    let day = small(placed.order.day).unwrap();
    let message = promise(public.ctx, day, 1, leaf).hash();
    let reply = |count: usize| Reply::Slot {
        slot: 1,
        leaf,
        promises: secrets[..count]
            .iter()
            .map(|s| jubjub::sign(s, message))
            .collect(),
    };
    let promised = |placed: &Placed, reply| Promised::new(placed.clone(), reply, public, &keys);
    assert_eq!(promised(&placed, reply(3)).unwrap().slot, 1);
    assert!(promised(&placed, reply(2)).is_err());
    assert!(promised(&other, reply(3)).is_err());
    assert!(promised(&placed, Reply::Done).is_err());
}

#[test]
fn every_epoch_follows_from_the_seed() {
    let zero = "0x0".parse().unwrap();
    let backup = Backup {
        place: Place {
            rpc: String::new(),
            vault: zero,
            first: 0,
        },
        seed: fr(5u64),
        account: Key {
            address: zero,
            key: zero,
        },
    };
    let [first, second] = [1, 2].map(|e| backup.member(3, e).leaf());
    assert_eq!((first.b, second.b), (backup.b(), backup.b()));
    assert_ne!(first.spend, second.spend);
    assert_ne!(first.recovery, second.recovery);
    assert_eq!(backup.member(3, 2).leaf(), second);
}

/// A server that has had too many requests says so once, and then answers.
#[test]
fn a_busy_server_is_asked_again() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let refused = r#""error":{"code":15,"message":"You reached the endpoint rate limit"}"#;
        for answer in [refused, r#""result":"0x1""#] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = vec![];
            while request.last() != Some(&b'}') {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,{answer}}}"#);
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    Chain::new(&url, Felt::ZERO, 0).unwrap();
    server.join().unwrap();
}
