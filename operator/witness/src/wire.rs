//! Connections between operators.
//!
//! A run uses one connection for the exchanges and one for each lane.

use std::{
    collections::BTreeMap,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering::SeqCst},
        mpsc::{Receiver, Sender, channel},
    },
    time::Duration,
};

use eyre::{Result, ensure, eyre};
use mpc_net::{ConnectionStats, Network};

/// A connection that counts. Every message begins with the length of the
/// longest chain of messages that wait for each other up to it, so an operator
/// knows how many one-way trips a run took.
pub struct Counted<N> {
    net: N,
    trips: AtomicU64,
    messages: AtomicU64,
    bytes: AtomicU64,
}

impl<N: Network> Counted<N> {
    pub fn new(net: N) -> Self {
        let [trips, messages, bytes] = [const { AtomicU64::new(0) }; 3];
        Self {
            net,
            trips,
            messages,
            bytes,
        }
    }

    pub fn trips(&self) -> u64 {
        self.trips.load(SeqCst)
    }

    /// What comes next on this connection depends on `trips` earlier ones.
    pub fn after(&self, trips: u64) {
        self.trips.fetch_max(trips, SeqCst);
    }

    /// Messages sent
    pub fn messages(&self) -> u64 {
        self.messages.load(SeqCst)
    }

    /// Bytes sent, without what TLS and TCP add
    pub fn bytes(&self) -> u64 {
        self.bytes.load(SeqCst)
    }
}

impl<N: Network> Network for Counted<N> {
    fn id(&self) -> usize {
        self.net.id()
    }

    fn send(&self, to: usize, data: &[u8]) -> Result<()> {
        let message = [&(self.trips() + 1).to_le_bytes(), data].concat();
        self.messages.fetch_add(1, SeqCst);
        // A socket sends the length first.
        self.bytes.fetch_add(message.len() as u64 + 8, SeqCst);
        self.net.send(to, &message)
    }

    fn recv(&self, from: usize) -> Result<Vec<u8>> {
        let mut message = self.net.recv(from)?;
        ensure!(message.len() >= 8, "a message of unexpected size");
        let data = message.split_off(8);
        self.after(u64::from_le_bytes(message.try_into().expect("eight bytes")));
        Ok(data)
    }

    fn get_connection_stats(&self) -> ConnectionStats {
        self.net.get_connection_stats()
    }
}

struct Peer {
    to: Mutex<Sender<Vec<u8>>>,
    from: Mutex<Receiver<Vec<u8>>>,
}

/// One operator's end of a connection to the two others in the same process.
pub struct Local {
    id: usize,
    peers: BTreeMap<usize, Peer>,
}

/// How long to wait for a message. An operator that failed sends none.
const TIMEOUT: Duration = Duration::from_secs(60);

impl Local {
    /// `count` connections for each of three operators
    pub fn connect(count: usize) -> [Vec<Counted<Self>>; 3] {
        let mut operators = [vec![], vec![], vec![]];
        for _ in 0..count {
            let mut peers = [const { BTreeMap::new() }; 3];
            for (a, b) in [(0, 1), (1, 2), (2, 0)] {
                let ((to_b, from_a), (to_a, from_b)) = (channel(), channel());
                for (me, peer, to, from) in [(a, b, to_b, from_b), (b, a, to_a, from_a)] {
                    let (to, from) = (Mutex::new(to), Mutex::new(from));
                    peers[me].insert(peer, Peer { to, from });
                }
            }
            for (id, peers) in peers.into_iter().enumerate() {
                operators[id].push(Counted::new(Self { id, peers }));
            }
        }
        operators
    }

    fn peer(&self, id: usize) -> Result<&Peer> {
        self.peers.get(&id).ok_or_else(|| eyre!("no operator {id}"))
    }
}

impl Network for Local {
    fn id(&self) -> usize {
        self.id
    }

    fn send(&self, to: usize, data: &[u8]) -> Result<()> {
        let queue = self.peer(to)?.to.lock();
        queue
            .map_err(|_| eyre!("a connection failed"))?
            .send(data.to_vec())
            .map_err(|_| eyre!("operator {to} stopped"))
    }

    fn recv(&self, from: usize) -> Result<Vec<u8>> {
        let queue = self.peer(from)?.from.lock();
        queue
            .map_err(|_| eyre!("a connection failed"))?
            .recv_timeout(TIMEOUT)
            .map_err(|_| eyre!("operator {from} stopped"))
    }

    fn get_connection_stats(&self) -> ConnectionStats {
        ConnectionStats::new(self.id, BTreeMap::new())
    }
}
