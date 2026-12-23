//! Connections between operators.
//!
//! A run uses one connection for the exchanges and one for each lane. `Local`
//! joins three operators in one process and measures what they would wait for.

use std::{
    collections::BTreeMap,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering::SeqCst},
        mpsc::{Receiver, Sender, channel},
    },
    time::{Duration, Instant},
};

use eyre::{Result, eyre};
use mpc_net::{ConnectionStats, Network, tls::TlsNetwork};

/// A connection that may know how many one-way trips led to its last message.
pub trait Link: Network {
    fn trips(&self) -> u64 {
        0
    }
    /// What comes next on this connection depends on `trips` earlier ones.
    fn after(&self, _trips: u64) {}
}

impl Link for TlsNetwork {}

struct Message {
    /// When it arrives
    due: Instant,
    /// The longest chain of messages that wait for each other up to this one
    trips: u64,
    data: Vec<u8>,
}

struct Peer {
    to: Mutex<Sender<Message>>,
    from: Mutex<Receiver<Message>>,
    sent: AtomicU64,
    received: AtomicU64,
}

/// One operator's end of a connection to the two others in the same process.
///
/// Every message arrives `delay` after it was sent, whatever its size, so
/// limits on bandwidth are not part of the measurement.
pub struct Local {
    id: usize,
    delay: Duration,
    peers: BTreeMap<usize, Peer>,
    trips: AtomicU64,
    messages: AtomicU64,
}

/// How long to wait for a message. An operator that failed sends none.
const TIMEOUT: Duration = Duration::from_secs(60);

impl Local {
    /// `count` connections for each of three operators. `delay` is one way:
    /// half of a round trip.
    pub fn connect(count: usize, delay: Duration) -> [Vec<Self>; 3] {
        let mut operators = [vec![], vec![], vec![]];
        for _ in 0..count {
            let mut peers = [const { BTreeMap::new() }; 3];
            for (a, b) in [(0, 1), (1, 2), (2, 0)] {
                let ((to_b, from_a), (to_a, from_b)) = (channel(), channel());
                for (me, peer, to, from) in [(a, b, to_b, from_b), (b, a, to_a, from_a)] {
                    let peer_end = Peer {
                        to: Mutex::new(to),
                        from: Mutex::new(from),
                        sent: AtomicU64::new(0),
                        received: AtomicU64::new(0),
                    };
                    peers[me].insert(peer, peer_end);
                }
            }
            for (id, peers) in peers.into_iter().enumerate() {
                let (trips, messages) = (AtomicU64::new(0), AtomicU64::new(0));
                operators[id].push(Self {
                    id,
                    delay,
                    peers,
                    trips,
                    messages,
                });
            }
        }
        operators
    }

    pub fn messages(&self) -> u64 {
        self.messages.load(SeqCst)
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
        let peer = self.peer(to)?;
        let message = Message {
            due: Instant::now() + self.delay,
            trips: self.trips() + 1,
            data: data.to_vec(),
        };
        self.messages.fetch_add(1, SeqCst);
        // A socket sends the length first.
        peer.sent.fetch_add(data.len() as u64 + 8, SeqCst);
        let to = peer.to.lock().map_err(|_| eyre!("a connection failed"))?;
        to.send(message)
            .map_err(|_| eyre!("operator {} stopped", self.id))
    }

    fn recv(&self, from: usize) -> Result<Vec<u8>> {
        let peer = self.peer(from)?;
        let queue = peer.from.lock().map_err(|_| eyre!("a connection failed"))?;
        let message = queue
            .recv_timeout(TIMEOUT)
            .map_err(|_| eyre!("operator {from} stopped"))?;
        // A sleep overshoots by more than a short delay is long.
        while let Some(left) = message.due.checked_duration_since(Instant::now()) {
            if left > Duration::from_millis(2) {
                std::thread::sleep(left - Duration::from_millis(1));
            } else {
                std::hint::spin_loop();
            }
        }
        peer.received
            .fetch_add(message.data.len() as u64 + 8, SeqCst);
        self.after(message.trips);
        Ok(message.data)
    }

    fn get_connection_stats(&self) -> ConnectionStats {
        let both = |peer: &Peer| {
            (
                peer.sent.load(SeqCst) as usize,
                peer.received.load(SeqCst) as usize,
            )
        };
        ConnectionStats::new(
            self.id,
            self.peers
                .iter()
                .map(|(id, peer)| (*id, both(peer)))
                .collect(),
        )
    }
}

impl Link for Local {
    fn trips(&self) -> u64 {
        self.trips.load(SeqCst)
    }

    fn after(&self, trips: u64) {
        self.trips.fetch_max(trips, SeqCst);
    }
}
