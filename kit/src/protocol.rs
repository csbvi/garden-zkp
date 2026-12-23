//! The vault's structures as they appear in its answers, calls and events.
use crate::chain::selector;
use crate::felts::{felt, Args, Reader};
use anyhow::{Error, Result};
use starknet_rust::core::types::Felt;
use vault_model::encoding::{self, Entry, Exit, KeyLeaf, Settings};
use vault_model::field::Fr;

/// Kinds of payment in `Event::Paid`.
pub const COLLECT: u64 = 3;
pub const EXIT: u64 = 4;
/// States of a deposit.
pub const WAITING: u64 = 1;
pub const RETURNED: u64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Paused,
    FreezeDue,
    Frozen,
}

#[derive(Clone, Copy, Debug)]
pub struct Status {
    pub mode: Mode,
    /// Oldest day without a close.
    pub day: u64,
    pub sequence: u64,
    pub effective_at: u64,
    pub deadline: u64,
    pub ledger: Fr,
    pub inbox: Fr,
    pub cancelled: bool,
    pub frozen_at: u64,
}

impl Status {
    pub fn read(r: &mut Reader) -> Result<Self> {
        Ok(Self {
            mode: match r.number()? {
                0 => Mode::Normal,
                1 => Mode::Paused,
                2 => Mode::FreezeDue,
                _ => Mode::Frozen,
            },
            day: r.number()?,
            sequence: r.number()?,
            effective_at: r.number()?,
            deadline: r.number()?,
            ledger: r.fr()?,
            inbox: r.fr()?,
            cancelled: r.flag()?,
            frozen_at: r.number()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Profile {
    pub settings: Settings,
    pub ctx: Fr,
    pub token: Felt,
}

impl Profile {
    pub fn read(r: &mut Reader) -> Result<Self> {
        let _schema = r.number()?;
        let values: Vec<_> = Settings::names()
            .map(|_| r.number())
            .collect::<Result<_>>()?;
        let settings = Settings::new(values).map_err(Error::msg)?;
        let _rules = r.fr()?;
        Ok(Self {
            settings,
            ctx: r.fr()?,
            token: r.felt()?,
        })
    }
}

/// What the vault owes, and what it holds beyond that.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Custody {
    pub waiting: u64,
    pub returned: u64,
    pub funding: u64,
    pub corrections: u64,
    pub total: u64,
    pub paid_out: u64,
    pub tickets: u64,
    pub surplus: u64,
}

impl Custody {
    pub fn read(r: &mut Reader) -> Result<Self> {
        Ok(Self {
            waiting: r.number()?,
            returned: r.number()?,
            funding: r.number()?,
            corrections: r.number()?,
            total: r.number()?,
            paid_out: r.number()?,
            tickets: r.number()?,
            surplus: r.wide()?,
        })
    }
    /// Everything the vault holds.
    pub fn held(&self) -> u64 {
        let owed = self.waiting + self.returned + self.funding + self.corrections + self.tickets;
        owed + self.total - self.paid_out + self.surplus
    }
}

/// What a close proposes to the vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Close {
    pub ledger: Fr,
    pub total: u64,
    pub batch: Fr,
    pub snapshot: Fr,
    pub bulletin: Fr,
    pub tickets: u64,
    pub returned: u64,
    pub decisions: u64,
    pub markers: Vec<Fr>,
}

impl Close {
    pub fn read(r: &mut Reader) -> Result<Self> {
        Ok(Self {
            ledger: r.fr()?,
            total: r.number()?,
            batch: r.fr()?,
            snapshot: r.fr()?,
            bulletin: r.fr()?,
            tickets: r.number()?,
            returned: r.number()?,
            decisions: r.number()?,
            markers: r.many(Reader::fr)?,
        })
    }
    pub fn args(&self, args: Args) -> Args {
        args.wide(self.ledger)
            .felt(self.total)
            .wide(self.batch)
            .wide(self.snapshot)
            .wide(self.bulletin)
            .felt(self.tickets)
            .felt(self.returned)
            .felt(self.decisions)
            .wides(&self.markers)
    }
}

impl From<&encoding::Close> for Close {
    fn from(c: &encoding::Close) -> Self {
        let mask = c.returned.iter().enumerate();
        Self {
            ledger: c.next_ledger,
            total: c.next_total,
            batch: c.batch,
            snapshot: c.snapshot,
            bulletin: c.bulletin,
            tickets: c.tickets,
            returned: mask.map(|(i, r)| u64::from(*r) << i).sum(),
            decisions: c.decisions.iter().filter(|d| d.number > 0).count() as u64,
            markers: c.markers.clone(),
        }
    }
}

pub fn exit_args(e: &Exit) -> Args {
    Args::new()
        .felt(e.source)
        .wide(e.notes)
        .wide(e.keys)
        .felt(e.clock)
        .wides(&e.markers)
        .felt(e.amount)
        .felt(felt(e.destination))
        .wide(e.remainder)
        .wides(&e.commitments)
        .felt(e.index)
}

/// The parts of an exit from which its member rebuilds what it left.
pub struct Taken {
    pub markers: Vec<Fr>,
    pub amount: u64,
    pub clock: u64,
}

impl Taken {
    /// Reads the arguments of the vault's `exit`.
    pub fn read(r: &mut Reader) -> Result<Self> {
        let _source = r.number()?;
        let _roots = (r.fr()?, r.fr()?);
        let clock = r.number()?;
        Ok(Self {
            clock,
            markers: r.many(Reader::fr)?,
            amount: r.number()?,
        })
    }
}

pub fn keys_args(args: Args, k: &KeyLeaf) -> Args {
    args.point(k.spend).point(k.view).wide(k.recovery)
}

pub fn entry_args(args: Args, e: &Entry) -> Args {
    let fields = e.layout();
    fields.iter().fold(args, |args, (_, _, n)| args.felt(*n))
}

fn entry(r: &mut Reader) -> Result<Entry> {
    Ok(Entry {
        node: r.number()?,
        owner: r.number()?,
        round: r.number()?,
        seeder: r.number()?,
        fee: r.number()?,
        payback: r.number()?,
        duration: r.number()?,
        release: r.number()?,
        phase: r.number()?,
    })
}

#[derive(Clone, Debug)]
pub enum Event {
    Deposited {
        number: u64,
        payer: Fr,
        day: u64,
        amount: u64,
        target: Fr,
    },
    Refunded {
        number: u64,
    },
    Funded {
        day: u64,
        amount: u64,
    },
    Catalog {
        day: u64,
        entries: Vec<Entry>,
    },
    Keys(KeyLeaf),
    Decision {
        number: u64,
        day: u64,
        correction: Option<u64>,
        scores: Fr,
    },
    Locked {
        day: u64,
        inbox: Fr,
    },
    Cancelled {
        day: u64,
    },
    Closed {
        sequence: u64,
        day: u64,
        kind: u64,
        statement: Fr,
        close: Close,
    },
    Awarded {
        number: u64,
        statement: Fr,
        bulletin: Fr,
    },
    Leaf {
        position: u64,
        leaf: Fr,
        /// Empty for a close or a late award.
        commitments: Vec<Fr>,
    },
    ForcedExit {
        index: u64,
        destination: Fr,
    },
    Paid {
        kind: u64,
        destination: Fr,
        amount: u64,
        marker: Fr,
    },
    Freeze,
}

impl Event {
    /// `None` for an event that changes nothing here.
    pub fn read(keys: Vec<Felt>, data: Vec<Felt>) -> Result<Option<Self>> {
        const NAMES: [&str; 14] = [
            "Deposited",
            "Refunded",
            "Funded",
            "CatalogPublished",
            "KeysSet",
            "DecisionPosted",
            "Locked",
            "Cancelled",
            "Closed",
            "Awarded",
            "LeafAppended",
            "ForcedExitQueued",
            "Paid",
            "Freeze",
        ];
        let name = NAMES.iter().find(|n| keys.first() == Some(&selector(n)));
        let Some(name) = name else {
            return Ok(None);
        };
        let r = &mut Reader::new([&keys[1..], &data[..]].concat());
        Ok(Some(match *name {
            "Deposited" => Self::Deposited {
                number: r.number()?,
                payer: r.address()?,
                day: r.number()?,
                amount: r.number()?,
                target: r.fr()?,
            },
            "Refunded" => Self::Refunded {
                number: r.number()?,
            },
            "Funded" => Self::Funded {
                day: r.number()?,
                amount: r.number()?,
            },
            "CatalogPublished" => {
                let (day, _root) = (r.number()?, r.fr()?);
                let entries = r.many(entry)?;
                Self::Catalog { day, entries }
            }
            "KeysSet" => Self::Keys(KeyLeaf {
                index: r.number()?,
                b: r.fr()?,
                epoch: r.number()?,
                spend: r.point()?,
                view: r.point()?,
                recovery: r.fr()?,
            }),
            "DecisionPosted" => {
                let (number, day, kind) = (r.number()?, r.number()?, r.number()?);
                let amount = r.number()?;
                Self::Decision {
                    number,
                    day,
                    correction: (kind == 1).then_some(amount),
                    scores: r.fr()?,
                }
            }
            "Locked" => Self::Locked {
                day: r.number()?,
                inbox: r.fr()?,
            },
            "Cancelled" => Self::Cancelled { day: r.number()? },
            "Closed" => Self::Closed {
                sequence: r.number()?,
                day: r.number()?,
                kind: r.number()?,
                statement: r.fr()?,
                close: Close::read(r)?,
            },
            "Awarded" => {
                let (number, statement, _batch) = (r.number()?, r.fr()?, r.fr()?);
                let bulletin = r.fr()?;
                Self::Awarded {
                    number,
                    statement,
                    bulletin,
                }
            }
            "LeafAppended" => {
                let (position, leaf, _root) = (r.number()?, r.fr()?, r.fr()?);
                let commitments = r.many(Reader::fr)?;
                Self::Leaf {
                    position,
                    leaf,
                    commitments,
                }
            }
            "ForcedExitQueued" => Self::ForcedExit {
                index: r.number()?,
                destination: r.address()?,
            },
            "Paid" => Self::Paid {
                kind: r.number()?,
                destination: r.address()?,
                amount: r.number()?,
                marker: r.fr()?,
            },
            _ => Self::Freeze,
        }))
    }
}
