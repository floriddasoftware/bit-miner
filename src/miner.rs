use std::io;

use qtm_graph::graph::{
    frame::{Depth, Direction},
    scale::Scale,
};
use quantom_value::{Heritage, QuantPerm, Retain};

use qp_hd::{PersistedEvent, QuantumTransaction};

use crate::{
    bitcoinpayload::BitcoinMempool,
    broadcast::{Broadcaster, WirePacket},
};

pub struct ActiveClip {
    pub substrate: String,
    pub activation: u64,
}

pub struct Miner {
    pub clips: Vec<ActiveClip>,
    pub broadcaster: Broadcaster,
    pub transaction: Option<QuantumTransaction>,
    pub mempool: BitcoinMempool,
}

fn not_found(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, message)
}

impl Miner {
    #[inline(always)]
    pub fn new(clip: ActiveClip) -> Self {
        println!(
            "⚡ Miner online substrate={} activation={}",
            clip.substrate, clip.activation,
        );

        Self {
            clips: vec![clip],
            broadcaster: Broadcaster::init(),
            transaction: None,
            mempool: BitcoinMempool::default(),
        }
    }

    #[inline(always)]
    pub fn clips(&self) -> &[ActiveClip] {
        &self.clips
    }

    /// Transfers ownership of the inbound TCP packet receiver.
    #[inline]
    pub fn take_inbound(
        &mut self,
    ) -> Option<tokio::sync::mpsc::UnboundedReceiver<WirePacket>> {
        self.broadcaster.take_inbound()
    }

    #[inline(always)]
    pub fn clip(&self, substrate: &str) -> Option<&ActiveClip> {
        self.clips
            .iter()
            .find(|clip| clip.substrate == substrate)
    }

    /// Returns the miner's Bitcoin mempool.
    #[inline(always)]
    pub fn mempool(&self) -> &BitcoinMempool {
        &self.mempool
    }

    /// Returns mutable access to the miner's Bitcoin mempool.
    #[inline(always)]
    pub fn mempool_mut(&mut self) -> &mut BitcoinMempool {
        &mut self.mempool
    }

    #[inline(always)]
    pub fn exile(manifold: QuantPerm) -> Heritage {
        Direction::exile(manifold)
    }

    #[inline(always)]
    pub fn direction(heritage: Heritage, scale: Scale) -> Direction {
        Direction::new(heritage, scale)
    }

    /// Delegate depth realization to the canonical graph frame.
    ///
    /// Depth owns the retained object occurrences. Direction realizes
    /// those occurrences against the manifold and returns the resulting
    /// Retain value.
    #[inline(always)]
    pub fn deep(manifold: &QuantPerm, depth: &Depth) -> Retain {
        Direction::realize_depth(manifold, depth)
    }

    #[inline(always)]
    pub fn transaction(&self) -> Option<&QuantumTransaction> {
        self.transaction.as_ref()
    }

    /// Transfers ownership of the pending QuantumTransaction.
    #[inline(always)]
    pub fn take_transaction(&mut self) -> Option<QuantumTransaction> {
        self.transaction.take()
    }

    #[inline(always)]
    pub fn constant(&self) -> Option<&PersistedEvent> {
        self.transaction
            .as_ref()
            .map(|transaction| &transaction.constant)
    }

    /// Creates and retains the initial transaction for an active clip.
    ///
    /// The submission root must be an Exile event. Invalid transactions
    /// are rejected before they are stored in the miner.
    pub fn submit(
        &mut self,
        substrate: &str,
        activation: u64,
    ) -> Result<&PersistedEvent, io::Error> {
        self.clip(substrate).ok_or_else(|| {
            not_found(format!("active clip not found: {substrate}"))
        })?;

        let transaction = QuantumTransaction::send(substrate, activation);

        if !matches!(
            &transaction.constant,
            PersistedEvent::Exile(_)
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "submission root must resolve to an exile constant",
            ));
        }

        self.transaction = Some(transaction);

        Ok(&self
            .transaction
            .as_ref()
            .expect("validated transaction initialized")
            .constant)
    }
}
