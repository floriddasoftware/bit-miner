use std::io;

use bitcoin::Transaction;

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

    /// Receives finalized Bitcoin transactions from BitcoinMempool.
    ///
    /// The receiver is owned by Miner and can be transferred once
    /// to the downstream observation stream.
    bitcoin_inbound_receiver:
        Option<tokio::sync::mpsc::UnboundedReceiver<Transaction>>,
}

fn not_found(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, message)
}

impl Miner {
    /// Initialize the miner and its Bitcoin inbound channel.
    ///
    /// Miner owns the receiver.
    /// BitcoinMempool owns a clone of the sender.
    #[inline(always)]
    pub fn new(clip: ActiveClip) -> Self {
        println!(
            "⚡ Miner online substrate={} activation={}",
            clip.substrate,
            clip.activation,
        );

        let (bitcoin_inbound_sender, bitcoin_inbound_receiver) =
            tokio::sync::mpsc::unbounded_channel::<Transaction>();

        let mempool = BitcoinMempool::new(
            bitcoin_inbound_sender,
        );

        Self {
            clips: vec![clip],
            broadcaster: Broadcaster::init(),
            transaction: None,
            mempool,
            bitcoin_inbound_receiver: Some(
                bitcoin_inbound_receiver,
            ),
        }
    }

    #[inline(always)]
    pub fn clips(&self) -> &[ActiveClip] {
        &self.clips
    }

    /// Transfers ownership of the inbound TCP WirePacket receiver.
    ///
    /// This receiver can only be taken once.
    #[inline]
    pub fn take_inbound(
        &mut self,
    ) -> Option<
        tokio::sync::mpsc::UnboundedReceiver<WirePacket>
    > {
        self.broadcaster.take_inbound()
    }

    /// Transfers ownership of the finalized Bitcoin transaction receiver.
    ///
    /// This is independent of the WirePacket receiver.
    ///
    /// The receiver can only be taken once.
    #[inline]
    pub fn take_bitcoin_inbound(
        &mut self,
    ) -> Option<
        tokio::sync::mpsc::UnboundedReceiver<Transaction>
    > {
        self.bitcoin_inbound_receiver.take()
    }

    #[inline(always)]
    pub fn clip(
        &self,
        substrate: &str,
    ) -> Option<&ActiveClip> {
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
    pub fn direction(
        heritage: Heritage,
        scale: Scale,
    ) -> Direction {
        Direction::new(heritage, scale)
    }

    /// Delegate depth realization to the canonical graph frame.
    ///
    /// Depth owns the retained object occurrences. Direction realizes
    /// those occurrences against the manifold and returns the resulting
    /// Retain value.
    #[inline(always)]
    pub fn deep(
        manifold: &QuantPerm,
        depth: &Depth,
    ) -> Retain {
        Direction::realize_depth(manifold, depth)
    }

    #[inline(always)]
    pub fn transaction(&self) -> Option<&QuantumTransaction> {
        self.transaction.as_ref()
    }

    /// Transfers ownership of the pending QuantumTransaction.
    #[inline(always)]
    pub fn take_transaction(
        &mut self,
    ) -> Option<QuantumTransaction> {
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
    /// The submission root must be an Exile event.
    /// Miner::submit() does not notify the Bitcoin inbound channel.
    ///
    /// Finalized Bitcoin notification happens independently when
    /// BitcoinMempool::insert() receives the finalized transaction.
    pub fn submit(
        &mut self,
        substrate: &str,
        activation: u64,
    ) -> Result<&PersistedEvent, io::Error> {
        self.clip(substrate).ok_or_else(|| {
            not_found(format!(
                "active clip not found: {substrate}"
            ))
        })?;

        let transaction =
            QuantumTransaction::send(substrate, activation);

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

        Ok(
            &self
                .transaction
                .as_ref()
                .expect("validated transaction initialized")
                .constant,
        )
    }
}
