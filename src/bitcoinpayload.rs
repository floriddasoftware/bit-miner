use std::{
    collections::HashMap,
    error::Error,
    fmt,
};

use bitcoin::{OutPoint, Transaction, Txid};
use qtm_graph::graph::frame::Depth;
use quantom_value::{QuantPerm, Retain};

use crate::{
    bitcoinoutputqpinput::BitcoinOutput,
    miner::Miner,
    qpoutputsbitcoininput::BitcoinInput,
};

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PayloadType {
    Payload = 0,
    Address = 1,
    Wallet = 2,
    Mempool = 3,
}

impl Default for PayloadType {
    #[inline(always)]
    fn default() -> Self {
        Self::Payload
    }
}

pub trait PayloadComponent: std::fmt::Debug + Send + Sync {
    fn retained(&self, manifold: &QuantPerm) -> Retain;

    #[inline(always)]
    fn deep(
        &self,
        manifold: &QuantPerm,
        identifier: impl Into<String>,
        position: usize,
    ) -> Retain {
        let mut depth = Depth::new("qp/payload");
        depth.insert(identifier, position, self.retained(manifold));
        Miner::deep(manifold, &depth)
    }

    #[inline(always)]
    fn mass(
        &self,
        manifold: &QuantPerm,
        identifier: impl Into<String>,
        position: usize,
    ) -> u128 {
        self.deep(manifold, identifier, position).mass
    }
}

#[derive(Clone, Debug, Default)]
pub struct BitcoinWallet {
    pub addresses: Vec<String>,
}

/// Electrum blockchain.scripthash.get_mempool response entry.
/// `fee` is denominated in satoshis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinMempoolEntry {
    pub tx_hash: Txid,
    pub height: i32,
    pub fee: u64,
}

/// Internal finalized Bitcoin transaction.
///
/// The commitment associates the Bitcoin transaction with its
/// originating QTM event. The transaction remains directly accessible.
#[derive(Clone, Debug)]
pub struct MempoolEntry {
    pub commitment: [u8; 32],
    pub transaction: Transaction,
    pub payload: BitcoinPayload,
    pub fee_mass: u128,
}

impl MempoolEntry {
    #[inline(always)]
    pub fn raw_transaction_bytes(&self) -> Vec<u8> {
        bitcoin::consensus::serialize(&self.transaction)
    }

    #[inline(always)]
    pub fn txid(&self) -> Txid {
        self.transaction.compute_txid()
    }

    #[inline(always)]
    pub fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }

    #[inline(always)]
    pub fn version(&self) -> bitcoin::transaction::Version {
        self.transaction.version
    }

    #[inline(always)]
    pub fn lock_time(&self) -> bitcoin::absolute::LockTime {
        self.transaction.lock_time
    }

    #[inline(always)]
    pub fn input_count(&self) -> usize {
        self.transaction.input.len()
    }

    #[inline(always)]
    pub fn output_count(&self) -> usize {
        self.transaction.output.len()
    }

    #[inline(always)]
    pub fn has_witness(&self) -> bool {
        self.transaction
            .input
            .iter()
            .any(|input| !input.witness.is_empty())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MempoolInsertError {
    InputPayloadMismatch,
    OutputPayloadMismatch,
    ConflictingInput {
        outpoint: OutPoint,
        existing_txid: Txid,
    },
    InboundChannelClosed,
}

impl fmt::Display for MempoolInsertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputPayloadMismatch => {
                write!(
                    f,
                    "Bitcoin payload contains an invalid input outpoint"
                )
            }
            Self::OutputPayloadMismatch => {
                write!(
                    f,
                    "Bitcoin payload outputs do not match the transaction"
                )
            }
            Self::ConflictingInput {
                outpoint,
                existing_txid,
            } => write!(
                f,
                "mempool input conflict: {outpoint} is already spent by {existing_txid}"
            ),
            Self::InboundChannelClosed => {
                write!(
                    f,
                    "miner Bitcoin inbound receiver is disconnected"
                )
            }
        }
    }
}

impl Error for MempoolInsertError {}

/// Bitcoin mempool owned by Miner.
///
/// The sender is cloned from the channel created by Miner::new().
/// The receiver is exclusively owned by Miner and transferred to
/// observestream when observation begins.
#[derive(Clone, Debug)]
pub struct BitcoinMempool {
    pub transactions: HashMap<Txid, MempoolEntry>,
    pub spent_outpoints: HashMap<OutPoint, Txid>,
    pub inbound_sender:
        tokio::sync::mpsc::UnboundedSender<Transaction>,
}

impl BitcoinMempool {
    #[inline]
    pub fn new(
        inbound_sender:
            tokio::sync::mpsc::UnboundedSender<Transaction>,
    ) -> Self {
        Self {
            transactions: HashMap::new(),
            spent_outpoints: HashMap::new(),
            inbound_sender,
        }
    }

    /// Insert a finalized Bitcoin transaction and notify Miner.
    ///
    /// The QTM commitment is retained alongside the Bitcoin transaction.
    /// A successful insertion sends the transaction directly to the
    /// miner-owned inbound receiver.
    #[inline]
    pub fn insert(
        &mut self,
        transaction: &Transaction,
        commitment: [u8; 32],
        payload: BitcoinPayload,
        manifold: &QuantPerm,
        delta: u128,
    ) -> Result<Txid, MempoolInsertError> {
        if payload.outputs.len() != transaction.output.len()
            || payload
                .outputs
                .iter()
                .zip(&transaction.output)
                .enumerate()
                .any(|(index, (payload_output, tx_output))| {
                    payload_output.vout != index as u32
                        || payload_output.value != tx_output.value.to_sat()
                        || payload_output.script_pubkey != tx_output.script_pubkey
                })
        {
            return Err(MempoolInsertError::OutputPayloadMismatch);
        }

        // Bitcoin txid is the sole mempool identity.
        let txid = transaction.compute_txid();

        // Repeated insertion does not replace or notify again.
        if self.transactions.contains_key(&txid) {
            return Ok(txid);
        }

        // Reject double-spends represented in the payload.
        for input in &payload.inputs {
            let outpoint = input
                .outpoint()
                .map_err(|_| MempoolInsertError::InputPayloadMismatch)?;

            if let Some(existing_txid) =
                self.spent_outpoints.get(&outpoint)
            {
                return Err(MempoolInsertError::ConflictingInput {
                    outpoint,
                    existing_txid: *existing_txid,
                });
            }
        }

        let fee_mass = payload.fee_mass(manifold, delta);

        // Notify Miner before committing the entry. If its receiver
        // has been disconnected, do not create a partially inserted entry.
        self.inbound_sender
            .send(transaction.clone())
            .map_err(|_| MempoolInsertError::InboundChannelClosed)?;

        for input in &payload.inputs {
            if let Ok(outpoint) = input.outpoint() {
                self.spent_outpoints.insert(outpoint, txid);
            }
        }

        self.transactions.insert(
            txid,
            MempoolEntry {
                commitment,
                transaction: transaction.clone(),
                payload,
                fee_mass,
            },
        );

        Ok(txid)
    }

    #[inline(always)]
    pub fn get(&self, txid: &Txid) -> Option<&MempoolEntry> {
        self.transactions.get(txid)
    }

    #[inline(always)]
    pub fn get_by_commitment(
        &self,
        commitment: &[u8; 32],
    ) -> Option<&MempoolEntry> {
        self.transactions
            .values()
            .find(|entry| &entry.commitment == commitment)
    }

    #[inline(always)]
    pub fn remove(&mut self, txid: &Txid) -> Option<MempoolEntry> {
        let entry = self.transactions.remove(txid)?;

        for input in &entry.payload.inputs {
            if let Ok(outpoint) = input.outpoint() {
                if self.spent_outpoints.get(&outpoint) == Some(txid) {
                    self.spent_outpoints.remove(&outpoint);
                }
            }
        }

        Some(entry)
    }

    #[inline(always)]
    pub fn contains(&self, txid: &Txid) -> bool {
        self.transactions.contains_key(txid)
    }

    #[inline(always)]
    pub fn conflicts_with(&self, payload: &BitcoinPayload) -> bool {
        payload.inputs.iter().any(|input| {
            match input.outpoint() {
                Ok(outpoint) => self.spent_outpoints.contains_key(&outpoint),
                Err(_) => true,
            }
        })
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.transactions.len()
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }
}

#[repr(C)]
#[derive(Clone, Debug, Default)]
pub struct BitcoinPayload {
    pub addresses: Vec<String>,
    pub inputs: Vec<BitcoinInput>,
    pub outputs: Vec<BitcoinOutput>,
    pub payload_type: PayloadType,
}

impl BitcoinPayload {
    #[inline(always)]
    pub fn new(
        inputs: Vec<BitcoinInput>,
        outputs: Vec<BitcoinOutput>,
    ) -> Self {
        Self {
            addresses: Vec::new(),
            inputs,
            outputs,
            payload_type: PayloadType::Payload,
        }
    }

    #[inline(always)]
    pub fn from_address(address: impl Into<String>) -> Self {
        Self {
            addresses: vec![address.into()],
            inputs: Vec::new(),
            outputs: Vec::new(),
            payload_type: PayloadType::Address,
        }
    }

    #[inline(always)]
    pub fn from_wallet(wallet: &BitcoinWallet) -> Self {
        Self {
            addresses: wallet.addresses.clone(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            payload_type: PayloadType::Wallet,
        }
    }

    #[inline(always)]
    pub fn input_count(&self) -> usize {
        self.inputs.len()
    }

    #[inline(always)]
    pub fn output_count(&self) -> usize {
        self.outputs.len()
    }

    #[inline(always)]
    pub fn address_count(&self) -> usize {
        self.addresses.len()
    }

    #[inline]
    pub fn output_value_sat(&self) -> Option<u64> {
        self.outputs
            .iter()
            .try_fold(0u64, |sum, output| sum.checked_add(output.value))
    }

    #[inline(always)]
    pub fn output_at(&self, index: usize) -> Option<&BitcoinOutput> {
        self.outputs.get(index)
    }

    #[inline(always)]
    pub fn input_at(&self, index: usize) -> Option<&BitcoinInput> {
        self.inputs.get(index)
    }

    #[inline(always)]
    pub fn retained(&self, manifold: &QuantPerm) -> Retain {
        let input_mass = self
            .inputs
            .iter()
            .enumerate()
            .fold(0u128, |mass, (position, input)| {
                mass.saturating_add(input.deep(manifold, position).mass)
            });

        let output_offset = self.inputs.len();

        let output_mass = self
            .outputs
            .iter()
            .enumerate()
            .fold(0u128, |mass, (position, output)| {
                mass.saturating_add(
                    output
                        .deep(manifold, "output", output_offset + position)
                        .mass,
                )
            });

        let address_offset =
            self.inputs.len().saturating_add(self.outputs.len());

        let address_mass = self
            .addresses
            .iter()
            .enumerate()
            .fold(0u128, |mass, (position, address)| {
                let byte_mass = address.as_bytes().iter().fold(
                    0u128,
                    |sum, byte| sum.saturating_add(u128::from(*byte)),
                );

                let retained =
                    manifold.retain(byte_mass, manifold.dimension());

                let mut depth = Depth::new("qp/payload");
                depth.insert("address", address_offset + position, retained);

                mass.saturating_add(Miner::deep(manifold, &depth).mass)
            });

        manifold.retain(
            input_mass
                .saturating_add(output_mass)
                .saturating_add(address_mass),
            manifold.dimension(),
        )
    }

    #[inline(always)]
    pub fn replay_mass(&self, manifold: &QuantPerm) -> u128 {
        self.retained(manifold).mass
    }

    #[inline(always)]
    pub fn replay_sat(value: u64) -> u64 {
        value / 100
    }

    #[inline(always)]
    pub fn fee_mass(
        &self,
        manifold: &QuantPerm,
        delta: u128,
    ) -> u128 {
        self.replay_mass(manifold)
            .saturating_mul(delta)
            / 100
    }
}
