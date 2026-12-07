use bitcoin::{
    hashes::Hash,
    Transaction,
    TxIn,
};

use quantom_value::{QuantPerm, Retain};
use qtm_graph::graph::frame::{Depth, Direction};

use crate::bitcoinpayload::PayloadComponent;

#[derive(Clone, Debug)]
pub struct BitcoinInput {
    pub txin: TxIn,
}

impl BitcoinInput {
    #[inline(always)]
    pub fn new(txin: TxIn) -> Self {
        Self { txin }
    }

    #[inline(always)]
    pub fn from_transaction(
        transaction: &Transaction,
        input_index: usize,
    ) -> Option<Self> {
        transaction
            .input
            .get(input_index)
            .cloned()
            .map(Self::new)
    }

    #[inline(always)]
    pub fn outpoint(&self) -> &bitcoin::OutPoint {
        &self.txin.previous_output
    }

    #[inline(always)]
    pub fn deep(
        &self,
        manifold: &QuantPerm,
        position: usize,
    ) -> Retain {
        let mut depth = Depth::new("qp/payload");

        let txid_mass = self
            .txin
            .previous_output
            .txid
            .as_raw_hash()
            .as_byte_array()
            .iter()
            .fold(0u128, |mass, byte| {
                mass.saturating_add(u128::from(*byte))
            });

        let script_mass = self
            .txin
            .script_sig
            .as_bytes()
            .iter()
            .fold(0u128, |mass, byte| {
                mass.saturating_add(u128::from(*byte))
            });

        let witness_mass = self
            .txin
            .witness
            .iter()
            .flatten()
            .fold(0u128, |mass, byte| {
                mass.saturating_add(u128::from(*byte))
            });

        depth.insert(
            "txid",
            position,
            manifold.retain(txid_mass, manifold.dimension()),
        );

        depth.insert(
            "vout",
            position.saturating_add(1),
            manifold.retain(
                u128::from(self.txin.previous_output.vout),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "script_sig",
            position.saturating_add(2),
            manifold.retain(script_mass, manifold.dimension()),
        );

        depth.insert(
            "sequence",
            position.saturating_add(3),
            manifold.retain(
                u128::from(self.txin.sequence.0),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "witness",
            position.saturating_add(4),
            manifold.retain(witness_mass, manifold.dimension()),
        );

        Direction::realize_depth(manifold, &depth)
    }

    #[inline(always)]
    fn payload_mass(&self) -> u128 {
        let txid_mass = self
            .txin
            .previous_output
            .txid
            .as_raw_hash()
            .as_byte_array()
            .iter()
            .fold(0u128, |mass, byte| {
                mass.saturating_add(u128::from(*byte))
            });

        let script_mass = self
            .txin
            .script_sig
            .as_bytes()
            .iter()
            .fold(0u128, |mass, byte| {
                mass.saturating_add(u128::from(*byte))
            });

        let witness_mass = self
            .txin
            .witness
            .iter()
            .flatten()
            .fold(0u128, |mass, byte| {
                mass.saturating_add(u128::from(*byte))
            });

        txid_mass
            .saturating_add(u128::from(self.txin.previous_output.vout))
            .saturating_add(u128::from(self.txin.sequence.0))
            .saturating_add(script_mass)
            .saturating_add(witness_mass)
    }
}

impl PayloadComponent for BitcoinInput {
    #[inline(always)]
    fn retained(&self, manifold: &QuantPerm) -> Retain {
        manifold.retain(
            self.payload_mass(),
            manifold.dimension(),
        )
    }

    #[inline(always)]
    fn deep(
        &self,
        manifold: &QuantPerm,
        _: impl Into<String>,
        position: usize,
    ) -> Retain {
        BitcoinInput::deep(self, manifold, position)
    }
}
