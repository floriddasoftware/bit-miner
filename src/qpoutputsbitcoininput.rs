use bitcoin::{
    OutPoint,
    ScriptBuf,
    Sequence,
    TxIn,
    Txid,
    Witness,
};

use qp_hd::commands::PersistedInput;
use quantom_value::{QuantPerm, Retain};
use qtm_graph::graph::frame::{Depth, Direction};
use std::str::FromStr;

use crate::bitcoinpayload::PayloadComponent;

#[derive(Clone, Debug)]
pub struct BitcoinInput {
    pub persisted: PersistedInput,
    pub previous_output_script_pubkey: ScriptBuf,
}

impl BitcoinInput {
    #[inline(always)]
    pub fn new(
        persisted: PersistedInput,
        previous_output_script_pubkey: ScriptBuf,
    ) -> Self {
        Self {
            persisted,
            previous_output_script_pubkey,
        }
    }

    #[inline(always)]
    pub fn outpoint(&self) -> Result<OutPoint, String> {
        let txid = Txid::from_str(
            &self.persisted.previous_output_txid,
        )
        .map_err(|error| error.to_string())?;

        Ok(OutPoint {
            txid,
            vout: self.persisted.previous_output_vout,
        })
    }

    /// Materialize this persisted record as an unsigned transaction input.
    #[inline(always)]
    pub fn to_txin(&self) -> Result<TxIn, String> {
        Ok(TxIn {
            previous_output: self.outpoint()?,
            script_sig: ScriptBuf::from_bytes(
                self.persisted.script_sig.clone(),
            ),
            sequence: Sequence(self.persisted.sequence),
            witness: Witness::from_slice(
                &self.persisted.witness,
            ),
        })
    }

    #[inline(always)]
    fn txid_mass(&self) -> u128 {
        hex::decode(&self.persisted.previous_output_txid)
            .unwrap_or_default()
            .iter()
            .fold(0u128, |mass, byte| {
                mass.saturating_add(u128::from(*byte))
            })
    }

    #[inline(always)]
    fn script_mass(&self) -> u128 {
        self.persisted
            .script_sig
            .iter()
            .chain(
                self.previous_output_script_pubkey.as_bytes(),
            )
            .fold(0u128, |mass, byte| {
                mass.saturating_add(u128::from(*byte))
            })
    }

    #[inline(always)]
    fn witness_mass(&self) -> u128 {
        self.persisted
            .witness
            .iter()
            .flatten()
            .fold(0u128, |mass, byte| {
                mass.saturating_add(u128::from(*byte))
            })
    }

    #[inline(always)]
    pub fn deep(
        &self,
        manifold: &QuantPerm,
        position: usize,
    ) -> Retain {
        let mut depth = Depth::new("qp/payload");

        depth.insert(
            "txid",
            position,
            manifold.retain(
                self.txid_mass(),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "vout",
            position.saturating_add(1),
            manifold.retain(
                u128::from(
                    self.persisted.previous_output_vout,
                ),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "value",
            position.saturating_add(2),
            manifold.retain(
                u128::from(self.persisted.value),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "script_sig",
            position.saturating_add(3),
            manifold.retain(
                self.script_mass(),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "sequence",
            position.saturating_add(4),
            manifold.retain(
                u128::from(self.persisted.sequence),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "witness",
            position.saturating_add(5),
            manifold.retain(
                self.witness_mass(),
                manifold.dimension(),
            ),
        );

        Direction::realize_depth(manifold, &depth)
    }

    #[inline(always)]
    fn payload_mass(&self) -> u128 {
        self.txid_mass()
            .saturating_add(u128::from(
                self.persisted.previous_output_vout,
            ))
            .saturating_add(u128::from(
                self.persisted.value,
            ))
            .saturating_add(
                u128::from(self.persisted.sequence),
            )
            .saturating_add(self.script_mass())
            .saturating_add(self.witness_mass())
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
