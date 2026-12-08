use std::{
    error::Error,
    io,
};

use bitcoin::{
    hashes::{sha256, Hash},
    ScriptBuf,
};

use qtm_graph::graph::frame::Direction;

use quantom_value::{
    Heritage,
    QuantPerm,
};

use qp_hd::{
    commands::{load_budget, load_outputs},
    protocolvalue::Qtm,
};

use crate::{
    bit_block,
    bitcoin_observation_pipeline::BitcoinObservationPipeline,
};

pub struct BitcoinEventBlock {
    pub pipeline: BitcoinObservationPipeline,
    pub blockchain: Direction,
}

impl BitcoinEventBlock {
    #[inline(always)]
    pub fn new(
        pipeline: BitcoinObservationPipeline,
        blockchain: Direction,
    ) -> Self {
        Self {
            pipeline,
            blockchain,
        }
    }

    /// Returns the QTM blockchain direction.
    #[inline(always)]
    pub fn blockchain(&self) -> &Direction {
        &self.blockchain
    }

    /// Returns the QTM Heritage.
    #[inline(always)]
    pub fn blockchain_headers(&self) -> &Heritage {
        &self.blockchain.event.heritage
    }

    /// Returns the authoritative QTM QuantPerm state.
    #[inline(always)]
    pub fn blockchain_state(&self) -> &QuantPerm {
        &self.blockchain.event.heritage.state
    }

    /// Derives the QTM coordinate from the blockchain state.
    #[inline(always)]
    pub fn blockchain_coordinate(&self) -> [u8; 32] {
        Qtm::derive_coordinate(self.blockchain_state())
    }

    /// Derives the Bitcoin HASH160 public-key hash.
    ///
    /// The QTM coordinate is used as private-key material.
    pub fn blockchain_public_key_hash(
        &self,
    ) -> Result<
        bitcoin::WPubkeyHash,
        Box<dyn Error + Send + Sync>,
    > {
        bit_block::public_key_hash(
            self.blockchain_coordinate(),
        )
    }

    /// Constructs the native SegWit P2WPKH locking script.
    pub fn blockchain_script_pubkey(
        &self,
    ) -> Result<
        ScriptBuf,
        Box<dyn Error + Send + Sync>,
    > {
        let public_key_hash =
            self.blockchain_public_key_hash()?;

        Ok(ScriptBuf::new_p2wpkh(&public_key_hash))
    }

    /// Derives the Electrum script hash from the Bitcoin scriptPubKey.
    ///
    /// Electrum uses reversed SHA-256(scriptPubKey).
    pub fn blockchain_scripthash(
        &self,
    ) -> Result<[u8; 32], Box<dyn Error + Send + Sync>> {
        let script_pubkey =
            self.blockchain_script_pubkey()?;

        let mut hash =
            sha256::Hash::hash(script_pubkey.as_bytes())
                .to_byte_array();

        hash.reverse();

        Ok(hash)
    }

    /// Retrieves the budget-indexed balance for this Bitcoin script.
    ///
    /// Loads every inclusive budget unit:
    ///
    ///     0..=budget.max_events
    ///
    /// Submission zero is a persisted output unit and is included.
    ///
    /// Only outputs whose scriptPubKey matches this blockchain's
    /// derived Bitcoin script contribute to the balance.
    pub fn blockchain_scripthash_get_balance(
        &self,
        substrate: &str,
    ) -> io::Result<u128> {
        let activation = self.pipeline.activation();
        let network = self.pipeline.network();

        // Load the authoritative QTM event budget.
        let budget = load_budget(
            substrate,
            activation,
            network,
        )?;

        // Derive the Bitcoin locking script for this QTM state.
        let script_pubkey = self
            .blockchain_script_pubkey()
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Bitcoin script derivation failed: {}",
                        error,
                    ),
                )
            })?;

        let target_script = script_pubkey.as_bytes();

        let mut balance = 0u128;

        // Load every unit, including submission zero.
        for unit in 0..=budget.max_events {
            let outputs = load_outputs(
                substrate,
                activation,
                network,
                unit,
            )?;

            // Sum matching persisted output values.
            for output in outputs {
                if output.script_pubkey.as_slice()
                    != target_script
                {
                    continue;
                }

                balance = balance
                    .checked_add(u128::from(output.value))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Bitcoin script balance overflow",
                        )
                    })?;
            }
        }

        Ok(balance)
    }

    #[inline(always)]
    pub fn pipeline(&self) -> &BitcoinObservationPipeline {
        &self.pipeline
    }

    #[inline(always)]
    pub fn pipeline_mut(
        &mut self,
    ) -> &mut BitcoinObservationPipeline {
        &mut self.pipeline
    }
}
