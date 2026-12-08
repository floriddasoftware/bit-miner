use std::error::Error;

use bitcoin::{
    hashes::{sha256, Hash},
    ScriptBuf,
};

use qtm_graph::graph::frame::Direction;

use quantom_value::{
    Heritage,
    QuantPerm,
};

use qp_hd::protocolvalue::Qtm;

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
    /// The QTM coordinate is used as the private-key material here.
    pub fn blockchain_public_key_hash(
        &self,
    ) -> Result<bitcoin::WPubkeyHash, Box<dyn Error + Send + Sync>> {
        bit_block::public_key_hash(
            self.blockchain_coordinate(),
        )
    }

    /// Constructs the native SegWit P2WPKH locking script.
    pub fn blockchain_script_pubkey(
        &self,
    ) -> Result<ScriptBuf, Box<dyn Error + Send + Sync>> {
        let public_key_hash = self.blockchain_public_key_hash()?;

        Ok(ScriptBuf::new_p2wpkh(&public_key_hash))
    }

    /// Derives the Electrum script hash from the Bitcoin scriptPubKey.
    ///
    /// Electrum uses reversed SHA-256(scriptPubKey).
    pub fn blockchain_scripthash(
        &self,
    ) -> Result<[u8; 32], Box<dyn Error + Send + Sync>> {
        let script_pubkey = self.blockchain_script_pubkey()?;

        let mut hash =
            sha256::Hash::hash(script_pubkey.as_bytes())
                .to_byte_array();

        hash.reverse();

        Ok(hash)
    }

    #[inline(always)]
    pub fn pipeline(&self) -> &BitcoinObservationPipeline {
        &self.pipeline
    }

    #[inline(always)]
    pub fn pipeline_mut(&mut self) -> &mut BitcoinObservationPipeline {
        &mut self.pipeline
    }
}