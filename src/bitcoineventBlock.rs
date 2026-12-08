use std::{convert::TryFrom, error::Error, io};

use bitcoin::{
    hashes::{sha256, Hash},
    psbt::Psbt,
    ScriptBuf, Txid,
};

use qtm_graph::graph::frame::Direction;
use quantom_value::{Heritage, QuantPerm};
use qp_hd::commands::{load_budget, load_outputs, load_psbt};
use qp_hd::protocolvalue::Qtm;

use crate::{
    bit_block,
    bitcoin_observation_pipeline::BitcoinObservationPipeline,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcoinHistoryEntry {
    pub tx_hash: Txid,
    pub height: i32,
}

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
        Self { pipeline, blockchain }
    }

    #[inline(always)]
    pub fn blockchain(&self) -> &Direction {
        &self.blockchain
    }

    #[inline(always)]
    pub fn blockchain_headers(&self) -> &Heritage {
        &self.blockchain.event.heritage
    }

    #[inline(always)]
    pub fn blockchain_state(&self) -> &QuantPerm {
        &self.blockchain.event.heritage.state
    }

    #[inline(always)]
    pub fn blockchain_coordinate(&self) -> [u8; 32] {
        Qtm::derive_coordinate(self.blockchain_state())
    }

    pub fn blockchain_public_key_hash(
        &self,
    ) -> Result<bitcoin::WPubkeyHash, Box<dyn Error + Send + Sync>> {
        bit_block::public_key_hash(self.blockchain_coordinate())
    }

    pub fn blockchain_script_pubkey(
        &self,
    ) -> Result<ScriptBuf, Box<dyn Error + Send + Sync>> {
        let public_key_hash = self.blockchain_public_key_hash()?;
        Ok(ScriptBuf::new_p2wpkh(&public_key_hash))
    }

    pub fn blockchain_scripthash(
        &self,
    ) -> Result<[u8; 32], Box<dyn Error + Send + Sync>> {
        let script = self.blockchain_script_pubkey()?;
        let mut hash = sha256::Hash::hash(script.as_bytes()).to_byte_array();
        hash.reverse();
        Ok(hash)
    }

    pub fn blockchain_scripthash_get_balance(
        &self,
        substrate: &str,
    ) -> io::Result<u128> {
        let activation = self.pipeline.activation();
        let network = self.pipeline.network();
        let budget = load_budget(substrate, activation, network)?;

        let script = self
            .blockchain_script_pubkey()
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Bitcoin script derivation failed: {error}"),
                )
            })?;

        let target_script = script.as_bytes();
        let mut balance = 0u128;

        for unit in 0..=budget.max_events {
            for output in load_outputs(
                substrate,
                activation,
                network,
                unit,
            )? {
                if output.script_pubkey.as_slice() != target_script {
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

    pub fn blockchain_scripthash_get_history(
        &self,
        substrate: &str,
    ) -> io::Result<Vec<BitcoinHistoryEntry>> {
        let activation = self.pipeline.activation();
        let network = self.pipeline.network();
        let budget = load_budget(substrate, activation, network)?;

        let height = i32::try_from(self.blockchain_state().activations())
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "QTM activation does not fit Electrum history height",
                )
            })?;

        let script = self
            .blockchain_script_pubkey()
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Bitcoin script derivation failed: {error}"),
                )
            })?;

        let target_script = script.as_bytes();
        let mut history = Vec::new();

        for unit in 0..=budget.max_events {
            let psbt_bytes = load_psbt(
                substrate,
                activation,
                network,
                unit,
            )?;

            let psbt = Psbt::deserialize(&psbt_bytes).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "failed to deserialize PSBT for submission {unit}: {error}"
                    ),
                )
            })?;

            let transaction = &psbt.unsigned_tx;

            let receives_script = transaction.output.iter().any(|output| {
                output.script_pubkey.as_bytes() == target_script
            });

            let spends_script = psbt.inputs.iter().enumerate().any(
                |(input_index, psbt_input)| {
                    let Some(tx_input) = transaction.input.get(input_index) else {
                        return false;
                    };

                    let spends_witness_output = psbt_input
                        .witness_utxo
                        .as_ref()
                        .map(|previous_output| {
                            previous_output.script_pubkey.as_bytes()
                                == target_script
                        })
                        .unwrap_or(false);

                    if spends_witness_output {
                        return true;
                    }

                    psbt_input
                        .non_witness_utxo
                        .as_ref()
                        .and_then(|previous_tx| {
                            previous_tx.output.get(
                                tx_input.previous_output.vout as usize,
                            )
                        })
                        .map(|previous_output| {
                            previous_output.script_pubkey.as_bytes()
                                == target_script
                        })
                        .unwrap_or(false)
                },
            );

            if receives_script || spends_script {
                history.push(BitcoinHistoryEntry {
                    tx_hash: transaction.compute_txid(),
                    height,
                });
            }
        }

        Ok(history)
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
