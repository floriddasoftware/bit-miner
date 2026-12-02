use std::{
    collections::HashSet,
    error::Error,
    io::{Error as IoError, ErrorKind},
};

use bitcoin::{
    psbt::Psbt,
    Amount,
    TxOut,
    Txid,
};

use qtm_graph::graph::{
    frame::Direction,
    scale::Scale,
};

use quantom_value::QuantPerm;

use crate::{
    broadcast::FinalizedSettlement,
    observebitcointransaction::ObservedBitcoinTransaction,
    observestream::BitcoinObservationSource,
    qpoutputsbitcoininput::BitcoinInput,
};

pub type BitcoinPsbtResult<T> =
    Result<T, Box<dyn Error + Send + Sync>>;

pub struct BitcoinPsbt {
    pub psbt: Psbt,
    pub unsigned_txid: Txid,
}

impl BitcoinPsbt {
    /// Build a PSBT by materializing a new transaction from collected
    /// Bitcoin UTXO inputs.
    ///
    /// Resolution and materialization flow:
    ///
    /// 1. Require the finalized settlement receipt.
    ///
    /// 2. Move the authentic Heritage from:
    ///       finalized.receipt.event.heritage
    ///
    /// 3. Construct Direction internally using Scale::Global.
    ///
    /// 4. Obtain the QuantPerm manifold from the Direction heritage.
    ///
    /// 5. Delegate transaction and payload construction to:
    ///       ObservedBitcoinTransaction::new_transaction()
    ///
    /// 6. The UTXO collector supplies the BitcoinInputs. Each input
    ///    carries its previous outpoint, value and previous-output
    ///    locking script.
    ///
    /// 7. Validate that every materialized transaction input matches
    ///    its corresponding payload input.
    ///
    /// 8. Construct each previous TxOut from the collected payload
    ///    input and install it as witness_utxo.
    ///
    /// 9. Reject duplicate outpoints, mismatched outpoints, missing
    ///    inputs and inconsistent input counts.
    ///
    /// The newly materialized transaction outputs are new outputs.
    /// They are not used as previous outputs for that same transaction.
    ///
    /// No persisted WirePacket reload or parent-packet resolver is
    /// required. Previous-output data comes from the UTXO collector.
    ///
    /// `finalized` is consumed because Direction::from_heritage()
    /// takes ownership of Heritage. No Heritage clone is required.
    #[inline]
    pub fn from_settlement(
        finalized: FinalizedSettlement,
        inputs: Vec<BitcoinInput>,
        source: BitcoinObservationSource,
        submission: usize,
    ) -> BitcoinPsbtResult<Self> {
        // Consume the receipt so its authentic Heritage can be moved
        // into the Direction without cloning.
        let receipt = finalized.receipt.ok_or_else(|| {
            IoError::new(
                ErrorKind::InvalidData,
                "cannot build PSBT: finalized settlement has no receipt",
            )
        })?;

        // Construct the global-scale direction internally.
        let direction = Direction::from_heritage(
            receipt.event.heritage,
            Scale::Global,
        );

        // The manifold is the post-transition state carried by the
        // authentic finalized settlement heritage.
        let manifold: &QuantPerm =
            &direction.heritage().state;

        // Delegate transaction and payload materialization.
        let (observed, payload) =
            ObservedBitcoinTransaction::new_transaction(
                manifold,
                inputs,
                source,
                &direction,
                submission,
            )?;

        let transaction = &observed.transaction;

        // Every materialized transaction input must have a matching
        // collector-provided payload input.
        if transaction.input.len() != payload.inputs.len() {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                format!(
                    "transaction input count mismatch: transaction={} payload={}",
                    transaction.input.len(),
                    payload.inputs.len(),
                ),
            )
            .into());
        }

        let mut seen =
            HashSet::with_capacity(transaction.input.len());

        let mut resolved_prevouts =
            Vec::with_capacity(transaction.input.len());

        for (
            input_index,
            (transaction_input, payload_input),
        ) in transaction
            .input
            .iter()
            .zip(&payload.inputs)
            .enumerate()
        {
            let outpoint = transaction_input.previous_output;

            // Match exclusively on the actual previous outpoint.
            // Transaction input position is not a parent vout.
            if payload_input.previous_output != outpoint {
                return Err(IoError::new(
                    ErrorKind::InvalidData,
                    format!(
                        "previous outpoint mismatch: input_index={} transaction={} payload={}",
                        input_index,
                        outpoint,
                        payload_input.previous_output,
                    ),
                )
                .into());
            }

            // A transaction cannot spend the same outpoint twice.
            if !seen.insert(outpoint) {
                return Err(IoError::new(
                    ErrorKind::InvalidData,
                    format!(
                        "duplicate transaction input outpoint: {}",
                        outpoint,
                    ),
                )
                .into());
            }

            // Reconstruct the actual previous output from the
            // UTXO collector's payload data.
            let previous_output = TxOut {
                value: Amount::from_sat(payload_input.value),
                script_pubkey: payload_input
                    .previous_output_script_pubkey
                    .clone(),
            };

            resolved_prevouts.push(previous_output);
        }

        let unsigned_txid = transaction.compute_txid();

        // Construct the unsigned PSBT from the materialized transaction.
        let mut psbt =
            Psbt::from_unsigned_tx(transaction.clone())?;

        if psbt.inputs.len() != resolved_prevouts.len() {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                format!(
                    "PSBT input count mismatch: transaction={} PSBT={} resolved={}",
                    transaction.input.len(),
                    psbt.inputs.len(),
                    resolved_prevouts.len(),
                ),
            )
            .into());
        }

        // Install the collector-provided previous outputs as witness_utxo.
        for (psbt_input, previous_output) in psbt
            .inputs
            .iter_mut()
            .zip(resolved_prevouts.into_iter())
        {
            psbt_input.witness_utxo = Some(previous_output);
        }

        Ok(Self {
            psbt,
            unsigned_txid,
        })
    }

    #[inline(always)]
    pub fn unsigned_txid(&self) -> Txid {
        self.unsigned_txid
    }
}