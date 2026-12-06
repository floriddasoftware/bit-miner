
use bitcoin::{
    Amount,
    ScriptBuf,
    TxIn,
    Txid,
};

use qp_hd::qp44::QP44Event;
use qtm_graph::graph::{
    frame::Direction,
    scale::Scale,
};

use crate::{
    bitcoinoutputqpinput::BitcoinOutput,
    bitcoinpayload::BitcoinPayload,
    broadcast::FinalizedSettlement,
    observestream::{
        BitcoinObservation,
        BitcoinObservationSource,
    },
    qpeventreceipt::EventReceipt,
    qpoutputsbitcoininput::BitcoinInput,
};

type ObservationResult<T> =
    Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Clone, Debug)]
pub struct ObservedBitcoinTransaction {
    pub observation: Option<BitcoinObservation>,
    pub source: BitcoinObservationSource,
    pub txid: Txid,
    pub transaction: bitcoin::Transaction,
    pub coinbase: bool,
    pub fee: Option<u64>,
    pub weight: Option<u64>,
    pub depends: Option<Vec<usize>>,
    pub template_index: Option<usize>,
    pub transition_delta: Option<u128>,
}

impl ObservedBitcoinTransaction {
    #[inline(always)]
    pub fn is_coinbase(
        transaction: &bitcoin::Transaction,
    ) -> bool {
        transaction.input.len() == 1
            && transaction.input[0].previous_output.is_null()
    }

    #[inline(always)]
    pub fn coinbase(&self) -> bool {
        self.coinbase
    }

    #[inline(always)]
    pub fn from_observedtransaction(
        transaction: bitcoin::Transaction,
        source: BitcoinObservationSource,
    ) -> Self {
        let txid = transaction.compute_txid();
        let coinbase = Self::is_coinbase(&transaction);

        Self {
            observation: None,
            source,
            txid,
            transaction,
            coinbase,
            fee: None,
            weight: None,
            depends: None,
            template_index: None,
            transition_delta: None,
        }
    }

    #[inline(always)]
    pub fn from_settlementtransaction(
        transaction: bitcoin::Transaction,
        finalizedsettlement: &FinalizedSettlement,
    ) -> ObservationResult<Self> {
        let receipt = finalizedsettlement
            .receipt
            .as_ref()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Finalized settlement has no event receipt",
                )
            })?;

        let source = finalizedsettlement
            .source
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Finalized settlement has no observation source",
                )
            })?;

        let payload = finalizedsettlement
            .payload
            .as_ref()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Finalized settlement has no Bitcoin payload",
                )
            })?;

        let submission = finalizedsettlement
            .submission
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Finalized settlement has no submission index",
                )
            })?;

        // Compare the complete transaction, including witness data.
        // Comparing txids alone would not detect a different witness.
        let supplied_bytes =
            bitcoin::consensus::encode::serialize(&transaction);

        let finalized_bytes =
            bitcoin::consensus::encode::serialize(
                &finalizedsettlement.transaction,
            );

        if supplied_bytes != finalized_bytes {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Transaction does not exactly match finalized settlement",
                )
                .into(),
            );
        }

        let txid = transaction.compute_txid();
        let coinbase = Self::is_coinbase(&transaction);

        let heritage = &receipt.event.heritage;
        let transition_delta = heritage.transition.delta;

        let weight = u64::try_from(
            payload.replay_mass(&heritage.state),
        )
        .map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Payload replay mass exceeds supported range: {error}"
                ),
            )
        })?;

        let fee = u64::try_from(
            payload.fee_mass(
                &heritage.state,
                transition_delta,
            ),
        )
        .map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Retained fee quantity exceeds supported range: {error}"
                ),
            )
        })?;

        Ok(Self {
            observation: None,
            source,
            txid,
            transaction,
            coinbase,
            fee: Some(fee),
            weight: Some(weight),
            depends: None,
            template_index: Some(submission),
            transition_delta: Some(transition_delta),
        })
    }

    /// Construct a transaction using the Heritage owned by the receipt.
    ///
    /// Direction is constructed internally. The caller does not need
    /// to create or pass a second owner of the same Heritage.
    ///
    /// EventReceipt is consumed because Direction::from_heritage()
    /// requires ownership of Heritage, which is deliberately non-Clone.
    #[inline(always)]
    pub fn new_transaction(
        event_receipt: EventReceipt,
        inputs: Vec<BitcoinInput>,
        source: BitcoinObservationSource,
        submission: usize,
    ) -> ObservationResult<(Self, BitcoinPayload)> {
        Self::new_transact(
            event_receipt,
            inputs,
            source,
            submission,
        )
    }

    /// Construct, sign, and validate a Bitcoin transaction.
    ///
    /// Sequence:
    /// 1. Consume EventReceipt and construct Direction from its Heritage.
    /// 2. Construct outputs using that Direction's state.
    /// 3. Build the exact unsigned transaction and payload.
    /// 4. Return Heritage from Direction into the signing receipt.
    /// 5. Sign each input against its actual previous-output value
    ///    and script using the reconstructed EventReceipt.
    /// 6. Install each resulting signature witness.
    /// 7. Validate the signed transaction and fee accounting.
    ///
    /// No transaction is returned until every input has been signed
    /// and the resulting transaction has passed validation.
    #[inline]
    pub fn new_transact(
        event_receipt: EventReceipt,
        inputs: Vec<BitcoinInput>,
        source: BitcoinObservationSource,
        submission: usize,
    ) -> ObservationResult<(Self, BitcoinPayload)> {
        if inputs.is_empty() {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Cannot materialize a Bitcoin transaction without inputs",
                )
                .into(),
            );
        }

        // ---------------------------------------------------------
        // 0. Transfer the receipt's authentic Heritage into Direction.
        // ---------------------------------------------------------

        let EventReceipt {
            event,
            state,
            locked,
            script_pubkey,
        } = event_receipt;

        let QP44Event {
            heritage,
            qtm,
            depth,
        } = event;

        let coordinate = qtm.coordinate;

        // Direction is the sole owner of Heritage during materialization.
        let direction =
            Direction::from_heritage(heritage, Scale::Global);

        let manifold = &direction.heritage().state;
        let transition_delta = direction.heritage().transition.delta;

        // ---------------------------------------------------------
        // 1. Construct outputs.
        // ---------------------------------------------------------

        let mut outputs = Vec::with_capacity(inputs.len());
        let mut total_fee = 0u64;

        for (position, input) in inputs.iter().enumerate() {
            let vout = u32::try_from(position).map_err(|error| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "Output position exceeds supported vout range: {error}"
                    ),
                )
            })?;

            let fee = BitcoinPayload::replay_sat(input.value);

            let output_value =
                input.value.checked_sub(fee).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "Input {} value ({} sat) is less than replay fee ({} sat)",
                            position,
                            input.value,
                            fee,
                        ),
                    )
                })?;

            total_fee =
                total_fee.checked_add(fee).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "Total replay fee overflow",
                    )
                })?;

            let (mut output, _) = BitcoinOutput::new(
                manifold,
                vout,
                output_value,
                ScriptBuf::new(),
            );

            let retained = output.assign(
                manifold,
                coordinate,
            )?;

            eprintln!(
                "[bitcoin-output-assigned] input={} vout={} input_value_sat={} fee_sat={} output_value_sat={} retained_mass={} script_bytes={}",
                position,
                output.vout,
                input.value,
                fee,
                output.value,
                retained.mass,
                output.script_pubkey.len(),
            );

            outputs.push(output);
        }

        // ---------------------------------------------------------
        // 2. Build payload and exact unsigned transaction.
        // ---------------------------------------------------------

        let mut payload = BitcoinPayload::new(
            inputs,
            outputs,
        );

        let replay_mass = u64::try_from(
            payload.replay_mass(&direction.heritage().state),
        )
        .map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Payload replay mass exceeds supported range: {error}"
                ),
            )
        })?;

        let transaction_inputs = payload
            .inputs
            .iter()
            .map(|input| TxIn {
                previous_output: input.previous_output,
                script_sig: ScriptBuf::new(),
                sequence: input.sequence,
                witness: bitcoin::Witness::new(),
            })
            .collect::<Vec<_>>();

        let transaction_outputs = payload
            .outputs
            .iter()
            .map(|output| bitcoin::TxOut {
                value: Amount::from_sat(output.value),
                script_pubkey: output.script_pubkey.clone(),
            })
            .collect::<Vec<_>>();

        let input_value = payload
            .inputs
            .iter()
            .try_fold(0u64, |total, input| {
                total.checked_add(input.value)
            })
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Materialized input value overflow",
                )
            })?;

        let output_value = transaction_outputs
            .iter()
            .try_fold(0u64, |total, output| {
                total.checked_add(output.value.to_sat())
            })
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Materialized output value overflow",
                )
            })?;

        let actual_fee =
            input_value.checked_sub(output_value).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Materialized outputs exceed input value",
                )
            })?;

        if actual_fee != total_fee {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "Materialized fee mismatch: expected={} sat actual={} sat",
                        total_fee,
                        actual_fee,
                    ),
                )
                .into(),
            );
        }

        let mut transaction = bitcoin::Transaction {
            version: bitcoin::transaction::Version(1),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: transaction_inputs,
            output: transaction_outputs,
        };

        // Retain the unsigned txid. Witness installation must not
        // change the txid because witness data is excluded from txid.
        let unsigned_txid = transaction.compute_txid();

        eprintln!(
            "[bitcoin-unsigned] txid={} inputs={} outputs={} input_value_sat={} output_value_sat={} fee_sat={}",
            unsigned_txid,
            transaction.input.len(),
            transaction.output.len(),
            input_value,
            output_value,
            actual_fee,
        );

        // ---------------------------------------------------------
        // 3. Return the same Heritage from Direction to the receipt.
        //
        // Direction has completed its materialization role. Its
        // authentic Heritage is transferred, not cloned or recreated.
        // ---------------------------------------------------------

        let signing_receipt = EventReceipt {
            event: QP44Event {
                heritage: direction.into_heritage(),
                qtm,
                depth,
            },
            state,
            locked,
            script_pubkey,
        };

        // ---------------------------------------------------------
        // 4. Sign every input using the reconstructed EventReceipt.
        // ---------------------------------------------------------

        for (index, input) in payload.inputs.iter_mut().enumerate() {
            let previous_output_value = input.value;

            // Preserve the actual locking script from the observed
            // previous transaction output.
            let previous_output_script =
                input.previous_output_scriptpubkey.clone();

            input
                .sign_with_event(
                    &signing_receipt,
                    &transaction,
                    index,
                    previous_output_value,
                    &previous_output_script,
                )
                .map_err(|error| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "Bitcoin input {} signing failed: {}",
                            index,
                            error,
                        ),
                    )
                })?;

            // -----------------------------------------------------
            // 5. Install the signature witness into the transaction.
            // -----------------------------------------------------

            let transaction_input =
                transaction.input.get_mut(index).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "Signed input {} is missing from transaction",
                            index,
                        ),
                    )
                })?;

            transaction_input.script_sig = input.script_sig.clone();
            transaction_input.witness = input.witness.clone();

            eprintln!(
                "[bitcoin-input-signed] index={} outpoint={} value_sat={} witness_items={} witness_bytes={}",
                index,
                input.previous_output,
                input.value,
                input.witness.len(),
                input.witness.size(),
            );
        }

        // ---------------------------------------------------------
        // 6. Validate the completed signed transaction.
        // ---------------------------------------------------------

        if transaction.input.len() != payload.inputs.len() {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Signed transaction input count does not match payload",
                )
                .into(),
            );
        }

        for (index, (transaction_input, payload_input)) in transaction
            .input
            .iter()
            .zip(payload.inputs.iter())
            .enumerate()
        {
            if transaction_input.previous_output
                != payload_input.previous_output
            {
                return Err(
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "Signed transaction outpoint mismatch at input {}",
                            index,
                        ),
                    )
                    .into(),
                );
            }

            if transaction_input.script_sig != payload_input.script_sig
                || transaction_input.witness != payload_input.witness
            {
                return Err(
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "Signed transaction unlocking data mismatch at input {}",
                            index,
                        ),
                    )
                    .into(),
                );
            }

            let witness_items: Vec<&[u8]> =
                transaction_input.witness.iter().collect();

            if witness_items.len() != 2
                || witness_items[0].len() < 2
                || witness_items[1] != payload_input.public_key.to_bytes()
            {
                return Err(
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "Input {} does not contain a complete P2WPKH signature witness",
                            index,
                        ),
                    )
                    .into(),
                );
            }

            if !transaction_input.script_sig.is_empty() {
                return Err(
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "Native SegWit input {} must have an empty scriptSig",
                            index,
                        ),
                    )
                    .into(),
                );
            }
        }

        // Witness data must not alter the non-witness transaction ID.
        let signed_txid = transaction.compute_txid();

        if signed_txid != unsigned_txid {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Transaction txid changed after witness installation",
                )
                .into(),
            );
        }

        // ---------------------------------------------------------
        // 7. Recompute value accounting from the final transaction.
        // ---------------------------------------------------------

        let final_output_value = transaction
            .output
            .iter()
            .try_fold(0u64, |total, output| {
                total.checked_add(output.value.to_sat())
            })
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Final transaction output value overflow",
                )
            })?;

        let final_fee =
            input_value.checked_sub(final_output_value).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Final transaction outputs exceed input value",
                )
            })?;

        if final_fee != actual_fee || final_fee != total_fee {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "Final signed transaction fee mismatch: expected={} actual={}",
                        total_fee,
                        final_fee,
                    ),
                )
                .into(),
            );
        }

        // Refresh payload mass after signature witnesses have been installed.
        let final_replay_mass = u64::try_from(
            payload.replay_mass(
                &signing_receipt.event.heritage.state,
            ),
        )
        .map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Final signed payload replay mass exceeds supported range: {error}"
                ),
            )
        })?;

        eprintln!(
            "[bitcoin-signed-validated] txid={} inputs={} outputs={} input_value_sat={} output_value_sat={} fee_sat={} replay_mass={} submission={}",
            signed_txid,
            transaction.input.len(),
            transaction.output.len(),
            input_value,
            final_output_value,
            final_fee,
            final_replay_mass,
            submission,
        );

        // ---------------------------------------------------------
        // 8. Return only the validated signed transaction.
        // ---------------------------------------------------------

        let observed = Self {
            observation: None,
            source,
            txid: signed_txid,
            coinbase: Self::is_coinbase(&transaction),
            transaction,
            fee: Some(final_fee),
            weight: Some(final_replay_mass),
            depends: None,
            template_index: Some(submission),
            transition_delta: Some(transition_delta),
        };

        eprintln!(
            "[bitcoin-materialized-complete] txid={} coinbase={} inputs={} outputs={} fee_sat={} submission={}",
            observed.txid,
            observed.coinbase,
            observed.transaction.input.len(),
            observed.transaction.output.len(),
            final_fee,
            submission,
        );

        Ok((observed, payload))
    }
}
