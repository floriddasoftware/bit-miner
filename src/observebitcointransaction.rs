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

    /// Construct a transaction using the receipt-owned Heritage.
    ///
    /// The collector supplies the already-assigned consolidation output.
    /// This function never assigns or replaces its destination script.
    #[inline(always)]
    pub fn new_transaction(
        event_receipt: EventReceipt,
        inputs: Vec<BitcoinInput>,
        outputs: Vec<BitcoinOutput>,
        source: BitcoinObservationSource,
        submission: usize,
    ) -> ObservationResult<(Self, BitcoinPayload, EventReceipt)> {
        Self::new_transact(
            event_receipt,
            inputs,
            outputs,
            source,
            submission,
        )
    }

    /// Construct, sign, and validate a Bitcoin consolidation transaction.
    ///
    /// Ownership sequence:
    /// 1. Move the receipt's Heritage into Direction.
    /// 2. Consume the collector-assigned destination output unchanged.
    /// 3. Construct the unsigned transaction.
    /// 4. Recover the same Heritage into the signing receipt.
    /// 5. Sign every input against its actual previous-output script.
    /// 6. Install and validate every signature witness.
    ///
    /// No Heritage or Direction is cloned.
    #[inline]
    pub fn new_transact(
        event_receipt: EventReceipt,
        inputs: Vec<BitcoinInput>,
        outputs: Vec<BitcoinOutput>,
        source: BitcoinObservationSource,
        submission: usize,
    ) -> ObservationResult<(Self, BitcoinPayload, EventReceipt)> {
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
        // 0. Validate the collector's assigned consolidation output.
        // ---------------------------------------------------------

        if outputs.len() != 1 {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "Consolidation requires exactly one assigned destination output; received {}",
                        outputs.len(),
                    ),
                )
                .into(),
            );
        }

        let destination = outputs.first().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Consolidation destination output is missing",
            )
        })?;

        if destination.vout != 0 {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "Single consolidation output must use vout 0; received {}",
                        destination.vout,
                    ),
                )
                .into(),
            );
        }

        if destination.value == 0 {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Consolidation destination value must be greater than zero",
                )
                .into(),
            );
        }

        if destination.script_pubkey.is_empty() {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Collector supplied an unassigned destination scriptPubKey",
                )
                .into(),
            );
        }

        // ---------------------------------------------------------
        // 1. Transfer the receipt's authentic Heritage into Direction.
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

        let direction =
            Direction::from_heritage(heritage, Scale::Global);

        // The collector has already assigned the output.
        // No output assignment occurs after this point.
        let mut payload = BitcoinPayload::new(
            inputs,
            outputs,
        );

        let heritage = direction.heritage();
        let transition_delta = heritage.transition.delta;

        // ---------------------------------------------------------
        // 2. Calculate payload replay mass.
        // ---------------------------------------------------------

        let replay_mass = u64::try_from(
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

        // ---------------------------------------------------------
        // 3. Construct unsigned transaction inputs.
        // ---------------------------------------------------------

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

        // ---------------------------------------------------------
        // 4. Consume the collector's exact output values and scripts.
        // ---------------------------------------------------------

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

        // Reproduce the collector's existing replay-fee accounting.
        // The collector computes this per selected input.
        let expected_fee = payload
            .inputs
            .iter()
            .try_fold(0u64, |total, input| {
                total.checked_add(
                    BitcoinPayload::replay_sat(input.value),
                )
            })
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Aggregate replay fee overflow",
                )
            })?;

        if actual_fee != expected_fee {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "Consolidation fee mismatch: expected={} sat actual={} sat",
                        expected_fee,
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

        let unsigned_txid = transaction.compute_txid();

        eprintln!(
            "[bitcoin-unsigned] txid={} inputs={} outputs={} input_value_sat={} output_value_sat={} fee_sat={} destination_script={}",
            unsigned_txid,
            transaction.input.len(),
            transaction.output.len(),
            input_value,
            output_value,
            actual_fee,
            hex::encode(
                transaction.output[0].script_pubkey.as_bytes()
            ),
        );

        // ---------------------------------------------------------
        // 5. Recover the same Heritage into the signing receipt.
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
        // 6. Sign every input against its actual previous output.
        // ---------------------------------------------------------

        for (index, input) in payload.inputs.iter_mut().enumerate() {
            let previous_output_value = input.value;

            // This is the original locking script of the UTXO being
            // spent, not the newly assigned consolidation destination.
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

            transaction_input.script_sig =
                input.script_sig.clone();

            transaction_input.witness =
                input.witness.clone();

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
        // 7. Validate the completed signed transaction.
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

        if transaction.output.len() != 1 {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Consolidation transaction must contain exactly one output",
                )
                .into(),
            );
        }

        // Verify that the transaction retained the exact collector-
        // assigned destination output.
        let assigned_output = &payload.outputs[0];
        let materialized_output = &transaction.output[0];

        if materialized_output.value.to_sat() != assigned_output.value
            || materialized_output.script_pubkey
                != assigned_output.script_pubkey
        {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Materialized destination differs from collector-assigned output",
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
                || witness_items[1]
                    != payload_input.public_key.to_bytes()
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

        // Witness installation must not alter the non-witness txid.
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
        // 8. Recompute final transaction value accounting.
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

        if final_fee != actual_fee || final_fee != expected_fee {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "Final signed transaction fee mismatch: expected={} actual={}",
                        expected_fee,
                        final_fee,
                    ),
                )
                .into(),
            );
        }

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
            "[bitcoin-signed-validated] txid={} inputs={} outputs={} input_value_sat={} output_value_sat={} fee_sat={} replay_mass={} initial_replay_mass={} submission={}",
            signed_txid,
            transaction.input.len(),
            transaction.output.len(),
            input_value,
            final_output_value,
            final_fee,
            final_replay_mass,
            replay_mass,
            submission,
        );

        // ---------------------------------------------------------
        // 9. Return the validated transaction and signing receipt.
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

        Ok((
            observed,
            payload,
            signing_receipt,
        ))
    }
}
