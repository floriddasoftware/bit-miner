use bitcoin::{
    Amount,
    OutPoint,
    ScriptBuf,
    Sequence,
    TxIn,
    Txid,
    Witness,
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
            && transaction.input[0]
                .previous_output
                .is_null()
    }

    #[inline(always)]
    pub fn coinbase(&self) -> bool {
        self.coinbase
    }

    /// Wrap an externally observed Bitcoin transaction.
    ///
    /// This is an observation-only operation.
    ///
    /// It does not:
    /// - Sign transaction inputs.
    /// - Sign transaction outputs.
    /// - Assign new destination scripts.
    /// - Modify transaction values.
    ///
    /// The transaction is preserved exactly as received.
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

    /// Wrap and validate a finalized miner-created transaction.
    ///
    /// The finalized transaction must exactly match the transaction
    /// contained in FinalizedSettlement, including witness data.
    ///
    /// Signing must already have been completed by the pipeline.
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

    /// Construct a transaction from the authentic event receipt.
    ///
    /// This function materializes the transaction only.
    ///
    /// Input authorization is deliberately delegated to
    /// BitcoinObservationPipeline.
    ///
    /// Output materialization:
    ///     Amount + scriptPubKey
    ///
    /// Input materialization:
    ///     OutPoint + empty scriptSig + empty Witness
    ///
    /// The collector owns destination output assignment.
    /// This function never replaces its assigned scriptPubKey.
    #[inline(always)]
    pub fn new_transaction(
        event_receipt: EventReceipt,
        inputs: Vec<BitcoinInput>,
        outputs: Vec<BitcoinOutput>,
        source: BitcoinObservationSource,
        submission: usize,
    ) -> ObservationResult<(
        Self,
        BitcoinPayload,
        EventReceipt,
    )> {
        Self::new_transact(
            event_receipt,
            inputs,
            outputs,
            source,
            submission,
        )
    }

    /// Materialize an unsigned Bitcoin consolidation transaction.
    ///
    /// Ownership sequence:
    ///
    /// 1. Move the authentic Heritage into Direction.
    /// 2. Preserve the collector-assigned destination output.
    /// 3. Construct transaction inputs with empty unlocking data.
    /// 4. Construct transaction outputs using their assigned values
    ///    and scriptPubKeys.
    /// 5. Validate transaction value accounting.
    /// 6. Recover the original Heritage into EventReceipt.
    /// 7. Return the materialized transaction and payload.
    ///
    /// IMPORTANT:
    ///
    /// This function does not sign BitcoinInput.
    /// This function does not sign BitcoinOutput.
    ///
    /// The pipeline performs input authorization before settlement.
    ///
    /// No Heritage or Direction is cloned.
    #[inline]
    pub fn new_transact(
        event_receipt: EventReceipt,
        inputs: Vec<BitcoinInput>,
        outputs: Vec<BitcoinOutput>,
        source: BitcoinObservationSource,
        submission: usize,
    ) -> ObservationResult<(
        Self,
        BitcoinPayload,
        EventReceipt,
    )> {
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
        // 1. Validate the collector-assigned destination.
        // ---------------------------------------------------------

        if outputs.len() != 1 {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "Consolidation requires exactly one destination output; received {}",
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
                    "Destination output value must be greater than zero",
                )
                .into(),
            );
        }

        if destination.script_pubkey.is_empty() {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Destination scriptPubKey is unassigned",
                )
                .into(),
            );
        }

        // ---------------------------------------------------------
        // 2. Transfer authentic Heritage into Direction.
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

        let heritage = direction.heritage();

        let transition_delta = heritage.transition.delta;

        // The collector's outputs are preserved unchanged.
        let payload = BitcoinPayload::new(
            inputs,
            outputs,
        );

        // ---------------------------------------------------------
        // 3. Calculate replay mass.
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
        // 4. Materialize transaction inputs.
        // ---------------------------------------------------------

        // These are spending inputs.
        //
        // They reference existing UTXOs, but have not yet been
        // authorized by the pipeline.
        //
        // No private-key operation occurs here.

        let transaction_inputs = payload
            .inputs
            .iter()
            .map(|input| TxIn {
                previous_output: input.previous_output,
                script_sig: ScriptBuf::new(),
                sequence: input.sequence,
                witness: Witness::new(),
            })
            .collect::<Vec<_>>();

        // ---------------------------------------------------------
        // 5. Materialize transaction outputs.
        // ---------------------------------------------------------

        // An output is simply:
        //
        //     Amount::from_sat(value)
        //     script_pubkey
        //
        // It does not need a signing operation.
        //
        // The collector has already assigned its destination.

        let transaction_outputs = payload
            .outputs
            .iter()
            .map(|output| bitcoin::TxOut {
                value: Amount::from_sat(output.value),
                script_pubkey: output.script_pubkey.clone(),
            })
            .collect::<Vec<_>>();

        // ---------------------------------------------------------
        // 6. Calculate input and output values.
        // ---------------------------------------------------------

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

        // ---------------------------------------------------------
        // 7. Validate collector replay-fee accounting.
        // ---------------------------------------------------------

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

        // ---------------------------------------------------------
        // 8. Construct the unsigned transaction.
        // ---------------------------------------------------------

        let transaction = bitcoin::Transaction {
            version: bitcoin::transaction::Version(1),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: transaction_inputs,
            output: transaction_outputs,
        };

        let txid = transaction.compute_txid();

        eprintln!(
            "[bitcoin-materialized] txid={} inputs={} outputs={} input_value_sat={} output_value_sat={} fee_sat={} destination_script={}",
            txid,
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
        // 9. Verify output materialization.
        // ---------------------------------------------------------

        let assigned_output = &payload.outputs[0];
        let materialized_output = &transaction.output[0];

        if materialized_output.value.to_sat()
            != assigned_output.value
            || materialized_output.script_pubkey
                != assigned_output.script_pubkey
        {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Materialized output differs from collector-assigned output",
                )
                .into(),
            );
        }

        // ---------------------------------------------------------
        // 10. Verify input materialization.
        // ---------------------------------------------------------

        for (index, (transaction_input, payload_input)) in
            transaction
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
                            "Materialized outpoint mismatch at input {}",
                            index,
                        ),
                    )
                    .into(),
                );
            }

            if !transaction_input.script_sig.is_empty()
                || !transaction_input.witness.is_empty()
            {
                return Err(
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "Materialized input {} must remain unsigned",
                            index,
                        ),
                    )
                    .into(),
                );
            }
        }

        // ---------------------------------------------------------
        // 11. Recover the original EventReceipt.
        // ---------------------------------------------------------

        let materialized_receipt = EventReceipt {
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
        // 12. Construct the observed transaction representation.
        // ---------------------------------------------------------

        let observed = Self {
            observation: None,
            source,
            txid,
            coinbase: Self::is_coinbase(&transaction),
            transaction,
            fee: Some(actual_fee),
            weight: Some(replay_mass),
            depends: None,
            template_index: Some(submission),
            transition_delta: Some(transition_delta),
        };

        eprintln!(
            "[bitcoin-materialized-complete] txid={} coinbase={} inputs={} outputs={} fee_sat={} replay_mass={} submission={} signed=false",
            observed.txid,
            observed.coinbase,
            observed.transaction.input.len(),
            observed.transaction.output.len(),
            actual_fee,
            replay_mass,
            submission,
        );

        // ---------------------------------------------------------
        // 13. Return materialized transaction and authentic receipt.
        // ---------------------------------------------------------

        Ok((
            observed,
            payload,
            materialized_receipt,
        ))
    }

    /// Calculate the number of Bitcoin halvings at a block height.
    #[inline(always)]
    pub const fn halving_count(block_height: u64) -> u64 {
        block_height / HALVING_INTERVAL
    }

    /// Calculate the Bitcoin block subsidy in satoshis.
    ///
    /// Initial subsidy: 50 BTC.
    /// Halving interval: 210,000 blocks.
    /// Subsidy becomes zero after 64 halvings.
    #[inline(always)]
    pub const fn block_subsidy_sat(block_height: u64) -> u64 {
        let halvings = Self::halving_count(block_height);

        if halvings >= 64 {
            0
        } else {
            INITIAL_BLOCK_SUBSIDY_SAT >> halvings
        }
    }

    /// Calculate the maximum claimable coinbase amount.
    ///
    /// Coinbase amount = block subsidy + included transaction fees.
    #[inline]
    pub fn coinbase_amount_sat(
        block_height: u64,
        total_fees_sat: u64,
    ) -> ObservationResult<u64> {
        let subsidy = Self::block_subsidy_sat(block_height);

        let amount = subsidy
            .checked_add(total_fees_sat)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Bitcoin coinbase amount overflow",
                )
            })?;

        if amount > MAX_MONEY_SAT {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Bitcoin coinbase amount exceeds MAX_MONEY",
                )
                .into(),
            );
        }

        Ok(amount)
    }

    /// Construct a Bitcoin coinbase transaction.
    ///
    /// Coinbase properties:
    /// - Previous outpoint: null.
    /// - Exactly one input.
    /// - Previous output script: none.
    /// - scriptSig: supplied coinbase data.
    /// - Output scriptPubKey: miner's payout script.
    /// - Output value: block subsidy + transaction fees.
    ///
    /// The supplied coinbase script must satisfy the
    /// Bitcoin consensus length requirement (2..=100 bytes).
    #[inline]
    pub fn new_coinbase_transaction(
        block_height: u64,
        total_fees_sat: u64,
        miner_script_pubkey: ScriptBuf,
        coinbase_script: ScriptBuf,
        source: BitcoinObservationSource,
    ) -> ObservationResult<Self> {
        // ---------------------------------------------------------
        // 1. Validate coinbase script.
        // ---------------------------------------------------------

        let script_len = coinbase_script.len();

        if !(2..=100).contains(&script_len) {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "Coinbase scriptSig must contain 2..=100 bytes; received {}",
                        script_len,
                    ),
                )
                .into(),
            );
        }

        // ---------------------------------------------------------
        // 2. Validate miner payout script.
        // ---------------------------------------------------------

        if miner_script_pubkey.is_empty() {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Miner scriptPubKey cannot be empty",
                )
                .into(),
            );
        }

        // ---------------------------------------------------------
        // 3. Calculate halving and coinbase reward.
        // ---------------------------------------------------------

        let halvings = Self::halving_count(block_height);

        let subsidy_sat = Self::block_subsidy_sat(block_height);

        let coinbase_value_sat = Self::coinbase_amount_sat(
            block_height,
            total_fees_sat,
        )?;

        // ---------------------------------------------------------
        // 4. Assign miner payout output.
        // ---------------------------------------------------------

        let outputs = vec![
            bitcoin::TxOut {
                value: Amount::from_sat(coinbase_value_sat),
                script_pubkey: miner_script_pubkey,
            },
        ];

        // ---------------------------------------------------------
        // 5. Construct coinbase input.
        // ---------------------------------------------------------

        let transaction = bitcoin::Transaction {
            version: bitcoin::transaction::Version(1),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: coinbase_script,
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                },
            ],
            output: outputs,
        };

        // ---------------------------------------------------------
        // 6. Log reward accounting.
        // ---------------------------------------------------------

        eprintln!(
            "[bitcoin-coinbase] height={} halvings={} subsidy_sat={} fees_sat={} coinbase_sat={} miner_script={}",
            block_height,
            halvings,
            subsidy_sat,
            total_fees_sat,
            coinbase_value_sat,
            hex::encode(
                transaction.output[0].script_pubkey.as_bytes()
            ),
        );

        // ---------------------------------------------------------
        // 7. Return observed Bitcoin transaction.
        // ---------------------------------------------------------

        Ok(Self::from_observedtransaction(
            transaction,
            source,
        ))
    }
}

/// Bitcoin consensus reward constants.
const INITIAL_BLOCK_SUBSIDY_SAT: u64 = 5_000_000_000;
const HALVING_INTERVAL: u64 = 210_000;
const MAX_MONEY_SAT: u64 = 2_100_000_000_000_000;