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

    /// Wrap an externally observed transaction without modification.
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

    /// Wrap a finalized transaction and retain its QTM metadata.
    ///
    /// The supplied transaction must exactly match the finalized
    /// transaction, including witness data.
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

        if bitcoin::consensus::encode::serialize(&transaction)
            != bitcoin::consensus::encode::serialize(
                &finalizedsettlement.transaction,
            )
        {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Transaction does not match finalized settlement",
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
                format!("Payload replay mass exceeds supported range: {error}"),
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
                format!("Retained fee quantity exceeds supported range: {error}"),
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

    /// Materialize the collector payload without resolving or signing
    /// transaction inputs.
    ///
    /// Inputs are preserved as supplied TxIn values.
    /// Outputs retain their collector-assigned values and scripts.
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

        let destination = &outputs[0];

        if destination.vout != 0 {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Single consolidation output must use vout 0",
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

        let payload = BitcoinPayload::new(inputs, outputs);

        let replay_mass = u64::try_from(
            payload.replay_mass(&heritage.state),
        )
        .map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Payload replay mass exceeds supported range: {error}"),
            )
        })?;

        // Preserve the complete collector input.
        // No prevout lookup, value inference, or signing occurs here.
        let transaction_inputs = payload
            .inputs
            .iter()
            .map(|input| input.txin.clone())
            .collect::<Vec<TxIn>>();

        let transaction_outputs = payload
            .outputs
            .iter()
            .map(|output| bitcoin::TxOut {
                value: Amount::from_sat(output.value),
                script_pubkey: output.script_pubkey.clone(),
            })
            .collect::<Vec<_>>();

        let transaction = bitcoin::Transaction {
            version: bitcoin::transaction::Version(1),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: transaction_inputs,
            output: transaction_outputs,
        };

        let txid = transaction.compute_txid();

        eprintln!(
            "[bitcoin-materialized] txid={} inputs={} outputs={} replay_mass={} destination_script={}",
            txid,
            transaction.input.len(),
            transaction.output.len(),
            replay_mass,
            hex::encode(
                transaction.output[0].script_pubkey.as_bytes()
            ),
        );

        // Verify that the collector's output was preserved.
        let assigned_output = &payload.outputs[0];
        let materialized_output = &transaction.output[0];

        if materialized_output.value.to_sat() != assigned_output.value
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

        // Verify that every collector input was preserved.
        for (index, (transaction_input, payload_input)) in transaction
            .input
            .iter()
            .zip(payload.inputs.iter())
            .enumerate()
        {
            if transaction_input != &payload_input.txin {
                return Err(
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("Materialized input mismatch at index {index}"),
                    )
                    .into(),
                );
            }
        }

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

        let observed = Self {
            observation: None,
            source,
            txid,
            coinbase: Self::is_coinbase(&transaction),
            transaction,
            fee: None,
            weight: Some(replay_mass),
            depends: None,
            template_index: Some(submission),
            transition_delta: Some(transition_delta),
        };

        eprintln!(
            "[bitcoin-materialized-complete] txid={} coinbase={} inputs={} outputs={} replay_mass={} submission={}",
            observed.txid,
            observed.coinbase,
            observed.transaction.input.len(),
            observed.transaction.output.len(),
            replay_mass,
            submission,
        );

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
    #[inline]
    pub fn coinbase_amount_sat(
        block_height: u64,
        total_fees_sat: u64,
    ) -> ObservationResult<u64> {
        let amount = Self::block_subsidy_sat(block_height)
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
    #[inline]
    pub fn new_coinbase_transaction(
        block_height: u64,
        total_fees_sat: u64,
        miner_script_pubkey: ScriptBuf,
        coinbase_script: ScriptBuf,
        source: BitcoinObservationSource,
    ) -> ObservationResult<Self> {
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

        if miner_script_pubkey.is_empty() {
            return Err(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Miner scriptPubKey cannot be empty",
                )
                .into(),
            );
        }

        let halvings = Self::halving_count(block_height);
        let subsidy_sat = Self::block_subsidy_sat(block_height);

        let coinbase_value_sat = Self::coinbase_amount_sat(
            block_height,
            total_fees_sat,
        )?;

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
            output: vec![
                bitcoin::TxOut {
                    value: Amount::from_sat(coinbase_value_sat),
                    script_pubkey: miner_script_pubkey,
                },
            ],
        };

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
