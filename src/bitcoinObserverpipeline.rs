use bitcoin::blockdata::script::Builder;

use qp_hd::{
    protocol_id::LockedStructure,
    protocolvalue::Qtm,
    qp44::{Flow, QP44Event},
};

use qtm_graph::graph::{frame::Depth, scale::Scale};

use crate::{
    bitcoinoutputqpinput::BitcoinOutput,
    bitcoinpayload::BitcoinPayload,
    bitcoinreceipt::SettlementReceipt,
    bitcoinutxocollector::BitcoinUTXOCollector,
    broadcast::{ElectrumBroadcastService, FinalizedSettlement},
    miner::{ActiveClip, Miner},
    observebitcointransaction::ObservedBitcoinTransaction,
    qpeventreceipt::EventReceipt,
    render::RenderState,
    settlement::{ConfirmationReport, SettlementEngine, SettlementError},
    sharedtypes::{AuthorizationState, SettlementState},
};

pub struct BitcoinObservationPipeline {
    utxo: BitcoinUTXOCollector,
    pub miner: Miner,
    pub electrum: ElectrumBroadcastService,
    chain: RenderState,
    activation: u64,
    network: String,
}

impl BitcoinObservationPipeline {
    #[inline(always)]
    pub fn new(
        activation: u64,
        substrate: &str,
        network: &str,
    ) -> Result<Self, SettlementError> {
        if activation == 0 {
            return Err(SettlementError::Backend(
                "Bitcoin observation pipeline requires an activation ID".into(),
            ));
        }

        if network.trim().is_empty() {
            return Err(SettlementError::Backend(
                "Bitcoin observation pipeline requires a network ID".into(),
            ));
        }

        Ok(Self {
            utxo: BitcoinUTXOCollector::new(),
            miner: Miner::new(ActiveClip {
                substrate: substrate.to_owned(),
                activation,
            }),
            electrum: ElectrumBroadcastService::init(1024),
            chain: RenderState::window(substrate.to_owned()),
            activation,
            network: network.to_owned(),
        })
    }

    #[inline(always)]
    pub fn activation(&self) -> u64 {
        self.activation
    }

    #[inline(always)]
    pub fn network(&self) -> &str {
        &self.network
    }

    #[inline(always)]
    pub fn miner_mut(&mut self) -> &mut Miner {
        &mut self.miner
    }

    #[inline(always)]
    pub fn miner(&self) -> &Miner {
        &self.miner
    }

    #[inline(always)]
    pub fn render_state(&self) -> &RenderState {
        &self.chain
    }

    #[inline(always)]
    pub fn render_state_mut(&mut self) -> &mut RenderState {
        &mut self.chain
    }

    #[inline]
    pub fn capture_flow(flow: Flow) -> CapturedFlow {
        CapturedFlow::capture(flow)
    }

    pub fn process(
        &mut self,
        substrate: &str,
        observed: ObservedBitcoinTransaction,
        flow: CapturedFlow,
        authorization_states: &[AuthorizationState],
        submission: usize,
    ) -> Result<
        Option<(
            FinalizedSettlement,
            u128,
            [u8; 32],
            ConfirmationReport,
        )>,
        SettlementError,
    > {
        if !self.chain.active {
            return Ok(None);
        }

        self.miner.clip(substrate).ok_or_else(|| {
            SettlementError::Backend(format!(
                "no active miner clip for substrate={substrate}"
            ))
        })?;

        self.miner
            .submit(substrate, self.activation)
            .map_err(|error| {
                SettlementError::Backend(format!(
                    "miner submission failed: substrate={} activation={} network={}: {}",
                    substrate, self.activation, self.network, error,
                ))
            })?;

        let transaction = self.miner.transaction.take().ok_or_else(|| {
            SettlementError::Backend(
                "miner submission did not retain its transaction".into(),
            )
        })?;

        let receive = transaction.receive(substrate, flow.into_flow());

        let direction = Miner::direction(receive.heritage, Scale::Global);

        let qtm = Qtm::commit(
            &direction.event.heritage.state,
            direction.event.net_work(),
        );

        let commitment = qtm.commitment;

        let locked = LockedStructure {
            dimension: direction.event.dimension(),
            structural_value: direction.event.structural_value(),
        };

        let event = QP44Event {
            heritage: direction.into_heritage(),
            qtm,
            depth: Depth::new("qp/payload"),
        };

        let event_receipt =
            EventReceipt::new(event, SettlementState::Pending, locked)
                .map_err(|error| SettlementError::Backend(error.to_string()))?;

        // Collect the canonical transaction, aggregate value, and payload.
        let (bitcoin_transaction, total_value_sat, payload) =
            self.utxo.collect(&observed, authorization_states)?;

        let Some((finalized, total_value_sat, confirmations)) =
            self.advance_materialize(
                substrate,
                bitcoin_transaction,
                total_value_sat,
                payload,
                event_receipt,
                observed,
                submission,
            )?
        else {
            return Ok(None);
        };

        Ok(Some((
            finalized,
            total_value_sat,
            commitment,
            confirmations,
        )))
    }

    /// Collects the complete observed Bitcoin transaction, aggregate output
    /// value, and its corresponding BitcoinPayload.
    ///
    /// Collector contract:
    /// `Result<(Transaction, u128, BitcoinPayload), SettlementError>`.
    #[inline(always)]
    pub fn bitcoin_transaction(
        &self,
        observed: &ObservedBitcoinTransaction,
        authorization_states: &[AuthorizationState],
    ) -> Result<
        (bitcoin::Transaction, u128, BitcoinPayload),
        SettlementError,
    > {
        self.utxo.collect(observed, authorization_states)
    }

    pub fn advance_materialize(
        &mut self,
        substrate: &str,
        bitcoin_transaction: bitcoin::Transaction,
        total_value_sat: u128,
        payload: BitcoinPayload,
        event_receipt: EventReceipt,
        observed: ObservedBitcoinTransaction,
        submission: usize,
    ) -> Result<
        Option<(
            FinalizedSettlement,
            u128,
            ConfirmationReport,
        )>,
        SettlementError,
    > {
        if !self.chain.active {
            return Ok(None);
        }

        if observed.transaction.compute_txid() != observed.txid {
            return Err(SettlementError::Backend(
                "observed transaction txid does not match its transaction".into(),
            ));
        }

        if bitcoin_transaction.compute_txid() != observed.txid {
            return Err(SettlementError::Backend(
                "collector transaction txid does not match the observed transaction".into(),
            ));
        }

        if bitcoin_transaction.input.is_empty() {
            return Err(SettlementError::Unsupported(
                "cannot materialize settlement without Bitcoin inputs",
            ));
        }

        if bitcoin_transaction.output.is_empty() {
            return Err(SettlementError::Unsupported(
                "cannot materialize settlement without Bitcoin outputs",
            ));
        }

        // Ensure the collector payload represents every transaction input
        // and output, without dropping or adding components.
        if payload.input_count() != bitcoin_transaction.input.len() {
            return Err(SettlementError::Backend(format!(
                "Bitcoin payload input count mismatch: transaction={} payload={}",
                bitcoin_transaction.input.len(),
                payload.input_count(),
            )));
        }

        if payload.output_count() != bitcoin_transaction.output.len() {
            return Err(SettlementError::Backend(format!(
                "Bitcoin payload output count mismatch: transaction={} payload={}",
                bitcoin_transaction.output.len(),
                payload.output_count(),
            )));
        }

        // Keep the collector's complete transaction canonical.
        // Do not rebuild, consolidate, filter, or rewrite its flow.
        let txid = bitcoin_transaction.compute_txid();
        let wtxid = bitcoin_transaction.compute_wtxid();

        let EventReceipt { event, locked, .. } = event_receipt;

        let script_sig = bitcoin_transaction
            .input
            .first()
            .map(|input| input.script_sig.clone())
            .ok_or_else(|| {
                SettlementError::Backend(
                    "materialized settlement has no transaction inputs".into(),
                )
            })?;

        let settlement_receipt = SettlementReceipt::new(
            SettlementEngine::balance(event),
            SettlementState::Pending,
            locked,
            script_sig,
        );

        // Preserve the collector-generated payload with the finalized
        // canonical transaction.
        let finalized = FinalizedSettlement::new(
            Some(settlement_receipt),
            bitcoin_transaction,
            Some(observed.source),
            Some(payload),
            Some(submission),
        );

        let relay_txid = self
            .electrum
            .submit(finalized.transaction.clone())
            .map_err(|error| {
                SettlementError::Backend(format!(
                    "transaction could not be queued for Electrum relay: {}",
                    error,
                ))
            })?;

        if relay_txid != finalized.txid() {
            return Err(SettlementError::Backend(format!(
                "Electrum queue txid mismatch: queued={} finalized={}",
                relay_txid,
                finalized.txid(),
            )));
        }

        let receipt = finalized.receipt.as_ref().ok_or_else(|| {
            SettlementError::Backend(
                "finalized settlement has no event receipt".into(),
            )
        })?;

        qp_hd::commands::persist_network_event(
            substrate,
            self.activation,
            &self.network,
            &receipt.event,
        )?;

        let confirmations = ConfirmationReport::pending(txid);

        println!(
            "bitcoin_pipeline=queued substrate={} activation={} network={} submission={} inputs={} outputs={} payload_inputs={} payload_outputs={} total_value_sat={} txid={} wtxid={} relay=queued confirmations={}",
            substrate,
            self.activation,
            self.network,
            submission,
            finalized.transaction.input.len(),
            finalized.transaction.output.len(),
            finalized.payload.as_ref().map_or(0, |payload| payload.input_count()),
            finalized.payload.as_ref().map_or(0, |payload| payload.output_count()),
            total_value_sat,
            txid,
            wtxid,
            confirmations.confirmations,
        );

        Ok(Some((
            finalized,
            total_value_sat,
            confirmations,
        )))
    }

    #[inline]
    pub fn advance_finalized(
        &mut self,
        substrate: &str,
        event_receipt: EventReceipt,
        observed: ObservedBitcoinTransaction,
        submission: usize,
    ) -> Result<
        Option<(
            FinalizedSettlement,
            BitcoinPayload,
            u128,
            ConfirmationReport,
        )>,
        SettlementError,
    > {
        if !self.chain.active {
            return Ok(None);
        }

        if submission != 0 {
            return Err(SettlementError::Backend(format!(
                "coinbase finalization requires submission 0; received {}",
                submission,
            )));
        }

        if observed.source.activation != self.activation {
            return Err(SettlementError::Backend(format!(
                "coinbase observation activation mismatch: observed={} active={}",
                observed.source.activation, self.activation,
            )));
        }

        let block_height = event_receipt.event.heritage.state.activations();

        let block_height_i64 = i64::try_from(block_height).map_err(|error| {
            SettlementError::Backend(format!(
                "block height cannot be represented as a Bitcoin script integer: {}",
                error,
            ))
        })?;

        let miner_script_pubkey = event_receipt.script_pubkey.clone();

        if miner_script_pubkey.is_empty() {
            return Err(SettlementError::Backend(
                "coinbase miner payout scriptPubKey is empty".into(),
            ));
        }

        let coinbase_script = Builder::new()
            .push_int(block_height_i64)
            .push_int(1)
            .into_script();

        let source = observed.source.clone();

        let coinbase = ObservedBitcoinTransaction::new_coinbase_transaction(
            block_height,
            0,
            miner_script_pubkey,
            coinbase_script,
            source.clone(),
        )
        .map_err(|error| {
            SettlementError::Backend(format!(
                "coinbase transaction construction failed: {}",
                error,
            ))
        })?;

        let transaction = coinbase.transaction;

        if transaction.input.len() != 1
            || !transaction.input[0].previous_output.is_null()
        {
            return Err(SettlementError::Backend(
                "constructed coinbase transaction has an invalid previous outpoint".into(),
            ));
        }

        if transaction.output.len() != 1 {
            return Err(SettlementError::Backend(format!(
                "coinbase transaction must contain exactly one miner payout; received {}",
                transaction.output.len(),
            )));
        }

        let coinbase_output = &transaction.output[0];
        let coinbase_value_sat = coinbase_output.value.to_sat();

        let payload = BitcoinPayload::new(
            Vec::new(),
            vec![BitcoinOutput {
                vout: 0,
                value: coinbase_value_sat,
                script_pubkey: coinbase_output.script_pubkey.clone(),
            }],
        );

        let EventReceipt { event, locked, .. } = event_receipt;

        let coinbase_script_sig = transaction
            .input
            .first()
            .map(|input| input.script_sig.clone())
            .ok_or_else(|| {
                SettlementError::Backend(
                    "coinbase transaction has no input scriptSig".into(),
                )
            })?;

        let settlement_receipt = SettlementReceipt::new(
            SettlementEngine::balance(event),
            SettlementState::Pending,
            locked,
            coinbase_script_sig,
        );

        let finalized = FinalizedSettlement::new(
            Some(settlement_receipt),
            transaction,
            Some(source),
            Some(payload.clone()),
            Some(submission),
        );

        let txid = finalized.txid();

        let relay_txid = self
            .electrum
            .submit(finalized.transaction.clone())
            .map_err(|error| {
                SettlementError::Backend(format!(
                    "coinbase transaction could not be queued for Electrum relay: {}",
                    error,
                ))
            })?;

        if relay_txid != txid {
            return Err(SettlementError::Backend(format!(
                "coinbase relay txid mismatch: queued={} finalized={}",
                relay_txid, txid,
            )));
        }

        let receipt = finalized.receipt.as_ref().ok_or_else(|| {
            SettlementError::Backend(
                "finalized coinbase has no event receipt".into(),
            )
        })?;

        qp_hd::commands::persist_network_event(
            substrate,
            self.activation,
            &self.network,
            &receipt.event,
        )?;

        let confirmations = ConfirmationReport::pending(txid);

        println!(
            "[bitcoin-coinbase-finalized] substrate={} activation={} network={} submission=0 block_height={} txid={} subsidy_and_fees_sat={} miner_script={} relay=queued",
            substrate,
            self.activation,
            self.network,
            block_height,
            txid,
            coinbase_value_sat,
            hex::encode(
                finalized.transaction.output[0]
                    .script_pubkey
                    .as_bytes()
            ),
        );

        Ok(Some((
            finalized,
            payload,
            u128::from(coinbase_value_sat),
            confirmations,
        )))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapturedFlow {
    Receive,
    Change(u128),
}

impl CapturedFlow {
    #[inline]
    pub fn capture(flow: Flow) -> Self {
        match flow {
            Flow::Receive => Self::Receive,
            Flow::Change(delta) => Self::Change(delta),
        }
    }

    #[inline]
    pub fn into_flow(self) -> Flow {
        match self {
            Self::Receive => Flow::Receive,
            Self::Change(delta) => Flow::Change(delta),
        }
    }
}
