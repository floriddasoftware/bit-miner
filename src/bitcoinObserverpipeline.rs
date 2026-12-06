use qp_hd::{
    protocol_id::LockedStructure,
    protocolvalue::Qtm,
    qp44::{Flow, QP44Event},
    PersistedEvent,
};

use qtm_graph::graph::{
    frame::Depth,
    scale::Scale,
};

use crate::{
    bitcoinoutputqpinput::BitcoinOutput,
    bitcoinpayload::BitcoinPayload,
    bitcoinreceipt::SettlementReceipt,
    bitcoinutxocollector::BitcoinUTXOCollector,
    broadcast::{
        ElectrumBroadcastService,
        FinalizedSettlement,
    },
    miner::{ActiveClip, Miner},
    observebitcointransaction::ObservedBitcoinTransaction,
    qpeventreceipt::EventReceipt,
    qpoutputsbitcoininput::BitcoinInput,
    render::RenderState,
    settlement::{
        ConfirmationReport,
        SettlementEngine,
        SettlementError,
    },
    sharedtypes::{
        AuthorizationState,
        SettlementState,
    },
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
    ) -> Result<
        Option<(
            FinalizedSettlement,
            BitcoinPayload,
            u128,
            [u8; 32],
            ConfirmationReport,
        )>,
        SettlementError,
    > {
        if !self.chain.active {
            return Ok(None);
        }

        self.miner
            .clip(substrate)
            .ok_or_else(|| {
                SettlementError::Backend(format!(
                    "no active miner clip for substrate={substrate}",
                ))
            })?;

        self.miner
            .submit(substrate, self.activation)
            .map_err(|error| {
                SettlementError::Backend(format!(
                    "miner submission failed: substrate={} activation={} network={}: {}",
                    substrate,
                    self.activation,
                    self.network,
                    error,
                ))
            })?;

        let transaction = self
            .miner
            .transaction
            .take()
            .ok_or_else(|| {
                SettlementError::Backend(
                    "miner submission did not retain its transaction".into(),
                )
            })?;

        let submission = {
            let exile = match &transaction.constant {
                PersistedEvent::Exile(event) => event,
                PersistedEvent::Transit(_) => {
                    return Err(SettlementError::Backend(
                        "submission root must resolve to an exile constant".into(),
                    ));
                }
            };

            usize::try_from(exile.heritage.state.activations())
                .map_err(|error| {
                    SettlementError::Backend(format!(
                        "submission ordinal cannot be represented as usize: {}",
                        error,
                    ))
                })?
        };

        let receive = transaction.receive(
            substrate,
            flow.into_flow(),
        );

        let direction = Miner::direction(
            receive.heritage,
            Scale::Global,
        );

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

        let mut event_receipt = EventReceipt::new(
            event,
            SettlementState::Pending,
            locked,
        )
        .map_err(|error| {
            SettlementError::Backend(error.to_string())
        })?;

        let (
            bitcoin_inputs,
            bitcoin_outputs,
            total_value_sat,
            depth,
        ) = self.utxo.collect(
            &observed,
            &event_receipt,
            authorization_states,
        )?;

        event_receipt.event.depth = depth;

        let Some((
            finalized,
            payload,
            total_value_sat,
            confirmations,
        )) = self.advance_materialize(
            substrate,
            bitcoin_inputs,
            bitcoin_outputs,
            total_value_sat,
            event_receipt,
            observed,
            submission,
        )?
        else {
            return Ok(None);
        };

        Ok(Some((
            finalized,
            payload,
            total_value_sat,
            commitment,
            confirmations,
        )))
    }

    #[inline(always)]
    pub fn bitcoin_inputs(
        &mut self,
        observed: &ObservedBitcoinTransaction,
        event_receipt: &EventReceipt,
        authorization_states: &[AuthorizationState],
    ) -> Result<
        (
            Vec<BitcoinInput>,
            Vec<BitcoinOutput>,
            u128,
            Depth,
        ),
        SettlementError,
    > {
        self.utxo.collect(
            observed,
            event_receipt,
            authorization_states,
        )
    }

    #[inline(always)]
    pub fn advance_materialize(
        &mut self,
        substrate: &str,
        bitcoin_inputs: Vec<BitcoinInput>,
        bitcoin_outputs: Vec<BitcoinOutput>,
        total_value_sat: u128,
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

        if bitcoin_inputs.is_empty() {
            return Err(SettlementError::Unsupported(
                "cannot materialize settlement without Bitcoin inputs",
            ));
        }

        if bitcoin_outputs.len() != 1 {
            return Err(SettlementError::Backend(format!(
                "consolidation requires exactly one destination output; received {}",
                bitcoin_outputs.len(),
            )));
        }

        let destination_value_sat = bitcoin_outputs[0].value;

        if bitcoin_outputs[0].script_pubkey.is_empty() {
            return Err(SettlementError::Backend(
                "consolidation destination has no assigned scriptPubKey".into(),
            ));
        }

        if observed.transaction.compute_txid() != observed.txid {
            return Err(SettlementError::Backend(
                "observed transaction txid does not match its transaction".into(),
            ));
        }

        let source = observed.source.clone();

        let (
            mut materialized,
            mut payload,
            signing_receipt,
        ) = ObservedBitcoinTransaction::new_transact(
            event_receipt,
            bitcoin_inputs,
            bitcoin_outputs,
            source.clone(),
            submission,
        )
        .map_err(|error| {
            SettlementError::Backend(format!(
                "Bitcoin transaction materialization failed: {}",
                error,
            ))
        })?;

        if materialized.transaction.input.len() != payload.inputs.len() {
            return Err(SettlementError::Backend(format!(
                "transaction input count {} differs from payload input count {}",
                materialized.transaction.input.len(),
                payload.inputs.len(),
            )));
        }

        let payload_input_value = payload
            .inputs
            .iter()
            .try_fold(0u128, |total, input| {
                total.checked_add(u128::from(input.value))
            })
            .ok_or_else(|| {
                SettlementError::Backend(
                    "aggregate payload input value overflowed u128".into(),
                )
            })?;

        if payload_input_value != total_value_sat {
            return Err(SettlementError::Backend(format!(
                "collector input total mismatch: expected={} actual={}",
                total_value_sat,
                payload_input_value,
            )));
        }

        for (input_index, input) in payload.inputs.iter_mut().enumerate() {
            if input.previous_output.txid != observed.txid {
                return Err(SettlementError::Backend(format!(
                    "input {} references txid {}, expected observed txid {}",
                    input_index,
                    input.previous_output.txid,
                    observed.txid,
                )));
            }

            let previous_output = observed
                .transaction
                .output
                .get(input.previous_output.vout as usize)
                .ok_or_else(|| {
                    SettlementError::Backend(format!(
                        "input {} references missing previous output vout={}",
                        input_index,
                        input.previous_output.vout,
                    ))
                })?;

            let previous_output_value = previous_output.value.to_sat();

            if previous_output_value != input.value {
                return Err(SettlementError::Backend(format!(
                    "input {} previous-output value mismatch: outpoint={} payload={}",
                    input_index,
                    previous_output_value,
                    input.value,
                )));
            }

            let previous_output_script = &previous_output.script_pubkey;

            input
                .sign_with_event(
                    &signing_receipt,
                    &materialized.transaction,
                    input_index,
                    previous_output_value,
                    previous_output_script,
                )
                .map_err(|error| {
                    SettlementError::Backend(format!(
                        "Bitcoin input signing failed at input {} outpoint={}: {}",
                        input_index,
                        input.previous_output,
                        error,
                    ))
                })?;

            if !input.script_sig.is_empty() {
                return Err(SettlementError::Backend(format!(
                    "native SegWit input {} unexpectedly produced a nonempty scriptSig",
                    input_index,
                )));
            }

            if input.witness.len() != 2 {
                return Err(SettlementError::Backend(format!(
                    "P2WPKH input {} must contain two witness items; received {}",
                    input_index,
                    input.witness.len(),
                )));
            }

            let transaction_input = materialized
                .transaction
                .input
                .get_mut(input_index)
                .ok_or_else(|| {
                    SettlementError::Backend(format!(
                        "materialized transaction is missing input {}",
                        input_index,
                    ))
                })?;

            if transaction_input.previous_output != input.previous_output {
                return Err(SettlementError::Backend(format!(
                    "materialized input {} outpoint differs from payload",
                    input_index,
                )));
            }

            transaction_input.script_sig = input.script_sig.clone();
            transaction_input.witness = input.witness.clone();
        }

        for (input_index, transaction_input) in
            materialized.transaction.input.iter().enumerate()
        {
            if !transaction_input.script_sig.is_empty() {
                return Err(SettlementError::Backend(format!(
                    "native SegWit input {} has a nonempty scriptSig",
                    input_index,
                )));
            }

            if transaction_input.witness.len() != 2 {
                return Err(SettlementError::Backend(format!(
                    "input {} is not fully witness-authorized",
                    input_index,
                )));
            }
        }

        let txid = materialized.transaction.compute_txid();
        let wtxid = materialized.transaction.compute_wtxid();

        materialized.txid = txid;

        eprintln!(
            "[bitcoin-signed] txid={} wtxid={} inputs={} outputs={} submission={}",
            txid,
            wtxid,
            materialized.transaction.input.len(),
            materialized.transaction.output.len(),
            submission,
        );

        let crate::qpeventreceipt::EventReceipt {
            event,
            locked,
            ..
        } = signing_receipt;

        let script_sig = materialized
            .transaction
            .input
            .first()
            .map(|input| input.script_sig.clone())
            .ok_or_else(|| {
                SettlementError::Backend(
                    "signed settlement has no transaction inputs".into(),
                )
            })?;

        let settlement_receipt = SettlementReceipt::new(
            SettlementEngine::balance(event),
            SettlementState::Pending,
            locked,
            script_sig,
        );

        let finalized = FinalizedSettlement::new(
            Some(settlement_receipt),
            materialized.transaction,
            Some(source),
            Some(payload.clone()),
            Some(submission),
        );

        let relay_txid = self
            .electrum
            .submit(finalized.transaction.clone())
            .map_err(|error| {
                SettlementError::Backend(format!(
                    "signed transaction could not be queued for Electrum relay: {}",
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

        let receipt = finalized
            .receipt
            .as_ref()
            .ok_or_else(|| {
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
            "bitcoin_pipeline=signed_and_queued substrate={} activation={} network={} submission={} inputs={} outputs={} total_value_sat={} destination_value_sat={} txid={} wtxid={} relay=queued confirmations={}",
            substrate,
            self.activation,
            self.network,
            submission,
            payload.input_count(),
            payload.output_count(),
            total_value_sat,
            destination_value_sat,
            txid,
            wtxid,
            confirmations.confirmations,
        );

        Ok(Some((
            finalized,
            payload,
            total_value_sat,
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
