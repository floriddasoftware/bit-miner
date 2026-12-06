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

    /// Processes an observed Bitcoin transaction.
    ///
    /// Authorization states are indexed by the original transaction
    /// output index (vout).
    ///
    /// The receive EventReceipt is created before collection.
    /// The collector preserves actual previous-output scripts and
    /// prepares one assigned consolidation destination output.
    ///
    /// Returns the materialized settlement, payload, aggregate input
    /// value, QTM commitment, and current Bitcoin confirmation report.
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

        // ---------------------------------------------------------
        // 1. Miner submission.
        // ---------------------------------------------------------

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

        // ---------------------------------------------------------
        // 2. Exile observation.
        // ---------------------------------------------------------

        let submission_index = {
            let exile = match &transaction.constant {
                PersistedEvent::Exile(event) => event,

                PersistedEvent::Transit(_) => {
                    return Err(SettlementError::Backend(
                        "submission root must resolve to an exile constant".into(),
                    ));
                }
            };

            let submission_ordinal =
                exile.heritage.state.activations();

            usize::try_from(submission_ordinal)
                .map_err(|error| {
                    SettlementError::Backend(format!(
                        "submission ordinal cannot be represented as usize: substrate={} activation={} network={}: {}",
                        substrate,
                        self.activation,
                        self.network,
                        error,
                    ))
                })?
        };

        // ---------------------------------------------------------
        // 3. Receive transition.
        // ---------------------------------------------------------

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

        // ---------------------------------------------------------
        // 4. Collect authorized inputs and assigned destination.
        // ---------------------------------------------------------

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

        // Preserve the retained input depth on the receive event.
        event_receipt.event.depth = depth;

        // ---------------------------------------------------------
        // 5. Materialize and persist the settlement.
        // ---------------------------------------------------------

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
            submission_index,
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

    /// Collect authorized inputs and prepare the consolidation output.
    ///
    /// The output is assigned here and must be consumed unchanged by
    /// settlement materialization.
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
                "cannot materialize settlement without authorized Bitcoin inputs",
            ));
        }

        if bitcoin_outputs.len() != 1 {
            return Err(SettlementError::Backend(format!(
                "consolidation requires exactly one assigned destination output; received {}",
                bitcoin_outputs.len(),
            )));
        }

        // Copy the scalar before moving bitcoin_outputs into settlement.
        // This avoids keeping a borrow alive across the move.
        let destination_value_sat = bitcoin_outputs[0].value;

        if bitcoin_outputs[0].script_pubkey.is_empty() {
            return Err(SettlementError::Backend(
                "consolidation destination has no assigned scriptPubKey".into(),
            ));
        }

        // ---------------------------------------------------------
        // Materialize using the collector's actual inputs and
        // preassigned consolidation output.
        //
        // Signing validates each actual previous-output script.
        // The destination output is not reassigned in new_transact.
        // ---------------------------------------------------------

        let (
            finalized,
            payload,
            confirmations,
        ) = SettlementEngine::new(substrate).process(
            event_receipt,
            bitcoin_inputs,
            bitcoin_outputs,
            observed,
            submission,
        )?;

        // ---------------------------------------------------------
        // Validate finalized receipt.
        // ---------------------------------------------------------

        let receipt = finalized
            .receipt
            .as_ref()
            .ok_or_else(|| {
                SettlementError::Backend(
                    "finalized settlement has no event receipt".into(),
                )
            })?;

        // ---------------------------------------------------------
        // Persist the authoritative receive event.
        // ---------------------------------------------------------

        qp_hd::commands::persist_network_event(
            substrate,
            self.activation,
            &self.network,
            &receipt.event,
        )?;

        println!(
            "bitcoin_pipeline=materialized substrate={} activation={} network={} submission={} inputs={} outputs={} total_value_sat={} destination_value_sat={} txid={} confirmations={}",
            substrate,
            self.activation,
            self.network,
            submission,
            payload.input_count(),
            payload.output_count(),
            total_value_sat,
            destination_value_sat,
            finalized.txid(),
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

// -------------------------------------------------------------
// Captured flow
// -------------------------------------------------------------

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
