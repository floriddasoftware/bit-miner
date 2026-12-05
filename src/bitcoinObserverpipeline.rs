
use qp_hd::{
    protocol_id::LockedStructure,
    protocolvalue::Qtm,
    qp44::{Flow, QP44Event},
    PersistedEvent,
};

use qtm_graph::graph::scale::Scale;
use quantom_value::QuantPerm;

use crate::{
    bitcoinpayload::BitcoinPayload,
    bitcoinutxocollector::BitcoinUTXOCollector,
    bit_block::derive_p2wpkh_witness,
    broadcast::{
        ElectrumBroadcastService,
        FinalizedSettlement,
    },
    miner::{ActiveClip, Miner},
    observebitcointransaction::ObservedBitcoinTransaction,
    qpeventreceipt::EventReceipt,
    qpoutputsbitcoininput::BitcoinInput,
    render::RenderState,
    settlement::{SettlementEngine, SettlementError},
    sharedtypes::SettlementState,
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

    /// Processes an observed Bitcoin transaction through the miner.
    ///
    /// The caller-supplied CapturedFlow is preserved and applied to
    /// the receive transition. The pipeline does not impose Receive
    /// or Change independently of the caller.
    pub fn process(
        &mut self,
        substrate: &str,
        observed: ObservedBitcoinTransaction,
        flow: CapturedFlow,
    ) -> Result<
        Option<(FinalizedSettlement, BitcoinPayload, u128, [u8; 32])>,
        SettlementError,
    > {
        if !self.chain.active {
            return Ok(None);
        }

        // ---------------------------------------------------------
        // Miner submission.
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
        // Exile observation and Bitcoin input collection.
        // ---------------------------------------------------------

        let (
            bitcoin_inputs,
            retained_mass,
            depth,
            submission_index,
        ) = {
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

            let submission_index =
                usize::try_from(submission_ordinal)
                    .map_err(|error| {
                        SettlementError::Backend(format!(
                            "submission ordinal cannot be represented as usize: substrate={} activation={} network={}: {}",
                            substrate,
                            self.activation,
                            self.network,
                            error,
                        ))
                    })?;

            let (bitcoin_inputs, retained_mass, depth) =
                self.utxo.collect(
                    &observed,
                    &exile.heritage.state,
                )?;

            (
                bitcoin_inputs,
                retained_mass,
                depth,
                submission_index,
            )
        };

        // ---------------------------------------------------------
        // Receive transition.
        // ---------------------------------------------------------

        // Apply the exact flow supplied by the caller.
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
            depth,
        };

        let event_receipt = EventReceipt::new(
            event,
            SettlementState::Pending,
            locked,
        )
        .map_err(|error| {
            SettlementError::Backend(error.to_string())
        })?;

        // ---------------------------------------------------------
        // Settlement materialization and persistence.
        // ---------------------------------------------------------

        let Some((finalized, payload, retained_mass)) =
            self.advance_materialize(
                substrate,
                bitcoin_inputs,
                retained_mass,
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
            retained_mass,
            commitment,
        )))
    }

    #[inline(always)]
    pub fn bitcoin_inputs(
        &mut self,
        observed: &ObservedBitcoinTransaction,
        manifold: &QuantPerm,
    ) -> Result<
        (
            Vec<BitcoinInput>,
            u128,
            qtm_graph::graph::frame::Depth,
        ),
        SettlementError,
    > {
        self.utxo.collect(observed, manifold)
    }

    #[inline(always)]
    pub fn advance_materialize(
        &mut self,
        substrate: &str,
        mut bitcoin_inputs: Vec<BitcoinInput>,
        _retained_mass: u128,
        event_receipt: EventReceipt,
        observed: ObservedBitcoinTransaction,
        submission: usize,
    ) -> Result<
        Option<(FinalizedSettlement, BitcoinPayload, u128)>,
        SettlementError,
    > {
        if !self.chain.active {
            return Ok(None);
        }

        // ---------------------------------------------------------
        // Derive and install the received QTM witness.
        // ---------------------------------------------------------

        let coordinate = event_receipt.event.qtm.coordinate;

        let witness = derive_p2wpkh_witness(coordinate)
            .map_err(|error| {
                SettlementError::Backend(format!(
                    "failed to derive P2WPKH witness from QTM coordinate: {error}",
                ))
            })?;

        for input in bitcoin_inputs.iter_mut() {
            input.witness = witness.clone();
        }

        // Recalculate retained mass after witness installation.
        // BitcoinInput::deep includes witness mass.
        let manifold = &event_receipt.event.heritage.state;

        let retained_mass = bitcoin_inputs
            .iter()
            .enumerate()
            .fold(0u128, |mass, (position, input)| {
                mass.saturating_add(
                    input.deep(manifold, position).mass,
                )
            });

        // ---------------------------------------------------------
        // Materialize only after the witness is installed.
        // ---------------------------------------------------------

        let (finalized, payload) =
            SettlementEngine::new(substrate).process(
                event_receipt,
                bitcoin_inputs,
                observed,
                submission,
            )?;

        // The finalized receipt is authoritative for persistence.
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

        Ok(Some((
            finalized,
            payload,
            retained_mass,
        )))
    }
}

// -------------------------------------------------------------
// Captured flow
//
// Module-level type: intentionally outside the pipeline impl.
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
