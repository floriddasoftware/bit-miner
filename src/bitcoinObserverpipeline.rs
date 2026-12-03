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

    pub fn process(
    &mut self,
    substrate: &str,
    observed: ObservedBitcoinTransaction,
    flow: Flow,
 ) -> Result<
    Option<(FinalizedSettlement, BitcoinPayload, u128, [u8; 32])>,
    SettlementError,
 >{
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

        // Take ownership of the authentic transaction.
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
        //
        // Borrow the exile event while retaining ownership of the
        // original transaction for its subsequent receive().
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

            // Collect Bitcoin inputs from the authentic exile manifold.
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
        //
        // Consume the original transaction only after collecting
        // the exile inputs. The received event is authoritative.
        // ---------------------------------------------------------

        let receive = transaction.receive(substrate, flow);
        // Move the authentic received Heritage into global direction.
        let direction = Miner::direction(
            receive.heritage,
            Scale::Global,
        );

        // Commit the post-direction manifold.
        let qtm = Qtm::commit(
            &direction.event.heritage.state,
            direction.event.net_work(),
        );

        let commitment = qtm.commitment;

        let locked = LockedStructure {
            dimension: direction.event.dimension(),
            structural_value: direction.event.structural_value(),
        };

        // Construct the settlement event using the received
        // Heritage and the Bitcoin collection depth.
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
        bitcoin_inputs: Vec<BitcoinInput>,
        retained_mass: u128,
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

        // Materialize the Bitcoin transaction and payload.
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
}
