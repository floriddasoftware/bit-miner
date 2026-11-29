
use qp_hd::{
    protocol_id::LockedStructure,
    protocolvalue::Qtm,
    qp44::QP44Event,
    PersistedEvent,
};
use qtm_graph::graph::{
    frame::Depth,
    scale::Scale,
};
use quantom_value::{Heritage, QuantPerm};

use crate::broadcast::ElectrumBroadcastService;

use crate::{
    bitcoinpayload::BitcoinPayload,
    bitcoinutxocollector::BitcoinUTXOCollector,
    broadcast::FinalizedSettlement,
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

    pub fn process(
        &mut self,
        substrate: &str,
        observed: ObservedBitcoinTransaction,
    ) -> Result<
        Option<(FinalizedSettlement, BitcoinPayload, u128, [u8; 32], u64)>,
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

        // Resolve the persisted submission constant before collecting inputs.
        let constant = self
            .miner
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

        // The exile event is the authoritative source for this settlement.
        let (pre_settlement, heritage, submission_ordinal) = match constant {
            PersistedEvent::Exile(event) => (
                &event.heritage.state,
                event.heritage,
                event.heritage.state.activations(),
            ),
            PersistedEvent::Transit(_) => {
                return Err(SettlementError::Backend(
                    "submission root must resolve to an exile constant".into(),
                ));
            }
        };

        let submission_index =
            usize::try_from(submission_ordinal).map_err(|error| {
                SettlementError::Backend(format!(
                    "submission ordinal cannot be represented as usize: substrate={} activation={} network={}: {}",
                    substrate,
                    self.activation,
                    self.network,
                    error,
                ))
            })?;

        let (bitcoin_inputs, retained_mass, depth) =
            self.bitcoin_inputs(&observed, pre_settlement)?;

        let direction = Miner::direction(
            heritage,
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
            submission_ordinal,
        )))
    }

    #[inline(always)]
    pub fn bitcoin_inputs(
        &mut self,
        observed: &ObservedBitcoinTransaction,
        manifold: &QuantPerm,
    ) -> Result<(Vec<BitcoinInput>, u128, Depth), SettlementError> {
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

        let (finalized, payload) =
            SettlementEngine::new(substrate).process(
                event_receipt,
                bitcoin_inputs,
                observed,
                submission,
            )?;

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

        Ok(Some((
            finalized,
            payload,
            retained_mass,
        )))
    }
}
