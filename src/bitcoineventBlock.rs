use qp_hd::{
    protocol_id::LockedStructure,
    protocolvalue::Qtm,
    qp44::{PQ44Event, QP44Event},
};

use crate::bitcoin_observation_pipeline::{
    BitcoinObservationPipeline,
};

pub struct BitcoinEventBlock {
    pub pipeline: BitcoinObservationPipeline,
}