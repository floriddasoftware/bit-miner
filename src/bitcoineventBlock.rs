use qtm_graph::graph::{
    frame::Direction,
};
use quantom_value::Heritage;

use crate::bitcoin_observation_pipeline::{
    BitcoinObservationPipeline,
};

pub struct BitcoinEventBlock {
    pub pipeline: BitcoinObservationPipeline,
    pub blockchain: Direction,
}

impl BitcoinEventBlock {
    #[inline(always)]
    pub fn new(
        pipeline: BitcoinObservationPipeline,
        blockchain: Direction,
    ) -> Self {
        Self {
            pipeline,
            blockchain,
        }
    }

    #[inline(always)]
    pub fn blockchain(&self) -> &Direction {
        &self.blockchain
    }
    
/// Returns the Heritage retained by the blockchain's QTM EventMap.
#[inline(always)]
pub fn blockchain_headers(&self) -> &Heritage {
    &self.blockchain.event.heritage
}

/// Returns the blockchain Heritage state used by script-hash
/// history status subscriptions.
#[inline(always)]
pub fn blockchain_state(&self) -> &QuantPerm {
    &self.blockchain.event.heritage.state
}

    #[inline(always)]
    pub fn pipeline(&self) -> &BitcoinObservationPipeline {
        &self.pipeline
    }

    #[inline(always)]
    pub fn pipeline_mut(&mut self) -> &mut BitcoinObservationPipeline {
        &mut self.pipeline
    }
}