use qtm_graph::graph::{
    frame::Direction,
};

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

    #[inline(always)]
    pub fn pipeline(&self) -> &BitcoinObservationPipeline {
        &self.pipeline
    }

    #[inline(always)]
    pub fn pipeline_mut(&mut self) -> &mut BitcoinObservationPipeline {
        &mut self.pipeline
    }
}