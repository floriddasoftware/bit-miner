use std::io;

use qtm_graph::graph::{
    frame::{Depth, Direction},
    scale::Scale,
};
use quantom_value::{Heritage, QuantPerm, Retain};

use qp_hd::{PersistedEvent, QuantumTransaction};

use crate::broadcast::Broadcaster;

pub struct ActiveClip {
    pub substrate: String,
    pub activation: u64,
}

pub struct Miner {
    pub clips: Vec<ActiveClip>,
    pub broadcaster: Broadcaster,
    pub transaction: Option<QuantumTransaction>,
}

fn not_found(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, message)
}

impl Miner {
    #[inline(always)]
    pub fn new(clip: ActiveClip) -> Self {
        println!(
            "⚡ Miner online substrate={} activation={}",
            clip.substrate, clip.activation,
        );

        Self {
            clips: vec![clip],
            broadcaster: Broadcaster::init(),
            transaction: None,
        }
    }

    #[inline(always)]
    pub fn clips(&self) -> &[ActiveClip] {
        &self.clips
    }

    #[inline(always)]
    pub fn clip(&self, substrate: &str) -> Option<&ActiveClip> {
        self.clips.iter().find(|clip| clip.substrate == substrate)
    }

    #[inline(always)]
    pub fn realize_depth(
        manifold: &QuantPerm,
        depth: &Depth,
    ) -> Retain {
        Direction::realize_depth(manifold, depth)
    }

    #[inline(always)]
    pub fn deep(
        manifold: &QuantPerm,
        depth: &Depth,
    ) -> Retain {
        Self::realize_depth(manifold, depth)
    }

    #[inline(always)]
    pub fn transit(
        manifold: QuantPerm,
        depth: &Depth,
        provided_seed: Option<&[u8]>,
    ) -> Heritage {
        Direction::transit(manifold, depth, provided_seed)
    }

    #[inline(always)]
    pub fn exile(manifold: QuantPerm) -> Heritage {
        Direction::exile(manifold)
    }

    #[inline(always)]
    pub fn direction(
        heritage: Heritage,
        scale: Scale,
    ) -> Direction {
        Direction::new(heritage, scale)
    }

    #[inline(always)]
    pub fn transaction(&self) -> Option<&QuantumTransaction> {
        self.transaction.as_ref()
    }

    #[inline(always)]
    pub fn constant(&self) -> Option<&PersistedEvent> {
        self.transaction
            .as_ref()
            .map(|transaction| &transaction.constant)
    }

    pub fn submit(
        &mut self,
        substrate: &str,
        activation: u64,
        manifold: QuantPerm,
        depth: &Depth,
        provided_seed: Option<&[u8]>,
    ) -> Result<(Heritage, &PersistedEvent), io::Error> {
        self.clip(substrate).ok_or_else(|| {
            not_found(format!("active clip not found: {substrate"))
        })?;

        // Miner owns the QuantumTransaction and its resolved constant.
        self.transaction = Some(
            QuantumTransaction::send(
                substrate,
                activation,
            ),
        );

        let constant = &self
            .transaction
            .as_ref()
            .expect("transaction initialized")
            .constant;

        if !matches!(constant, PersistedEvent::Exile(_)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "submission root must resolve to an exile constant",
            ));
        }

        let heritage = Self::transit(
            manifold,
            depth,
            provided_seed,
        );

        Ok((heritage, constant))
    }
}
