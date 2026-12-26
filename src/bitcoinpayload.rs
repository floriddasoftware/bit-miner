use std::{
    collections::HashMap,
    str::FromStr,
    sync::{OnceLock, RwLock},
};

use bitcoin::Txid;

use bit_miner::{
    bitcoinpayload::{
        BitcoinMempool,
        BitcoinPayload,
        MempoolEntry,
    },
    sharedtypes::{
        Authorization,
        AuthorizationState,
        SettlementRequest,
        SettlementState,
    },
};

use qtm_graph::graph::{
    frame::{Depth, Direction},
    Scale,
};

use quantom_value::Heritage;

pub enum PayloadKind {
    Bitcoin(BitcoinPayload),
}

pub struct AuthorizedPayload {
    pub authorization: Authorization,
    pub request: Option<SettlementRequest>,
    pub authorization_state: AuthorizationState,
    pub settlement_state: SettlementState,
}

impl AuthorizedPayload {
    #[inline(always)]
    pub fn new(authorization: Authorization) -> Self {
        Self {
            authorization,
            request: None,
            authorization_state: AuthorizationState::Authorized,
            settlement_state: SettlementState::Pending,
        }
    }

    #[inline(always)]
    pub fn carried(&self) -> bool {
        self.request.is_some()
    }

    #[inline(always)]
    pub fn attach_request(&mut self, request: SettlementRequest) {
        self.request = Some(request);
    }
}

/// Owns the authentic event direction and its associated depth.
pub struct EventPayload {
    pub direction: Direction,
    pub depth: Depth,
}

impl EventPayload {
    #[inline(always)]
    pub fn from_heritage(
        heritage: Heritage,
        depth: Depth,
        scale: Scale,
    ) -> Self {
        Self {
            direction: Direction::from_heritage(heritage, scale),
            depth,
        }
    }

    #[inline(always)]
    pub fn event(&self) -> &qtm_graph::graph::frame::EventMap {
        self.direction.event()
    }

    #[inline(always)]
    pub fn path(&self) -> &str {
        self.depth.path()
    }

    #[inline(always)]
    pub fn depth(&self) -> &Depth {
        &self.depth
    }
}

/// Shared Bitcoin mempools retained independently of observation runtimes.
///
/// The key includes the complete runtime scope.
type BitcoinMempoolKey = (String, u64, String, String);

static BITCOIN_MEMPOOLS: OnceLock<
    RwLock<HashMap<BitcoinMempoolKey, BitcoinMempool>>,
> = OnceLock::new();

#[inline]
fn bitcoin_mempools(
) -> &'static RwLock<HashMap<BitcoinMempoolKey, BitcoinMempool>> {
    BITCOIN_MEMPOOLS.get_or_init(|| {
        RwLock::new(HashMap::new())
    })
}

/// Stores a runtime's latest Bitcoin mempool snapshot.
pub fn store_bitcoin_mempool(
    substrate: impl Into<String>,
    activation: u64,
    network: impl Into<String>,
    flow: impl Into<String>,
    mempool: BitcoinMempool,
) {
    let key = (
        substrate.into(),
        activation,
        network.into(),
        flow.into(),
    );

    let mut mempools = bitcoin_mempools()
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    mempools.insert(key, mempool);
}

/// Loads a retained Bitcoin mempool snapshot.
pub fn load_bitcoin_mempool(
    substrate: &str,
    activation: u64,
    network: &str,
    flow: &str,
) -> Option<BitcoinMempool> {
    let key = (
        substrate.to_owned(),
        activation,
        network.to_owned(),
        flow.to_owned(),
    );

    let mempools = bitcoin_mempools()
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    mempools.get(&key).cloned()
}

/// Removes a retained snapshot for one exact runtime scope.
pub fn remove_bitcoin_mempool(
    substrate: &str,
    activation: u64,
    network: &str,
    flow: &str,
) -> Option<BitcoinMempool> {
    let key = (
        substrate.to_owned(),
        activation,
        network.to_owned(),
        flow.to_owned(),
    );

    let mut mempools = bitcoin_mempools()
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    mempools.remove(&key)
}

/// Derives a Bitcoin transaction ID from its string representation
/// and searches an existing mempool using BitcoinMempool::get().
///
/// Returns an independent transaction entry.
#[inline]
pub fn find_bitcoin_transaction(
    mempool: &BitcoinMempool,
    txid: &str,
) -> Option<MempoolEntry> {
    let txid = Txid::from_str(txid).ok()?;

    mempool.get(&txid).cloned()
}

/// Searches a retained mempool snapshot by transaction ID.
///
/// This does not clone the entire mempool. Only the matching
/// MempoolEntry is cloned while the registry read lock is held.
pub fn load_bitcoin_transaction(
    substrate: &str,
    activation: u64,
    network: &str,
    flow: &str,
    txid: &str,
) -> Option<MempoolEntry> {
    let txid = Txid::from_str(txid).ok()?;

    let key = (
        substrate.to_owned(),
        activation,
        network.to_owned(),
        flow.to_owned(),
    );

    let mempools = bitcoin_mempools()
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    mempools
        .get(&key)?
        .get(&txid)
        .cloned()
}