use std::{
    collections::{HashMap, HashSet},
    convert::TryFrom,
    error::Error,
    fs::{File, OpenOptions},
    io::{self, Write},
    sync::Arc,
    time::Duration,
};

use bitcoin::{
    block::{Header as BlockHeader, Version},
    hashes::{sha256, sha256d, Hash},
    pow::CompactTarget,
    psbt::Psbt,
    OutPoint, ScriptBuf, TxMerkleNode, Txid,
};
use futures_util::future::select_all;
use qp_hd::{
    commands::{
        bit_log_path,
        load_budget,
        load_outputs,
        load_psbt,
        substrate_root,
    },
    protocolvalue::Qtm,
    qp44::Flow,
    PersistedEvent,
};
use qtm_graph::graph::{
    frame::Direction,
    scale::Scale,
};
use quantom_value::{Heritage, QuantPerm};
use tokio::sync::Mutex;

use crate::{
    bit_block,
    bitcoin_observation_pipeline::{
        BitcoinObservationPipeline,
        CapturedFlow,
    },
    bitcoinclient::{
        BitcoinClientIdentity,
        BitcoinCoreClient,
    },
    bitcoinpayload::{BitcoinMempoolEntry, BitcoinPayload},
    broadcast::WirePacket,
    observestream::{
        BitcoinObservationSource,
        MempoolSpaceStream,
        MempoolStreamMode,
        ObservationResult,
        PipelineOutcome,
    },
    RenderState,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcoinHistoryEntry {
    pub tx_hash: Txid,
    pub height: i32,
}

/// Electrum blockchain.scripthash.listunspent response entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcoinUnspentEntry {
    pub tx_hash: Txid,
    pub tx_pos: u32,
    pub height: i32,
    pub value: u64,
}

/// Electrum blockchain.transaction.id_from_pos response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcoinTransactionMerkle {
    pub tx_hash: Txid,
    pub merkle: Vec<Txid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BitcoinTransactionIdFromPos {
    Transaction(Txid),
    Merkle(BitcoinTransactionMerkle),
}

/// Calculate a Bitcoin Merkle parent from two transaction hashes.
///
/// Bitcoin hashes are concatenated in their internal consensus byte
/// representation and hashed using double SHA-256.
#[inline]
fn bitcoin_merkle_parent(left: &Txid, right: &Txid) -> Txid {
    let mut bytes = [0u8; 64];

    bytes[..32].copy_from_slice(
        &left.to_raw_hash().to_byte_array(),
    );

    bytes[32..].copy_from_slice(
        &right.to_raw_hash().to_byte_array(),
    );

    Txid::from_raw_hash(sha256d::Hash::hash(&bytes))
}

/// Calculate the Bitcoin Merkle root and the sibling proof for one
/// transaction position.
///
/// The final hash at an odd-width level is duplicated, as required
/// by Bitcoin's Merkle-tree construction.
fn bitcoin_merkle_proof(
    txids: &[Txid],
    tx_pos: usize,
) -> io::Result<(Txid, Vec<Txid>)> {
    if txids.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "cannot calculate a Merkle tree for an empty block",
        ));
    }

    if tx_pos >= txids.len() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "transaction position {tx_pos} is outside the block transaction range 0..{}",
                txids.len()
            ),
        ));
    }

    let mut level = txids.to_vec();
    let mut position = tx_pos;
    let mut proof = Vec::new();

    while level.len() > 1 {
        let sibling_position = position ^ 1;

        // When the level has an odd number of hashes, the final
        // transaction hash is paired with itself.
        let sibling = level
            .get(sibling_position)
            .copied()
            .unwrap_or(level[position]);

        proof.push(sibling);

        let mut next_level =
            Vec::with_capacity((level.len() + 1) / 2);

        for pair in level.chunks(2) {
            let left = pair[0];

            let right = pair
                .get(1)
                .copied()
                .unwrap_or(left);

            next_level.push(
                bitcoin_merkle_parent(&left, &right),
            );
        }

        position /= 2;
        level = next_level;
    }

    Ok((level[0], proof))
}


pub struct BitcoinEventBlock {
    pub pipeline: BitcoinObservationPipeline,
    pub blockchain: Direction,

    bitcoin_client: Option<BitcoinCoreClient>,

    inbound: tokio::sync::mpsc::UnboundedReceiver<WirePacket>,
    inbound_packets: HashMap<OutPoint, WirePacket>,

    streams: Vec<MempoolSpaceStream>,
}

/// In-process runtime for one Bitcoin EventBlock.
///
/// Each runtime owns an independent log file for its substrate,
/// activation, network, and flow.
pub struct BitcoinEventBlockRuntime {
    pub event_block: Arc<Mutex<BitcoinEventBlock>>,
    substrate: String,
    flow: CapturedFlow,
    stream_modes: Vec<MempoolStreamMode>,
    log_file: File,
}

impl BitcoinEventBlockRuntime {
#[inline(always)]
pub fn flow(&self) -> CapturedFlow {
    self.flow
}
    /// Append a runtime message to this runtime's log.
    fn log_line(&mut self, message: impl AsRef<str>) {
        let message = message.as_ref();

        println!("{message}");

        let _ = writeln!(self.log_file, "{message}");
        let _ = self.log_file.flush();
    }

    /// Initialize the pipeline, EventBlock, and flow-specific log.
    pub fn initialize(
        activation: u64,
        substrate: String,
        network: String,
        flow: Flow,
    ) -> ObservationResult<Self> {
        let _ = rustls::crypto::ring::default_provider()
            .install_default();

        // Create the events lookup root before bit_log_path()
        // performs event_path_at_activation() and reads its entries.
        let events_root = substrate_root()
            .join(&substrate)
            .join("events");

        std::fs::create_dir_all(&events_root).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "failed to initialize substrate events directory {}: {}",
                    events_root.display(),
                    error,
                ),
            )
        })?;

        // Use the exact Flow supplied to initialize().
        // bit_log_path() creates the final log directory and file.
        let log_path = bit_log_path(
            &substrate,
            activation,
            &network,
            &flow,
        )
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "failed to resolve Bitcoin runtime log path for substrate={} activation={} network={}: {}",
                    substrate,
                    activation,
                    network,
                    error,
                ),
            )
        })?;

        // Open the helper-created file in append mode.
        let mut log_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "failed to initialize Bitcoin runtime log {}: {}",
                        log_path.display(),
                        error,
                    ),
                )
            })?;

        // Capture the original flow only after using it for path lookup.
        let captured_flow =
            BitcoinObservationPipeline::capture_flow(flow);

        writeln!(
            log_file,
            "bitcoin_runtime=initialized substrate={} activation={} network={} flow={:?}",
            substrate,
            activation,
            network,
            captured_flow,
        )?;

        log_file.flush()?;

        println!(
            "bitcoin_runtime=initialized substrate={} activation={} network={} flow={:?} log={}",
            substrate,
            activation,
            network,
            captured_flow,
            log_path.display(),
        );

        let mut pipeline = BitcoinObservationPipeline::new(
            activation,
            &substrate,
            &network,
        )?;

        pipeline
            .miner_mut()
            .submit(&substrate, activation)?;

        let transaction = pipeline
            .miner_mut()
            .take_transaction()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "miner did not retain its initial QuantumTransaction",
                )
            })?;

        let sender_heritage = match transaction.constant {
            PersistedEvent::Exile(event) => event.heritage,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "initial miner constant is not a pre-receive Exile event",
                )
                .into());
            }
        };

        let mut window = RenderState::window(substrate.clone());
        window.frames(sender_heritage, Scale::Global);

        let blockchain = window.direction.take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "RenderState did not initialize its blockchain direction",
            )
        })?;

        let event_block = BitcoinEventBlock::new(
            pipeline,
            blockchain,
        )?;

        Ok(Self {
            event_block: Arc::new(Mutex::new(event_block)),
            substrate,
            flow: captured_flow,
            stream_modes: vec![
                MempoolStreamMode::TransactionIds,
                MempoolStreamMode::FullTransactions,
            ],
            log_file,
        })
    }

    /// Run observations against the exact EventBlock exposed above.
    pub async fn run(mut self) -> ObservationResult<()> {
        loop {
            let stream_result = {
                let mut event_block =
                    self.event_block.lock().await;

                event_block
                    .stream(
                        &self.substrate,
                        self.flow.into_flow(),
                        &self.stream_modes,
                    )
                    .await
            };

            let outcome = match stream_result {
                Ok(outcome) => outcome,

                Err(error) => {
                    self.log_line(format!(
                        "bitcoin_runtime=error substrate={} error={}",
                        self.substrate,
                        error,
                    ));

                    return Err(error);
                }
            };

            match outcome {
                Ok(Some(_)) => {
                    self.log_line(format!(
                        "bitcoin_observation=processed substrate={}",
                        self.substrate,
                    ));
                }

                Ok(None) => {}

                Err(error) => {
                    let message = error.to_string();

                    if message.starts_with(
                        "submission budget exhausted:",
                    ) {
                        let (activation, network) = {
                            let guard =
                                self.event_block.lock().await;

                            (
                                guard.pipeline.activation(),
                                guard.pipeline.network().to_owned(),
                            )
                        };

                        self.log_line(format!(
                            "bitcoin_runtime=stopped reason=\"submission budget exhausted\" substrate={} activation={} network={} error={}",
                            self.substrate,
                            activation,
                            network,
                            message,
                        ));

                        return Ok(());
                    }

                    self.log_line(format!(
                        "bitcoin_runtime=error substrate={} error={}",
                        self.substrate,
                        message,
                    ));

                    return Err(Box::new(error));
                }
            }
        }
    }
}

impl BitcoinEventBlock {
    #[inline(always)]
    pub fn new(
        mut pipeline: BitcoinObservationPipeline,
        blockchain: Direction,
    ) -> io::Result<Self> {
        let inbound = pipeline
            .miner_mut()
            .take_inbound()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "inbound TCP receiver already taken",
                )
            })?;

        Ok(Self {
            pipeline,
            blockchain,
            bitcoin_client: None,
            inbound,
            inbound_packets: HashMap::new(),
            streams: Vec::new(),
        })
    }


    /// Establish and retain this EventBlock's Bitcoin Core connection.
    /// The identity is supplied by the caller so substrate, activation,
    /// network and flow are not inferred or hardcoded here.
    pub async fn connect_bitcoin_core(
        &mut self,
        identity: BitcoinClientIdentity,
        rpc_url: impl Into<String>,
        rpc_user: impl Into<String>,
        rpc_password: impl Into<String>,
    ) -> io::Result<()> {
        if self.bitcoin_client.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Bitcoin Core client is already connected to this EventBlock",
            ));
        }

        if identity.activation != self.pipeline.activation() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Bitcoin Core activation mismatch: identity={} EventBlock={}",
                    identity.activation,
                    self.pipeline.activation(),
                ),
            ));
        }

        if identity.network != self.pipeline.network() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Bitcoin Core network mismatch: identity={} EventBlock={}",
                    identity.network,
                    self.pipeline.network(),
                ),
            ));
        }

        if self.pipeline.miner().clip(&identity.substrate).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "active miner clip not found: substrate={}",
                    identity.substrate,
                ),
            ));
        }

        let client = BitcoinCoreClient::connect(
            identity.clone(),
            rpc_url,
            rpc_user,
            rpc_password,
        )
        .await
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!(
                    "Bitcoin Core connection failed for substrate={} activation={} network={} flow={}: {error}",
                    identity.substrate,
                    identity.activation,
                    identity.network,
                    identity.flow,
                ),
            )
        })?;

        let state = client.current_state();

        println!(
            "bitcoin_core=connected substrate={} activation={} network={} flow={} tip_height={} tip_hash={} candidate_height={} revision={}",
            identity.substrate,
            identity.activation,
            identity.network,
            identity.flow,
            state.tip.height,
            state.tip.hash,
            state.candidate_height,
            state.revision,
        );
        self.bitcoin_client = Some(client);
        Ok(())
    }

    /// Connect and retain one Mempool.space subscription.
    ///
    /// Each subscription belongs to this EventBlock. Duplicate
    /// subscription modes are not opened again.
    pub async fn connect_mempool_space(
        &mut self,
        source: BitcoinObservationSource,
        mode: MempoolStreamMode,
    ) -> io::Result<()> {
        if source.activation != self.pipeline.activation() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Mempool.space activation mismatch: source={} EventBlock={}",
                    source.activation,
                    self.pipeline.activation(),
                ),
            ));
        }

        if self
            .streams
            .iter()
            .any(|stream| stream.mode() == mode)
        {
            return Ok(());
        }

        let stream = MempoolSpaceStream::connect(source, mode)
            .await
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!(
                        "Mempool.space WebSocket connection failed for mode={mode:?}: {error}"
                    ),
                )
            })?;

        println!(
            "mempool_space=attached activation={} mode={mode:?}",
            source.activation,
        );

        self.streams.push(stream);

        Ok(())
    }

    #[inline(always)]
    pub fn bitcoin_client(&self) -> Option<&BitcoinCoreClient> {
        self.bitcoin_client.as_ref()
    }

    #[inline(always)]
    pub fn mempool_space_stream(
        &self,
    ) -> Option<&MempoolSpaceStream> {
        self.streams.first()
    }

    #[inline(always)]
    pub fn mempool_space_stream_mut(
        &mut self,
    ) -> Option<&mut MempoolSpaceStream> {
        self.streams.first_mut()
    }

    #[inline(always)]
    pub fn mempool_space_streams(
        &self,
    ) -> &[MempoolSpaceStream] {
        &self.streams
    }

    /// Run the EventBlock-owned Mempool.space observation streams.
    ///
    /// The EventBlock:
    /// - establishes any requested subscriptions not already connected;
    /// - waits for the next observation from its active subscriptions;
    /// - passes the observation into the existing settlement pipeline;
    /// - returns the original settlement outcome to the caller.
    ///
    /// The caller does not own a WebSocket or a stream client.
    pub async fn stream(
        &mut self,
        substrate: &str,
        flow: Flow,
        modes: &[MempoolStreamMode],
    ) -> ObservationResult<PipelineOutcome> {
        if modes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one Mempool.space stream mode is required",
            )
            .into());
        }

        let source = BitcoinObservationSource::mempool_space(
            self.pipeline.activation(),
        );

        for mode in modes.iter().copied() {
            self.connect_mempool_space(source, mode)
                .await?;
        }

        if self.streams.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "EventBlock has no active Mempool.space subscriptions",
            )
            .into());
        }

        // Wait on every active subscription concurrently. Only the
        // winning stream is subsequently borrowed for processing.
        let (stream_index, observation) = {
            let futures = self
                .streams
                .iter_mut()
                .enumerate()
                .map(|(index, stream)| {
                    Box::pin(async move {
                        (index, stream.next_observation().await)
                    })
                })
                .collect::<Vec<_>>();

            let ((index, observation), _, remaining) =
                select_all(futures).await;

            drop(remaining);

            (index, observation)
        };

        let observation = observation?;

        let outcome = self.streams[stream_index]
            .process_observation(
                substrate,
                &mut self.pipeline,
                observation,
                flow,
            )
            .await;

        Ok(outcome)
    }

    #[inline(always)]
    pub fn blockchain(&self) -> &Direction {
        &self.blockchain
    }

    #[inline(always)]
    pub fn blockchain_headers(&self) -> &Heritage {
        &self.blockchain.event.heritage
    }

    #[inline(always)]
    pub fn blockchain_state(&self) -> &QuantPerm {
        &self.blockchain.event.heritage.state
    }

    /// QTM block height.
    ///
    /// Each blockchain state identifies its block through activations.
    #[inline(always)]
    pub fn blockchain_height(&self) -> u64 {
        self.blockchain_state().activations()
    }

    #[inline(always)]
    pub fn blockchain_coordinate(&self) -> [u8; 32] {
        Qtm::derive_coordinate(self.blockchain_state())
    }

    #[inline(always)]
    pub fn blockchain_commitment(&self) -> [u8; 32] {
        Qtm::economy(&self.blockchain.event.heritage).commitment
    }

    #[inline(always)]
    pub fn previous_eventblock_activation(&self) -> u64 {
        let transaction = self
            .pipeline
            .miner()
            .transaction
            .as_ref()
            .expect("miner transaction not initialized");

        match &transaction.constant {
            PersistedEvent::Exile(event) => {
                event.heritage.state.activations()
            }
            PersistedEvent::Transit(_) => {
                unreachable!("miner transaction constant must be Exile")
            }
        }
    }

    #[inline(always)]
    pub fn previous_eventblock_commitment(&self) -> [u8; 32] {
        let transaction = self
            .pipeline
            .miner()
            .transaction
            .as_ref()
            .expect("miner transaction not initialized");

        match &transaction.constant {
            PersistedEvent::Exile(event) => {
                Qtm::economy(&event.heritage).commitment
            }
            PersistedEvent::Transit(_) => {
                unreachable!("miner transaction constant must be Exile")
            }
        }
    }

    pub fn blockchain_public_key_hash(
        &self,
    ) -> Result<bitcoin::WPubkeyHash, Box<dyn Error + Send + Sync>> {
        let (_, public_key_hash) =
            bit_block::derive_public_key(self.blockchain_coordinate())?;

        Ok(public_key_hash)
    }

    pub fn blockchain_script_pubkey(
        &self,
    ) -> Result<ScriptBuf, Box<dyn Error + Send + Sync>> {
        let public_key_hash = self.blockchain_public_key_hash()?;
        Ok(ScriptBuf::new_p2wpkh(&public_key_hash))
    }

    pub fn blockchain_scripthash(
        &self,
    ) -> Result<[u8; 32], Box<dyn Error + Send + Sync>> {
        let script = self.blockchain_script_pubkey()?;

        let mut hash =
            sha256::Hash::hash(script.as_bytes()).to_byte_array();

        hash.reverse();

        Ok(hash)
    }

    /// Electrum:
    /// blockchain.transaction.id_from_pos(height, tx_pos, merkle)
    ///
    /// The active QTM block height is blockchain_state().activations().
    ///
    /// Persisted submission units are read in ascending order. Their
    /// transaction IDs form the ordered transaction list for this block.
    ///
    /// When merkle is false, returns only the transaction ID.
    ///
    /// When merkle is true, calculates the Bitcoin Merkle tree from
    /// those transaction IDs and returns the requested transaction's
    /// sibling hashes.
    pub fn blockchain_transaction_id_from_pos(
        &self,
        substrate: &str,
        height: u64,
        tx_pos: u32,
        merkle: bool,
    ) -> io::Result<BitcoinTransactionIdFromPos> {
        let block_height = self.blockchain_height();

        if height != block_height {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "block height {height} does not match active QTM block height {block_height}"
                ),
            ));
        }

        let activation = self.pipeline.activation();
        let network = self.pipeline.network();

        let budget = load_budget(
            substrate,
            activation,
            network,
        )?;

        let position = usize::try_from(tx_pos).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "transaction position does not fit usize",
            )
        })?;

        let mut txids = Vec::new();

        // The persisted block transaction list is ordered by its
        // zero-based submission index.
        for unit in 0..=budget.max_events {
            let psbt_bytes = load_psbt(
                substrate,
                activation,
                network,
                unit,
            )?;

            let psbt = Psbt::deserialize(&psbt_bytes).map_err(
                |error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "failed to deserialize PSBT for block transaction position {unit}: {error}"
                        ),
                    )
                },
            )?;

            txids.push(psbt.unsigned_tx.compute_txid());
        }

        let tx_hash = txids
            .get(position)
            .copied()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "transaction position {tx_pos} does not exist at block height {height}"
                    ),
                )
            })?;

        if !merkle {
            return Ok(
                BitcoinTransactionIdFromPos::Transaction(tx_hash),
            );
        }

        let (_merkle_root, proof) =
            bitcoin_merkle_proof(&txids, position)?;

        Ok(
            BitcoinTransactionIdFromPos::Merkle(
                BitcoinTransactionMerkle {
                    tx_hash,
                    merkle: proof,
                },
            ),
        )
    }

    /// Merkle root for this EventBlock's indexed Bitcoin submissions.
    ///
    /// Submission indices are read in ascending order over the inclusive
    /// persisted budget range 0..=max_events.
    pub fn bitcoin_block_merkle_root(
        &self,
        substrate: &str,
    ) -> io::Result<TxMerkleNode> {
        let activation = self.pipeline.activation();
        let network = self.pipeline.network();

        let budget = load_budget(
            substrate,
            activation,
            network,
        )?;

        let mut txids = Vec::new();

        for submission in 0..=budget.max_events {
            let psbt_bytes = load_psbt(
                substrate,
                activation,
                network,
                submission,
            )?;

            let psbt = Psbt::deserialize(&psbt_bytes).map_err(
                |error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "failed to deserialize PSBT for submission {submission}: {error}"
                        ),
                    )
                },
            )?;

            txids.push(psbt.unsigned_tx.compute_txid());
        }

        let (root, _) = bitcoin_merkle_proof(&txids, 0)?;

        Ok(TxMerkleNode::from_raw_hash(
            root.to_raw_hash(),
        ))
    }

    /// Construct a new Bitcoin header for this EventBlock.
    ///
    /// This is a creation-time operation only. The retained Bitcoin Core
    /// client's tip is captured as the parent hash and must not be fetched
    /// again when this EventBlock is retrieved through Electrum.
    ///
    /// Timestamp is derived from the Direction's EventMap runtime.
    /// The Merkle root comes from this EventBlock's indexed submissions.
    pub fn create_bitcoin_block_header(
        &self,
        version: Version,
        bits: CompactTarget,
        nonce: u32,
    ) -> io::Result<BlockHeader> {
        let bitcoin_client = self
            .bitcoin_client
            .as_ref()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "Bitcoin Core client is not connected to this EventBlock",
                )
            })?;

        let current_tip = bitcoin_client
            .refresh_tip()
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("failed to fetch Bitcoin Core tip: {error}"),
                )
            })?;

        let time = self
            .blockchain
            .event
            .runtime()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "EventMap runtime precedes UNIX epoch: {error}"
                    ),
                )
            })?
            .as_secs();

        let time = u32::try_from(time).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "EventMap runtime does not fit Bitcoin header timestamp",
            )
        })?;

        let substrate = self
            .pipeline
            .miner()
            .clips()
            .first()
            .filter(|clip| {
                clip.activation == self.pipeline.activation()
            })
            .map(|clip| clip.substrate.as_str())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "active miner clip not found for this EventBlock",
                )
            })?;

        let merkle_root =
            self.bitcoin_block_merkle_root(substrate)?;

        Ok(BlockHeader {
            version,
            prev_blockhash: current_tip.hash,
            merkle_root,
            time,
            bits,
            nonce,
        })
    }

    pub fn blockchain_scripthash_get_balance(
        &self,
        substrate: &str,
    ) -> io::Result<u128> {
        let activation = self.pipeline.activation();
        let network = self.pipeline.network();

        let budget = load_budget(
            substrate,
            activation,
            network,
        )?;

        let script = self
            .blockchain_script_pubkey()
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Bitcoin script derivation failed: {error}"
                    ),
                )
            })?;

        let target_script = script.as_bytes();
        let mut balance = 0u128;

        for unit in 0..=budget.max_events {
            for output in load_outputs(
                substrate,
                activation,
                network,
                unit,
            )? {
                if output.script_pubkey.as_slice() != target_script {
                    continue;
                }

                balance = balance
                    .checked_add(u128::from(output.value))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Bitcoin script balance overflow",
                        )
                    })?;
            }
        }

        Ok(balance)
    }

    pub fn blockchain_scripthash_get_history(
        &self,
        substrate: &str,
    ) -> io::Result<Vec<BitcoinHistoryEntry>> {
        let activation = self.pipeline.activation();
        let network = self.pipeline.network();

        let budget = load_budget(
            substrate,
            activation,
            network,
        )?;

        let height = i32::try_from(self.blockchain_height())
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "QTM activation does not fit Electrum history height",
                )
            })?;

        let script = self
            .blockchain_script_pubkey()
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Bitcoin script derivation failed: {error}"
                    ),
                )
            })?;

        let target_script = script.as_bytes();
        let mut history = Vec::new();

        for unit in 0..=budget.max_events {
            let psbt_bytes = load_psbt(
                substrate,
                activation,
                network,
                unit,
            )?;

            let psbt =
                Psbt::deserialize(&psbt_bytes).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "failed to deserialize PSBT for submission {unit}: {error}"
                        ),
                    )
                })?;

            let transaction = &psbt.unsigned_tx;

            let receives_script =
                transaction.output.iter().any(|output| {
                    output.script_pubkey.as_bytes() == target_script
                });

            let spends_script = psbt
                .inputs
                .iter()
                .enumerate()
                .any(|(input_index, psbt_input)| {
                    let Some(tx_input) =
                        transaction.input.get(input_index)
                    else {
                        return false;
                    };

                    let spends_witness_output = psbt_input
                        .witness_utxo
                        .as_ref()
                        .map(|previous_output| {
                            previous_output.script_pubkey.as_bytes()
                                == target_script
                        })
                        .unwrap_or(false);

                    if spends_witness_output {
                        return true;
                    }

                    psbt_input
                        .non_witness_utxo
                        .as_ref()
                        .and_then(|previous_tx| {
                            previous_tx.output.get(
                                tx_input.previous_output.vout as usize,
                            )
                        })
                        .map(|previous_output| {
                            previous_output.script_pubkey.as_bytes()
                                == target_script
                        })
                        .unwrap_or(false)
                });

            if receives_script || spends_script {
                history.push(BitcoinHistoryEntry {
                    tx_hash: transaction.compute_txid(),
                    height,
                });
            }
        }

        Ok(history)
    }

    /// Electrum: blockchain.scripthash.get_mempool
    ///
    /// Returns unconfirmed transactions that either:
    /// - create an output for this script, or
    /// - spend an output previously created for this script.
    ///
    /// The internal QTM fee mass is converted to satoshis using
    /// BitcoinPayload::replay_sat().
    pub fn blockchain_scripthash_get_mempool(
        &self,
        substrate: &str,
    ) -> io::Result<Vec<BitcoinMempoolEntry>> {
        let activation = self.pipeline.activation();
        let network = self.pipeline.network();

        let budget = load_budget(
            substrate,
            activation,
            network,
        )?;

        let script = self
            .blockchain_script_pubkey()
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Bitcoin script derivation failed: {error}"
                    ),
                )
            })?;

        let target_script = script.as_bytes();

        if self.pipeline.miner().clip(substrate).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("active miner clip not found: {substrate}"),
            ));
        }

        let mempool = self.pipeline.miner().mempool();

        let mut target_outpoints =
            HashSet::<OutPoint>::new();

        for unit in 0..=budget.max_events {
            let psbt_bytes = load_psbt(
                substrate,
                activation,
                network,
                unit,
            )?;

            let psbt =
                Psbt::deserialize(&psbt_bytes).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "failed to deserialize PSBT for submission {unit}: {error}"
                        ),
                    )
                })?;

            let transaction = &psbt.unsigned_tx;
            let txid = transaction.compute_txid();

            for (vout, output) in transaction.output.iter().enumerate() {
                if output.script_pubkey.as_bytes() == target_script {
                    let vout = u32::try_from(vout).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Bitcoin output index does not fit u32",
                        )
                    })?;

                    target_outpoints.insert(
                        OutPoint::new(txid, vout),
                    );
                }
            }
        }

        for (txid, entry) in &mempool.transactions {
            for output in &entry.payload.outputs {
                if output.script_pubkey.as_bytes() == target_script {
                    target_outpoints.insert(
                        OutPoint::new(*txid, output.vout),
                    );
                }
            }
        }

        let mut entries = Vec::new();

        for (txid, mempool_entry) in &mempool.transactions {
            let receives_script = mempool_entry
                .payload
                .outputs
                .iter()
                .any(|output| {
                    output.script_pubkey.as_bytes() == target_script
                });

            let spends_script = mempool_entry
                .payload
                .inputs
                .iter()
                .any(|input| {
                    input.outpoint().is_ok_and(|outpoint| {
                        target_outpoints.contains(&outpoint)
                    })
                });
            if !receives_script && !spends_script {
                continue;
            }

            let fee_mass =
                u64::try_from(mempool_entry.fee_mass).map_err(
                    |_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "mempool fee mass for transaction {txid} exceeds u64"
                            ),
                        )
                    },
                )?;

            entries.push(BitcoinMempoolEntry {
                tx_hash: *txid,
                height: -1,
                fee: BitcoinPayload::replay_sat(fee_mass),
            });
        }

        entries.sort_by_key(|entry| entry.tx_hash);

        Ok(entries)
    }

    /// Electrum: blockchain.scripthash.listunspent
    ///
    /// Lists every unspent output paying to this script across the
    /// persisted PSBT submissions in the inclusive budget range.
    ///
    /// Outputs spent by any input in the scanned submissions are excluded.
    pub fn blockchain_scripthash_list_unspent(
        &self,
        substrate: &str,
    ) -> io::Result<Vec<BitcoinUnspentEntry>> {
        let activation = self.pipeline.activation();
        let network = self.pipeline.network();

        let budget = load_budget(
            substrate,
            activation,
            network,
        )?;

        let script = self
            .blockchain_script_pubkey()
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Bitcoin script derivation failed: {error}"
                    ),
                )
            })?;

        let target_script = script.as_bytes();

        let mut spent_outpoints =
            HashSet::<OutPoint>::new();

        let mut candidates =
            Vec::<BitcoinUnspentEntry>::new();

        for unit in 0..=budget.max_events {
            let psbt_bytes = load_psbt(
                substrate,
                activation,
                network,
                unit,
            )?;

            let psbt =
                Psbt::deserialize(&psbt_bytes).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "failed to deserialize PSBT for submission {unit}: {error}"
                        ),
                    )
                })?;

            let transaction = &psbt.unsigned_tx;
            let txid = transaction.compute_txid();

            for input in &transaction.input {
                spent_outpoints.insert(input.previous_output);
            }

            for (vout, output) in transaction.output.iter().enumerate() {
                if output.script_pubkey.as_bytes() != target_script {
                    continue;
                }

                let tx_pos = u32::try_from(vout).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Bitcoin output index does not fit u32",
                    )
                })?;

                candidates.push(BitcoinUnspentEntry {
                    tx_hash: txid,
                    tx_pos,
                    height: 0,
                    value: output.value.to_sat(),
                });
            }
        }

        let mut unspent = candidates
            .into_iter()
            .filter(|output| {
                !spent_outpoints.contains(&OutPoint::new(
                    output.tx_hash,
                    output.tx_pos,
                ))
            })
            .collect::<Vec<_>>();

        unspent.sort_by(|left, right| {
            left.tx_hash
                .cmp(&right.tx_hash)
                .then_with(|| left.tx_pos.cmp(&right.tx_pos))
        });

        Ok(unspent)
    }

    /// Electrum:
    /// blockchain.transaction.broadcast(raw_tx)
    ///
    /// The supplied raw transaction is accepted only when every output
    /// is corroborated by the miner's inbound WirePacket stream.
    ///
    /// Each inbound packet carries its authoritative OutPoint.
    /// The transaction's txid and output index are used to match it.
    ///
    /// The actual relay is performed by the Electrum broadcaster.
    /// Returns the accepted transaction ID.
    pub async fn blockchain_transaction_broadcast(
        &mut self,
        raw_tx: &str,
    ) -> io::Result<Txid> {
        if raw_tx.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "raw Bitcoin transaction is empty",
            ));
        }

        let raw_bytes = hex::decode(raw_tx).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid raw transaction hex: {error}"),
            )
        })?;

        let transaction: bitcoin::Transaction =
            bitcoin::consensus::deserialize(&raw_bytes).map_err(
                |error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid Bitcoin transaction: {error}"),
                    )
                },
            )?;

        // Outputs must exist because inbound corroboration is output-based.
        if transaction.output.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Bitcoin transaction has no outputs to corroborate",
            ));
        }

        let txid = transaction.compute_txid();

        // BitcoinEventBlock exclusively owns the taken inbound receiver.
        // Borrow the receiver and packet cache independently.
        let Self {
            inbound: receiver,
            inbound_packets,
            ..
        } = self;

        // Corroborate every transaction output against its inbound OutPoint.
        for (vout, output) in transaction.output.iter().enumerate() {
            let vout = u32::try_from(vout).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Bitcoin output index exceeds u32",
                )
            })?;

            let outpoint = OutPoint::new(txid, vout);

            // Reuse an already received packet for this OutPoint.
            let packet = if let Some(packet) =
                inbound_packets.remove(&outpoint)
            {
                packet
            } else {
                // Wait for the corresponding authoritative inbound packet.
                tokio::time::timeout(
                    Duration::from_secs(5),
                    async {
                        loop {
                            let packet = receiver.recv().await.ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "miner inbound packet channel disconnected",
                                )
                            })?;

                            // Match by the packet's actual OutPoint.
                            if packet.outpoint == outpoint {
                                return Ok::<WirePacket, io::Error>(packet);
                            }

                            // Reject contradictory output metadata for this txid.
                            if packet.txid() == txid {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "unexpected inbound output index {} for transaction {}",
                                        packet.vout(),
                                        txid,
                                    ),
                                ));
                            }

                            // Preserve packets belonging to other transactions.
                            inbound_packets.insert(
                                packet.outpoint,
                                packet,
                            );
                        }
                    },
                )
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "timed out waiting for inbound OutPoint {}:{}",
                            txid,
                            vout,
                        ),
                    )
                })??
            };

            // Verify the packet's output against the supplied transaction.
            Self::verify_broadcast_packet(
                &packet,
                output.value.to_sat(),
                &output.script_pubkey,
            )?;
        }

        // Every transaction output has now been corroborated by inbound data.
        // Relay the original signed transaction through Electrum.
        let accepted_txid =
            crate::broadcast::blockchain_transaction_broadcast(raw_tx)
                .await
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::Other,
                        format!(
                            "Electrum transaction broadcast failed: {error}"
                        ),
                    )
                })?;

        if accepted_txid != txid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Electrum returned transaction ID {}, expected {}",
                    accepted_txid,
                    txid,
                ),
            ));
        }

        println!(
            "electrum_index=broadcast_accepted txid={} outputs={}",
            txid,
            transaction.output.len(),
        );

        Ok(txid)
    }

    /// Verifies that an inbound miner packet describes the exact
    /// corresponding output in the signed transaction.
    #[inline]
    fn verify_broadcast_packet(
        packet: &WirePacket,
        expected_value: u64,
        expected_script: &ScriptBuf,
    ) -> io::Result<()> {
        if packet.value != expected_value {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "inbound output value mismatch: txid={} vout={} expected={} received={}",
                    packet.txid(),
                    packet.vout(),
                    expected_value,
                    packet.value,
                ),
            ));
        }

        if packet.script_pubkey != *expected_script {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "inbound output script mismatch: txid={} vout={}",
                    packet.txid(),
                    packet.vout(),
                ),
            ));
        }

        Ok(())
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
