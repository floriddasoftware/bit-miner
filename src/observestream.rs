use std::{
    collections::{HashMap, HashSet, VecDeque},
    error::Error,
    fs,
    io,
    path::PathBuf,
    str::FromStr,
    sync::{Arc, Mutex, OnceLock},
};

use bitcoin::{ScriptBuf, Transaction, Txid};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::net::TcpStream;
use tokio_tungstenite::{
    connect_async,
    tungstenite::Message,
    MaybeTlsStream,
    WebSocketStream,
};

use qp_hd::{
    commands::{
        load_budget,
        persist_input,
        persist_outputs,
        persist_psbt,
        persist_wirepackets,
        substrate_root,
        wirepackets_file_path,
        wirepackets_path,
    },
    pathsregistry::CoinType,
    qp44::Flow,
    PersistedEvent,
};

use qtm_graph::graph::scale::Scale;

use crate::{
    bitcoinevent_block::BitcoinEventBlock,
    bitcoinclient::{
        BitcoinClientIdentity,
        BitcoinCoreClient,
        BitcoinMiningState,
    },
    broadcast::{FinalizedSettlement, WirePacket},
    observebitcointransaction::ObservedBitcoinTransaction,
    settlement::{ConfirmationReport, SettlementError},
    sharedtypes::AuthorizationState,
    BitcoinObservationPipeline,
    CapturedFlow,
    RenderState,
};

pub type Blockchain = CoinType;

pub type ObservationResult<T> =
    Result<T, Box<dyn Error + Send + Sync>>;

pub type PipelineOutcome = Result<
    Option<(
        FinalizedSettlement,
        ObservedBitcoinTransaction,
        u128,
        [u8; 32],
        u64,
        ConfirmationReport,
    )>,
    SettlementError,
>;

const MEMPOOL_SPACE_WS: &str =
    "wss://mempool.space/api/v1/ws";

const MEMPOOL_SPACE_API: &str =
    "https://mempool.space/api";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlockchainStream {
    Transactions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BitcoinObservationMode {
    WebSocket,
    Substrate,
    BitcoinCoreTemplate,
    Bitfeed,
    MempoolSpace,
    Electrum,
    Blockstream,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MempoolStreamMode {
    TransactionIds,
    FullTransactions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BitcoinObservationSource {
    pub activation: u64,
    pub mode: BitcoinObservationMode,
}

impl BitcoinObservationSource {
    #[inline(always)]
    pub const fn new(
        activation: u64,
        mode: BitcoinObservationMode,
    ) -> Self {
        Self {
            activation,
            mode,
        }
    }

    #[inline(always)]
    pub const fn mempool_space(
        activation: u64,
    ) -> Self {
        Self::new(
            activation,
            BitcoinObservationMode::MempoolSpace,
        )
    }

    #[inline(always)]
    pub const fn bitcoin_core_template(
        activation: u64,
    ) -> Self {
        Self::new(
            activation,
            BitcoinObservationMode::BitcoinCoreTemplate,
        )
    }

    #[inline(always)]
    pub const fn substrate(
        activation: u64,
    ) -> Self {
        Self::new(
            activation,
            BitcoinObservationMode::Substrate,
        )
    }
}

#[derive(Clone, Debug)]
pub enum BitcoinObservation {
    Artifact {
        transaction: Transaction,
        source: BitcoinObservationSource,
    },

    Finalized {
        transaction: Transaction,
        source: BitcoinObservationSource,
    },
}

impl BitcoinObservation {
    #[inline(always)]
    pub const fn stream(&self) -> BlockchainStream {
        BlockchainStream::Transactions
    }

    #[inline(always)]
    pub const fn blockchain(&self) -> Blockchain {
        Blockchain::Bitcoin
    }

    #[inline(always)]
    pub const fn source(
        &self,
    ) -> BitcoinObservationSource {
        match self {
            Self::Artifact { source, .. } => *source,
            Self::Finalized { source, .. } => *source,
        }
    }

    #[inline(always)]
    pub const fn is_finalized(&self) -> bool {
        matches!(self, Self::Finalized { .. })
    }

    #[inline(always)]
    pub fn transaction(&self) -> &Transaction {
        match self {
            Self::Artifact { transaction, .. } => transaction,
            Self::Finalized { transaction, .. } => transaction,
        }
    }
}

pub struct BitcoinCoreTemplateStream {
    pub source: BitcoinObservationSource,
    pub client: Arc<BitcoinCoreClient>,
    state: tokio::sync::watch::Receiver<BitcoinMiningState>,
    pending: VecDeque<BitcoinObservation>,
    seen: HashSet<Txid>,
    revision: u64,
}

impl BitcoinCoreTemplateStream {
    pub async fn connect(
        source: BitcoinObservationSource,
        identity: BitcoinClientIdentity,
        rpc_url: impl Into<String>,
        rpc_user: impl Into<String>,
        rpc_password: impl Into<String>,
    ) -> ObservationResult<Self> {
        if source.mode != BitcoinObservationMode::BitcoinCoreTemplate {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Bitcoin Core template connection requires BitcoinCoreTemplate mode; received {:?}",
                    source.mode,
                ),
            )
            .into());
        }

        if identity.activation != source.activation {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Bitcoin Core identity activation mismatch: identity={} source={}",
                    identity.activation,
                    source.activation,
                ),
            )
            .into());
        }

        let client = Arc::new(
            BitcoinCoreClient::connect(
                identity,
                rpc_url,
                rpc_user,
                rpc_password,
            )
            .await?,
        );

        let state = client.subscribe();
        let revision = client.current_state().revision;

        let mut stream = Self {
            source,
            client,
            state,
            pending: VecDeque::new(),
            seen: HashSet::new(),
            revision: u64::MAX,
        };

        stream.collect_template()?;
        stream.revision = revision;

        Ok(stream)
    }

    #[inline(always)]
    pub fn client(&self) -> &Arc<BitcoinCoreClient> {
        &self.client
    }

    #[inline(always)]
    pub fn source(&self) -> BitcoinObservationSource {
        self.source
    }

    pub async fn next_observation(
        &mut self,
    ) -> ObservationResult<BitcoinObservation> {
        loop {
            if let Some(observation) = self.pending.pop_front() {
                return Ok(observation);
            }

            self.state.changed().await.map_err(|error| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!(
                        "Bitcoin Core template subscription closed: {error}"
                    ),
                )
            })?;

            self.collect_template()?;
        }
    }

    
fn collect_template(
    &mut self,
) -> ObservationResult<()> {
    let state = self.client.current_state();

    if state.revision == self.revision {
        return Ok(());
    }

    let template = state.template.as_ref();

    for entry in &template.transactions {
        let transaction = entry.transaction()?;
        let txid = transaction.compute_txid();

        if !self.seen.insert(txid) {
            continue;
        }

        self.pending.push_back(
            BitcoinObservation::Artifact {
                transaction,
                source: self.source,
            },
        );
    }

    self.revision = state.revision;

    println!(
        "bitcoin_core_template=observed activation={} candidate_height={} revision={} transactions={} pending={}",
        self.source.activation,
        state.candidate_height,
        state.revision,
        template.transactions.len(),
        self.pending.len(),
    );

    Ok(())
 }
}

pub struct MempoolSpaceStream {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    client: reqwest::Client,
    source: BitcoinObservationSource,
    mode: MempoolStreamMode,
    pending: VecDeque<BitcoinObservation>,
    seen: HashSet<Txid>,
    skipped: u64,
}

impl MempoolSpaceStream {
    pub async fn connect(
        source: BitcoinObservationSource,
        mode: MempoolStreamMode,
    ) -> ObservationResult<Self> {
        if source.activation == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "observation source requires a non-zero activation",
            )
            .into());
        }

        if source.mode != BitcoinObservationMode::MempoolSpace {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Mempool.space connection requires MempoolSpace mode; received {:?}",
                    source.mode,
                ),
            )
            .into());
        }

        println!(
            "mempool_space=connecting activation={} mode={:?}",
            source.activation,
            mode,
        );

        let (mut socket, response) =
            connect_async(MEMPOOL_SPACE_WS).await?;

        let subscription = match mode {
            MempoolStreamMode::TransactionIds => {
                r#"{"track-mempool-txids":true}"#
            }
            MempoolStreamMode::FullTransactions => {
                r#"{"track-mempool":true}"#
            }
        };

        socket
            .send(Message::Text(subscription.into()))
            .await?;

        println!(
            "mempool_space=connected activation={} status={}",
            source.activation,
            response.status(),
        );

        println!(
            "mempool_space=subscribed activation={} mode={:?}",
            source.activation,
            mode,
        );

        Ok(Self {
            socket,
            client: reqwest::Client::new(),
            source,
            mode,
            pending: VecDeque::new(),
            seen: HashSet::new(),
            skipped: 0,
        })
    }

    #[inline(always)]
    pub const fn source(
        &self,
    ) -> BitcoinObservationSource {
        self.source
    }

    #[inline(always)]
    pub const fn mode(
        &self,
    ) -> MempoolStreamMode {
        self.mode
    }

    #[inline(always)]
    pub const fn skipped(
        &self,
    ) -> u64 {
        self.skipped
    }

    pub async fn next_observation(
        &mut self,
    ) -> ObservationResult<BitcoinObservation> {
        loop {
            if let Some(observation) = self.pending.pop_front() {
                return Ok(observation);
            }

            self.fill().await?;
        }
    }

    pub async fn process_observation(
        &mut self,
        substrate: &str,
        pipeline: &mut BitcoinObservationPipeline,
        observation: BitcoinObservation,
        flow: Flow,
    ) -> PipelineOutcome {
        let (transaction, source) = match observation {
            BitcoinObservation::Artifact {
                transaction,
                source,
            } => (transaction, source),

            BitcoinObservation::Finalized { .. } => {
                return Ok(None);
            }
        };

        let observed =
            ObservedBitcoinTransaction::from_observedtransaction(
                transaction,
                source,
            );

        let flow = BitcoinObservationPipeline::capture_flow(flow);
        let authorization = [AuthorizationState::Authorized];
        let client = self.client.clone();

        refresh(
            &client,
            pipeline,
            substrate,
            observed,
            flow,
            &authorization,
        )
        .await
    }

    pub async fn stream(
        &mut self,
        substrate: &str,
        pipeline: &mut BitcoinObservationPipeline,
        flow: Flow,
    ) -> ObservationResult<PipelineOutcome> {
        let observation = self.next_observation().await?;

        Ok(
            self.process_observation(
                substrate,
                pipeline,
                observation,
                flow,
            )
            .await,
        )
    }

    async fn fill(&mut self) -> ObservationResult<()> {
        let message = self
            .socket
            .next()
            .await
            .ok_or("Mempool.space WebSocket closed")??;

        let value: Value = match message {
            Message::Text(text) => {
                serde_json::from_str(text.as_ref())?
            }
            Message::Binary(bytes) => {
                serde_json::from_slice(&bytes)?
            }
            Message::Close(_) => {
                return Err("Mempool.space WebSocket closed".into());
            }
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {
                return Ok(());
            }
        };

        self.decode(&value).await
    }

    async fn decode(
        &mut self,
        value: &Value,
    ) -> ObservationResult<()> {
        let mut ids = Vec::new();
        let mut seen = HashSet::new();

        for entry in added(value, "mempool-transactions")
            .into_iter()
            .flatten()
        {
            match entry
                .get("hex")
                .and_then(Value::as_str)
                .map(decode_hex_transaction)
            {
                Some(Ok(transaction)) => {
                    self.pending.push_back(
                        BitcoinObservation::Artifact {
                            transaction,
                            source: self.source,
                        },
                    );
                    continue;
                }
                Some(Err(_)) => {
                    self.skipped = self.skipped.saturating_add(1);
                }
                None => {}
            }

            if let Some(id) = entry.get("txid").and_then(Value::as_str) {
                if seen.insert(id.to_owned()) {
                    ids.push(id.to_owned());
                }
            }
        }

        for id in added(value, "mempool-txids")
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if seen.insert(id.to_owned()) {
                ids.push(id.to_owned());
            }
        }

        if let Some(id) = value.get("txid").and_then(Value::as_str) {
            if seen.insert(id.to_owned()) {
                ids.push(id.to_owned());
            }
        }

        for id in ids {
            let Ok(txid) = Txid::from_str(&id) else {
                self.skipped = self.skipped.saturating_add(1);
                continue;
            };

            match fetch_decode(
                &self.client,
                format!("{MEMPOOL_SPACE_API}/tx/{txid}/raw"),
            )
            .await
            {
                Ok(transaction) => {
                    self.pending.push_back(
                        BitcoinObservation::Artifact {
                            transaction,
                            source: self.source,
                        },
                    );
                }
                Err(_) => {
                    self.skipped = self.skipped.saturating_add(1);
                }
            }
        }

        Ok(())
    }
} // FIX: closes impl MempoolSpaceStream

#[inline(always)]
fn added<'a>(
    value: &'a Value,
    key: &str,
) -> Option<&'a Vec<Value>> {
    value.get(key)?.get("added")?.as_array()
}

#[inline(always)]
fn decode_hex_transaction(
    hex_tx: &str,
) -> ObservationResult<Transaction> {
    Ok(bitcoin::consensus::deserialize(
        &hex::decode(hex_tx)?,
    )?)
}

async fn fetch_decode(
    client: &reqwest::Client,
    url: String,
) -> ObservationResult<Transaction> {
    let raw = client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    Ok(bitcoin::consensus::deserialize(&raw)?)
}

pub(crate) async fn resolve_input_value(
    client: &reqwest::Client,
    txid: Txid,
    vout: u32,
    cache: &mut HashMap<Txid, Transaction>,
) -> Result<(u64, ScriptBuf), SettlementError> {
    if !cache.contains_key(&txid) {
        let previous = fetch_decode(
            client,
            format!("{MEMPOOL_SPACE_API}/tx/{txid}/raw"),
        )
        .await
        .map_err(|error| {
            fail(format!(
                "mempool.space previous transaction lookup failed: txid={txid}: {error}"
            ))
        })?;

        let actual_txid = previous.compute_txid();

        if actual_txid != txid {
            return Err(fail(format!(
                "previous transaction ID mismatch: requested={txid} returned={actual_txid}"
            )));
        }

        cache.insert(txid, previous);
    }

    let previous = cache
        .get(&txid)
        .ok_or_else(|| fail("previous transaction cache entry missing"))?;

    let output = previous
        .output
        .get(vout as usize)
        .ok_or_else(|| {
            fail(format!(
                "previous output index not found: txid={txid} vout={vout}"
            ))
        })?;

    Ok((
        output.value.to_sat(),
        output.script_pubkey.clone(),
    ))
}

#[inline(always)]
fn fail(message: impl Into<String>) -> SettlementError {
    SettlementError::Backend(message.into())
}

fn submission_counter_file(
    substrate: &str,
    activation: u64,
    network: &str,
) -> PathBuf {
    wirepackets_path(substrate, activation, network, 0)
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            substrate_root()
                .join(substrate)
                .join("activations")
                .join(activation.to_string())
                .join("network")
                .join(network)
                .join("wirepackets")
        })
        .join(".submission_sequence")
}

fn next_persisted_submission(
    substrate: &str,
    activation: u64,
    network: &str,
    max_events: u64,
) -> Result<u64, SettlementError> {
    static GATES: OnceLock<
        Mutex<HashMap<(String, u64, String), u64>>,
    > = OnceLock::new();

    let mut gates = GATES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let key = (
        substrate.to_owned(),
        activation,
        network.to_owned(),
    );

    let path = submission_counter_file(
        substrate,
        activation,
        network,
    );

    let disk_next = match fs::read_to_string(&path) {
        Ok(raw) => raw.trim().parse::<u64>().map_err(|error| {
            fail(format!(
                "corrupt submission sequence at {}: {error}",
                path.display(),
            ))
        })?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
        Err(error) => {
            return Err(fail(format!(
                "cannot read submission sequence at {}: {error}",
                path.display(),
            )));
        }
    };

    let submission = disk_next.max(
        *gates.get(&key).unwrap_or(&0),
    );

    if submission > max_events {
        return Err(fail(format!(
            "submission budget exhausted: submission={submission} max={max_events}"
        )));
    }

    let next = submission
        .checked_add(1)
        .ok_or_else(|| fail("submission sequence overflow"))?;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            fail(format!(
                "cannot create submission directory: {error}"
            ))
        })?;
    }

    fs::write(&path, next.to_string()).map_err(|error| {
        fail(format!(
            "cannot persist submission sequence: {error}"
        ))
    })?;

    gates.insert(key, next);

    Ok(submission)
}

pub async fn refresh(
    client: &reqwest::Client,
    pipeline: &mut BitcoinObservationPipeline,
    substrate: &str,
    observed: ObservedBitcoinTransaction,
    flow: CapturedFlow,
    authorization_states: &[AuthorizationState],
) -> PipelineOutcome {
    let activation = pipeline.activation();
    let network = pipeline.network().to_owned();

    pipeline.miner().clip(substrate).ok_or_else(|| {
        fail(format!(
            "no active miner clip: substrate={substrate}"
        ))
    })?;

    if observed.source.activation != activation {
        return Err(fail(format!(
            "observation activation mismatch: observation={} active={activation}",
            observed.source.activation,
        )));
    }

    let budget = load_budget(
        substrate,
        activation,
        &network,
    )
    .map_err(|error| {
        fail(format!("budget load failed: {error}"))
    })?;

    let submission = next_persisted_submission(
        substrate,
        activation,
        &network,
        budget.max_events,
    )?;

    let submission_index = usize::try_from(submission)
        .map_err(|error| fail(error.to_string()))?;

    let source = observed.source;

    let Some((
        finalized,
        total_value_sat,
        confirmations,
    )) = pipeline
        .process(
            client,
            substrate,
            observed,
            flow,
            authorization_states,
            submission_index,
        )
        .await?
    else {
        return Ok(None);
    };

    let receipt = finalized
        .receipt
        .as_ref()
        .ok_or_else(|| {
            fail("finalized settlement has no receipt")
        })?;

    let commitment = receipt.event.qtm.commitment;
    let commitment_hex = hex::encode(commitment);

    let tx = &finalized.transaction;

    let payload = finalized
        .payload
        .as_ref()
        .ok_or_else(|| {
            fail("finalized settlement has no Bitcoin payload")
        })?;

    let txid = tx.compute_txid();

    let mempool_txid = pipeline
        .miner_mut()
        .mempool_mut()
        .insert(
            tx,
            commitment,
            payload.clone(),
            &receipt.event.heritage.state,
            receipt.delta(),
        )
        .map_err(|error| {
            fail(format!(
                "mempool insertion failed: txid={txid}: {error}"
            ))
        })?;

    if mempool_txid != txid {
        return Err(fail(format!(
            "mempool transaction ID mismatch: expected={txid} inserted={mempool_txid}"
        )));
    }

    println!(
        "bitcoin_observation=processed submission={submission} txid={txid} inputs={} outputs={} total_value_sat={} commitment={commitment_hex} confirmations={}",
        tx.input.len(),
        tx.output.len(),
        total_value_sat,
        confirmations.confirmations,
    );

    println!(
        "bitcoin_mempool=inserted submission={submission} txid={txid} entries={}",
        pipeline.miner().mempool().len(),
    );

    let transaction_bytes =
        bitcoin::consensus::serialize(tx);

    persist_psbt(
        substrate,
        activation,
        &network,
        submission,
        &transaction_bytes,
    )
    .map_err(|error| {
        fail(format!(
            "transaction persistence failed: submission={submission}: {error}"
        ))
    })?;

    let outputs = payload
        .outputs
        .iter()
        .map(|output| {
            (
                output.vout,
                output.value,
                output.script_pubkey.as_bytes().to_vec(),
            )
        })
        .collect::<Vec<_>>();

    persist_outputs(
        substrate,
        activation,
        &network,
        submission,
        &outputs,
    )
    .map_err(|error| {
        fail(format!(
            "output persistence failed: submission={submission}: {error}"
        ))
    })?;

    for input in &payload.inputs {
        let persisted = &input.persisted;

        persist_input(
            substrate,
            activation,
            &network,
            submission,
            persisted.input_index,
            &persisted.previous_output_txid,
            persisted.previous_output_vout,
            persisted.value,
            &persisted.script_sig,
            &persisted.witness,
            persisted.sequence,
        )
        .map_err(|error| {
            fail(format!(
                "input persistence failed: submission={submission} input={}: {error}",
                persisted.input_index,
            ))
        })?;
    }

    let generated = finalized.wire_packets(commitment);
    let mut packet_bytes = Vec::new();

    for packet in &generated {
        let body = packet.serialize();

        if body.is_empty() {
            return Err(fail(format!(
                "WirePacket serialization failed: txid={} vout={}",
                packet.txid(),
                packet.vout(),
            )));
        }

        let len = u32::try_from(body.len())
            .map_err(|error| fail(error.to_string()))?;

        packet_bytes.extend_from_slice(&len.to_be_bytes());
        packet_bytes.extend_from_slice(&body);
    }

    persist_wirepackets(
        substrate,
        activation,
        &network,
        submission,
        &packet_bytes,
    )
    .map_err(|error| {
        fail(format!(
            "wire-packet persistence failed: submission={submission}: {error}"
        ))
    })?;

    let packet_file = wirepackets_file_path(
        substrate,
        activation,
        &network,
        submission,
    );

    if !packet_file.is_file() {
        return Err(fail(format!(
            "wire-packet file missing: {}",
            packet_file.display(),
        )));
    }

    for packet in generated.iter().cloned() {
        pipeline.miner().broadcaster.publish(packet);
    }

    println!(
        "qtm_wirepackets=broadcast submission={submission} commitment={commitment_hex} packets={}",
        generated.len(),
    );

    let observed_finalized =
        ObservedBitcoinTransaction::from_observedtransaction(
            tx.clone(),
            source,
        );

    Ok(Some((
        finalized,
        observed_finalized,
        total_value_sat,
        commitment,
        submission,
        confirmations,
    )))
}

pub fn decode_wirepackets(
    bytes: &[u8],
) -> Result<Vec<WirePacket>, SettlementError> {
    let mut rest = bytes;
    let mut packets = Vec::new();

    while !rest.is_empty() {
        let (header, tail) = rest
            .split_at_checked(4)
            .ok_or_else(|| {
                fail("truncated wire-packet header")
            })?;

        let len = u32::from_be_bytes(
            header
                .try_into()
                .map_err(|_| {
                    fail("invalid wire-packet header")
                })?,
        ) as usize;

        if !(WirePacket::MIN_SIZE..=WirePacket::MAX_SIZE)
            .contains(&len)
        {
            return Err(fail(format!(
                "invalid WirePacket length: {len}"
            )));
        }

        let (frame, tail) = tail
            .split_at_checked(len)
            .ok_or_else(|| {
                fail("truncated WirePacket payload")
            })?;

        packets.push(
            WirePacket::deserialize(frame)
                .map_err(|error| fail(error.to_string()))?,
        );

        rest = tail;
    }

    if packets.is_empty() {
        return Err(fail("empty WirePacket data"));
    }

    Ok(packets)
}



/// Runs the Bit-miner runtime in-process.
///
/// This is the library equivalent of the binary entry point.
/// It accepts the same runtime arguments:
/// activation, substrate, network, and flow.
///
/// Pipeline initialization and settlement remain delegated to
/// BitcoinObservationPipeline and BitcoinEventBlock. The runtime
/// only initializes the blockchain direction and drives the
/// existing EventBlock observation stream.
pub async fn run_bitcoin_runtime(
    activation: u64,
    substrate: String,
    network: String,
    flow: Flow,
) -> ObservationResult<()> {
    let _ = rustls::crypto::ring::default_provider()
        .install_default();

    let flow_label = match &flow {
        Flow::Receive => "receive".to_owned(),
        Flow::Change(delta) => format!("change:{delta}"),
    };

    let captured_flow =
        BitcoinObservationPipeline::capture_flow(flow);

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

    let mut event_block = BitcoinEventBlock::new(
        pipeline,
        blockchain,
    )?;

    let stream_modes = [
        MempoolStreamMode::TransactionIds,
        MempoolStreamMode::FullTransactions,
    ];

    println!(
        "bitcoin_runtime=initialized substrate={} activation={} network={} flow={}",
        substrate,
        activation,
        network,
        flow_label,
    );

    println!(
        "bitcoin_event_block=initialized height={} coordinate={} commitment={}",
        event_block.blockchain_height(),
        hex::encode(event_block.blockchain_coordinate()),
        hex::encode(event_block.blockchain_commitment()),
    );

    println!(
        "bitcoin_event_block=starting_stream substrate={} activation={} network={} modes={}",
        substrate,
        activation,
        network,
        stream_modes.len(),
    );

    loop {
        // The EventBlock owns the observation streams and delegates
        // observations to the existing pipeline settlement logic.
        //
        // The outer error is an observation/stream error.
        // The inner error is the original SettlementError.
        let outcome = event_block
            .stream(
                &window.substrate,
                captured_flow.into_flow(),
                &stream_modes,
            )
            .await?;

        match outcome {
            Ok(Some(_)) | Ok(None) => {}

            Err(error) => {
                let message = error.to_string();

                if message.starts_with("submission budget exhausted:") {
                    println!(
                        "bitcoin_runtime=stopped reason=\"submission budget exhausted\" substrate={} activation={} network={} error={}",
                        window.substrate,
                        activation,
                        network,
                        message,
                    );

                    return Ok(());
                }

                // Return the original settlement error. Do not wrap it
                // in SettlementError::Backend or replace its message.
                return Err(Box::new(error));
            }
        }
    }
}

