use std::{
    collections::{HashMap, HashSet, VecDeque},
    error::Error,
    fs,
    io,
    path::PathBuf,
    str::FromStr,
    sync::{Mutex, OnceLock},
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
};

use crate::{
    broadcast::{FinalizedSettlement, WirePacket},
    observebitcointransaction::ObservedBitcoinTransaction,
    settlement::{ConfirmationReport, SettlementError},
    sharedtypes::AuthorizationState,
    BitcoinObservationPipeline,
    CapturedFlow,
};

pub type Blockchain = CoinType;
pub type ObservationResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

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

const MEMPOOL_SPACE_WS: &str = "wss://mempool.space/api/v1/ws";
const MEMPOOL_SPACE_API: &str = "https://mempool.space/api";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlockchainStream {
    Transactions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MempoolStreamMode {
    TransactionIds,
    FullTransactions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitcoinObservationSource {
    pub activation: u64,
}

impl BitcoinObservationSource {
    #[inline(always)]
    pub const fn mempool_space(activation: u64) -> Self {
        Self { activation }
    }
}

#[derive(Clone, Debug)]
pub enum BitcoinObservation {
    Transaction(Transaction),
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
}

pub struct MempoolSpaceStream {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    client: reqwest::Client,
    source: BitcoinObservationSource,
    mode: MempoolStreamMode,
    pending: VecDeque<BitcoinObservation>,
    skipped: u64,
}

impl MempoolSpaceStream {
    pub async fn connect(
        activation: u64,
        mode: MempoolStreamMode,
    ) -> ObservationResult<Self> {
        let (mut socket, _) = connect_async(MEMPOOL_SPACE_WS).await?;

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

        Ok(Self {
            socket,
            client: reqwest::Client::new(),
            source: BitcoinObservationSource::mempool_space(activation),
            mode,
            pending: VecDeque::new(),
            skipped: 0,
        })
    }

    #[inline(always)]
    pub const fn source(&self) -> BitcoinObservationSource {
        self.source
    }

    #[inline(always)]
    pub const fn mode(&self) -> MempoolStreamMode {
        self.mode
    }

    #[inline(always)]
    pub const fn skipped(&self) -> u64 {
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
        let BitcoinObservation::Transaction(transaction) = observation;

        let observed =
            ObservedBitcoinTransaction::from_observedtransaction(
                transaction,
                self.source,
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
            Message::Text(text) => serde_json::from_str(text.as_ref())?,
            Message::Binary(bytes) => serde_json::from_slice(&bytes)?,
            Message::Close(_) => {
                return Err("Mempool.space WebSocket closed".into());
            }
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {
                return Ok(());
            }
        };

        self.decode(&value).await
    }

    async fn decode(&mut self, value: &Value) -> ObservationResult<()> {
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
                        BitcoinObservation::Transaction(transaction),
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
                Ok(transaction) => self.pending.push_back(
                    BitcoinObservation::Transaction(transaction),
                ),
                Err(_) => {
                    self.skipped = self.skipped.saturating_add(1);
                }
            }
        }

        Ok(())
    }
}

#[inline(always)]
fn added<'a>(value: &'a Value, key: &str) -> Option<&'a Vec<Value>> {
    value.get(key)?.get("added")?.as_array()
}

#[inline(always)]
fn decode_hex_transaction(
    hex_tx: &str,
) -> ObservationResult<Transaction> {
    Ok(bitcoin::consensus::deserialize(&hex::decode(hex_tx)?)?)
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


/// Resolve an input's previous-output value and scriptPubKey.
///
/// Previous transactions are cached by txid so multiple inputs spending
/// outputs from the same transaction require only one source lookup.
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

/// Allocate the next zero-based submission index.
///
/// The counter file stores the next index to allocate. A missing file starts
/// at zero. The budget check happens before the counter is persisted.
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

    let key = (substrate.to_owned(), activation, network.to_owned());
    let path = submission_counter_file(substrate, activation, network);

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

    let submission = disk_next.max(*gates.get(&key).unwrap_or(&0));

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
        fail(format!("no active miner clip: substrate={substrate}"))
    })?;

    if observed.source.activation != activation {
        return Err(fail(format!(
            "observation activation mismatch: observation={} active={activation}",
            observed.source.activation,
        )));
    }

    let budget = load_budget(substrate, activation, &network)
        .map_err(|error| fail(format!("budget load failed: {error}")))?;

    let submission = next_persisted_submission(
        substrate,
        activation,
        &network,
        budget.max_events,
    )?;

    let submission_index = usize::try_from(submission)
        .map_err(|error| fail(error.to_string()))?;

    let source = observed.source;

    let Some((finalized, total_value_sat, confirmations)) =
        pipeline.process(
            substrate,
            observed,
            flow,
            authorization_states,
            submission_index,
        )?
    else {
        return Ok(None);
    };

    let receipt = finalized
        .receipt
        .as_ref()
        .ok_or_else(|| fail("finalized settlement has no receipt"))?;

    let commitment = receipt.event.qtm.commitment;
    let commitment_hex = hex::encode(commitment);

    let tx = &finalized.transaction;

    let payload = finalized
        .payload
        .as_ref()
        .ok_or_else(|| fail("finalized settlement has no Bitcoin payload"))?;

    let txid = tx.compute_txid();

    let mempool_txid = pipeline
        .miner_mut()
        .mempool_mut()
        .insert(
            tx,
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

    let transaction_bytes = bitcoin::consensus::serialize(tx);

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

    // Persist outputs in their original transaction order.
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

    // Persist each original transaction input by its input ordinal.
    // A coinbase input has a null outpoint and no previous output value.
    let mut previous_transactions = HashMap::<Txid, Transaction>::new();

    for (input_index, input) in tx.input.iter().enumerate() {
        let outpoint = input.previous_output;

        if outpoint.is_null() {
            continue;
        }

        let input_value = resolve_input_value(
            client,
            outpoint.txid,
            outpoint.vout,
            &mut previous_transactions,
        )
        .await?;

        let previous_txid = outpoint.txid.to_string();

        let witness = input
            .witness
            .iter()
            .map(|item| item.to_vec())
            .collect::<Vec<_>>();

        persist_input(
            substrate,
            activation,
            &network,
            submission,
            input_index,
            &previous_txid,
            outpoint.vout,
            input_value,
            input.script_sig.as_bytes(),
            &witness,
            input.sequence.to_consensus_u32(),
        )
        .map_err(|error| {
            fail(format!(
                "input persistence failed: submission={submission} input={input_index} outpoint={outpoint}: {error}"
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

/// Decode a length-prefixed WirePacket blob.
pub fn decode_wirepackets(
    bytes: &[u8],
) -> Result<Vec<WirePacket>, SettlementError> {
    let mut rest = bytes;
    let mut packets = Vec::new();

    while !rest.is_empty() {
        let (header, tail) = rest
            .split_at_checked(4)
            .ok_or_else(|| fail("truncated wire-packet header"))?;

        let len = u32::from_be_bytes(
            header
                .try_into()
                .map_err(|_| fail("invalid wire-packet header"))?,
        ) as usize;

        if !(WirePacket::MIN_SIZE..=WirePacket::MAX_SIZE).contains(&len) {
            return Err(fail(format!(
                "invalid WirePacket length: {len}"
            )));
        }

        let (frame, tail) = tail
            .split_at_checked(len)
            .ok_or_else(|| fail("truncated WirePacket payload"))?;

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
