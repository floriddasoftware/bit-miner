use std::{
    collections::{HashMap, HashSet, VecDeque},
    error::Error,
    fs,
    io,
    path::PathBuf,
    str::FromStr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, OnceLock,
    },
};

use bitcoin::Txid;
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
        load_wirepackets,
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
    broadcast::{
        FinalizedSettlement,
        WirePacket,
    },
    observebitcointransaction::ObservedBitcoinTransaction,
    settlement::{
        ConfirmationReport,
        SettlementError,
    },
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
    Transaction(bitcoin::Transaction),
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

    pub async fn stream(
        &mut self,
        substrate: &str,
        pipeline: &mut BitcoinObservationPipeline,
        flow: Flow,
    ) -> ObservationResult<PipelineOutcome> {
        let BitcoinObservation::Transaction(transaction) =
            self.next_observation().await?;

        let observed =
            ObservedBitcoinTransaction::from_observedtransaction(
                transaction,
                self.source,
            );

        let captured_flow =
            BitcoinObservationPipeline::capture_flow(flow);

        // This stream authorizes the observation for processing.
        let authorization_states = [
            AuthorizationState::Authorized,
        ];

        Ok(refresh(
            pipeline,
            substrate,
            observed,
            captured_flow,
            &authorization_states,
        )
        .await)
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
        let mut ids = Vec::<String>::new();
        let mut seen = HashSet::<String>::new();

        let mut want = |id: &str| {
            if seen.insert(id.to_owned()) {
                ids.push(id.to_owned());
            }
        };

        for entry in added(value, "mempool-transactions")
            .into_iter()
            .flatten()
        {
            match entry
                .get("hex")
                .and_then(Value::as_str)
                .map(decode_hex_transaction)
            {
                Some(Ok(tx)) => {
                    self.pending
                        .push_back(BitcoinObservation::Transaction(tx));
                    continue;
                }
                Some(Err(_)) => {
                    self.skipped = self.skipped.saturating_add(1);
                }
                None => {}
            }

            if let Some(id) = entry.get("txid").and_then(Value::as_str) {
                want(id);
            }
        }

        for id in added(value, "mempool-txids")
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            want(id);
        }

        if let Some(id) = value.get("txid").and_then(Value::as_str) {
            want(id);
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
                Ok(tx) => {
                    self.pending
                        .push_back(BitcoinObservation::Transaction(tx));
                }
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
) -> ObservationResult<bitcoin::Transaction> {
    Ok(bitcoin::consensus::deserialize(&hex::decode(hex_tx)?)?)
}

async fn fetch_decode(
    client: &reqwest::Client,
    url: String,
) -> ObservationResult<bitcoin::Transaction> {
    let raw = client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;

    Ok(bitcoin::consensus::deserialize(&raw)?)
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

fn load_persisted_sequence(path: &PathBuf) -> Result<u64, SettlementError> {
    match fs::read_to_string(path) {
        Ok(raw) => raw.trim().parse::<u64>().map_err(|e| {
            fail(format!(
                "corrupt persisted submission sequence at {}: {e}",
                path.display(),
            ))
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(fail(format!(
            "failed to read persisted submission sequence at {}: {e}",
            path.display(),
        ))),
    }
}

fn store_persisted_sequence(
    path: &PathBuf,
    value: u64,
) -> Result<(), SettlementError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            fail(format!(
                "failed to create wirepackets directory {}: {e}",
                parent.display(),
            ))
        })?;
    }

    fs::write(path, value.to_string()).map_err(|e| {
        fail(format!(
            "failed to persist submission sequence at {}: {e}",
            path.display(),
        ))
    })
}

fn next_persisted_submission(
    substrate: &str,
    activation: u64,
    network: &str,
) -> Result<u64, SettlementError> {
    static GATE_LOCKS: OnceLock<
        Mutex<HashMap<(String, u64, String), AtomicU64>>,
    > = OnceLock::new();
    let registry = GATE_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));

    let key = (substrate.to_owned(), activation, network.to_owned());
    let seq_path = submission_counter_file(substrate, activation, network);

    let mut map = registry
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let counter = map.entry(key).or_insert_with(|| {
        let initial = load_persisted_sequence(&seq_path).unwrap_or(0);
        AtomicU64::new(initial)
    });

    let disk_value = load_persisted_sequence(&seq_path)?;
    let mem_value = counter.load(Ordering::SeqCst);
    let base = disk_value.max(mem_value);

    let next = base.checked_add(1).ok_or_else(|| {
        fail(format!(
            "submission sequence overflow: substrate={substrate} activation={activation} network={network}"
        ))
    })?;

    store_persisted_sequence(&seq_path, next)?;
    counter.store(next, Ordering::SeqCst);

    Ok(next)
}

/// Validates the active clip and budget, advances the persisted submission
/// gate, processes the observation once, persists the finalized Bitcoin
/// inputs, outputs and transaction, derives and persists WirePackets,
/// reloads and validates those packets, and broadcasts the QTM packets.
///
/// The transaction is signed during pipeline processing.
/// Bitcoin network submission and chain confirmation are separate stages.
pub async fn refresh(
    pipeline: &mut BitcoinObservationPipeline,
    substrate: &str,
    observed: ObservedBitcoinTransaction,
    flow: CapturedFlow,
    authorization_states: &[AuthorizationState],
) -> PipelineOutcome {
    let activation = pipeline.activation();
    let network = pipeline.network().to_owned();

    pipeline.miner.clip(substrate).ok_or_else(|| {
        fail(format!(
            "no active miner clip: substrate={substrate}"
        ))
    })?;

    if observed.source.activation != activation {
        return Err(fail(format!(
            "observation activation mismatch: substrate={substrate} observation={} active={activation}",
            observed.source.activation,
        )));
    }

    let budget = load_budget(
        substrate,
        activation,
        &network,
    )
    .map_err(|e| {
        fail(format!(
            "budget load failed: substrate={substrate} activation={activation} network={network}: {e}"
        ))
    })?;

    // Advance the persisted submission gate before processing.
    let submission =
        next_persisted_submission(substrate, activation, &network)?;

    if submission > budget.max_events {
        return Err(fail(format!(
            "submission budget exhausted before processing: substrate={substrate} activation={activation} network={network} submission={submission} max={}",
            budget.max_events,
        )));
    }

    let source = observed.source.clone();

    // -------------------------------------------------------------
    // Convert the one-based persisted submission into the
    // zero-based pipeline submission index.
    //
    // Persisted submission 1 -> pipeline submission 0.
    // Persisted submission 2 -> pipeline submission 1.
    // -------------------------------------------------------------

    let submission_index = submission
        .checked_sub(1)
        .ok_or_else(|| {
            fail(format!(
                "persisted submission must start at 1: submission={submission}"
            ))
        })?;

    let submission_index = usize::try_from(submission_index)
        .map_err(|error| {
            fail(format!(
                "pipeline submission index cannot be represented as usize: {error}"
            ))
        })?;

    // -------------------------------------------------------------
    // Process the observation exactly once.
    // -------------------------------------------------------------

    let Some((
        finalized,
        total_value_sat,
        commitment,
        confirmations,
    )) = pipeline.process(
        substrate,
        observed,
        flow,
        authorization_states,
        submission_index,
    )?
    else {
        return Ok(None);
    };

    let tx = &finalized.transaction;

    // Payload is metadata attached to the finalized transaction.
    // The transaction itself remains the canonical collector result.
    let payload = finalized.payload.as_ref().ok_or_else(|| {
        fail(
            "finalized settlement has no Bitcoin UTXO metadata payload",
        )
    })?;

    let txid = tx.compute_txid();
    let commitment_hex = hex::encode(commitment);

    println!(
        "bitcoin_observation=processed submission={submission} txid={txid} inputs={} outputs={} total_value_sat={} commitment={commitment_hex} confirmations={} finality={:?}",
        tx.input.len(),
        tx.output.len(),
        total_value_sat,
        confirmations.confirmations,
        confirmations.finality,
    );

    // -------------------------------------------------------------
    // Validate materialized inputs against the finalized transaction.
    // -------------------------------------------------------------

    if payload.inputs.len() != tx.input.len()
        || payload
            .inputs
            .iter()
            .zip(&tx.input)
            .any(|(payload_input, tx_input)| {
                payload_input.previous_output != tx_input.previous_output
                    || payload_input.script_sig != tx_input.script_sig
                    || payload_input.witness != tx_input.witness
                    || payload_input.sequence != tx_input.sequence
            })
    {
        return Err(fail(
            "materialized inputs do not match finalized transaction",
        ));
    }

    // -------------------------------------------------------------
    // Persist Bitcoin inputs under this submission.
    // -------------------------------------------------------------

    for (input_index, input) in payload.inputs.iter().enumerate() {
        let witness = input
            .witness
            .iter()
            .map(|item| item.to_vec())
            .collect::<Vec<Vec<u8>>>();

        persist_input(
            substrate,
            activation,
            &network,
            submission,
            input_index,
            &input.previous_output.txid.to_string(),
            input.previous_output.vout,
            input.value,
            input.script_sig.as_bytes(),
            &witness,
            input.sequence.to_consensus_u32(),
        )
        .map_err(|e| {
            fail(format!(
                "Bitcoin input persistence failed: substrate={substrate} activation={activation} network={network} submission={submission} input={input_index}: {e}"
            ))
        })?;
    }

    println!(
        "bitcoin_inputs=persisted substrate={substrate} activation={activation} network={network} submission={submission} inputs={}",
        payload.inputs.len(),
    );

    // -------------------------------------------------------------
    // Validate materialized outputs against the finalized transaction.
    // -------------------------------------------------------------

    if payload.outputs.len() != tx.output.len()
        || payload
            .outputs
            .iter()
            .zip(&tx.output)
            .enumerate()
            .any(|(index, (payload_output, tx_output))| {
                payload_output.vout as usize != index
                    || payload_output.value != tx_output.value.to_sat()
                    || payload_output.script_pubkey != tx_output.script_pubkey
            })
    {
        return Err(fail(
            "materialized outputs do not match finalized transaction",
        ));
    }

    // -------------------------------------------------------------
    // Persist finalized Bitcoin outputs.
    // -------------------------------------------------------------

    let persisted_outputs = payload
        .outputs
        .iter()
        .map(|output| {
            (
                output.vout,
                output.value,
                output.script_pubkey.as_bytes().to_vec(),
            )
        })
        .collect::<Vec<(u32, u64, Vec<u8>)>>();

    persist_outputs(
        substrate,
        activation,
        &network,
        submission,
        &persisted_outputs,
    )
    .map_err(|e| {
        fail(format!(
            "Bitcoin output persistence failed: substrate={substrate} activation={activation} network={network} submission={submission}: {e}"
        ))
    })?;

    for (output_index, output) in payload.outputs.iter().enumerate() {
        let script_hex = hex::encode(
            output.script_pubkey.as_bytes(),
        );

        let abbreviated_script = if script_hex.len() > 16 {
            format!(
                "{}.....{}",
                &script_hex[..8],
                &script_hex[script_hex.len() - 8..],
            )
        } else {
            script_hex
        };

        println!(
            "[bitcoin-output-persisted] submission={submission} output={output_index} vout={} value_sat={} script_bytes={} script_pubkey={}",
            output.vout,
            output.value,
            output.script_pubkey.len(),
            abbreviated_script,
        );
    }

    println!(
        "bitcoin_outputs=persisted substrate={substrate} activation={activation} network={network} submission={submission} outputs={}",
        persisted_outputs.len(),
    );

    // -------------------------------------------------------------
    // Persist the exact finalized transaction bytes.
    // -------------------------------------------------------------

    let transaction_bytes =
        bitcoin::consensus::serialize(tx);

    persist_psbt(
        substrate,
        activation,
        &network,
        submission,
        &transaction_bytes,
    )
    .map_err(|e| {
        fail(format!(
            "Bitcoin transaction persistence failed: substrate={substrate} activation={activation} network={network} submission={submission}: {e}"
        ))
    })?;

    println!(
        "bitcoin_transaction=persisted submission={submission} txid={txid} bytes={}",
        transaction_bytes.len(),
    );

    println!(
        "qtm_receipt=accepted submission={submission} commitment={commitment_hex}",
    );

    // -------------------------------------------------------------
    // Derive WirePackets from the finalized transaction.
    // -------------------------------------------------------------

    let generated = finalized.wire_packets(commitment);

    if generated.is_empty() {
        return Err(fail(
            "finalized settlement produced no wire packets",
        ));
    }

    if generated.len() != payload.outputs.len() {
        return Err(fail(format!(
            "wire-packet count mismatch: packets={} outputs={}",
            generated.len(),
            payload.outputs.len(),
        )));
    }

    for (index, (packet, output)) in generated
        .iter()
        .zip(&payload.outputs)
        .enumerate()
    {
        if packet.txid() != txid
            || packet.vout() != output.vout
            || packet.value != output.value
            || packet.script_pubkey != output.script_pubkey
            || packet.commitment != commitment
        {
            return Err(fail(format!(
                "wire-packet validation failed: output={index}",
            )));
        }
    }

    println!(
        "qtm_wirepackets=derived submission={submission} txid={txid} commitment={commitment_hex} packets={}",
        generated.len(),
    );

    // -------------------------------------------------------------
    // Serialize packets using the existing length-prefixed format.
    // -------------------------------------------------------------

    let mut packet_bytes = Vec::new();

    for packet in &generated {
        let body = packet.serialize();

        if body.is_empty() {
            return Err(fail(
                "wire-packet serialization failed",
            ));
        }

        let len = u32::try_from(body.len())
            .map_err(|e| fail(e.to_string()))?;

        packet_bytes.extend_from_slice(&len.to_be_bytes());
        packet_bytes.extend_from_slice(&body);
    }

    // -------------------------------------------------------------
    // Persist the serialized WirePackets.
    // -------------------------------------------------------------

    persist_wirepackets(
        substrate,
        activation,
        &network,
        submission,
        &packet_bytes,
    )
    .map_err(|e| {
        fail(format!(
            "wire-packet persistence failed: substrate={substrate} activation={activation} network={network} submission={submission}: {e}"
        ))
    })?;

    let packet_file = wirepackets_file_path(
        substrate,
        activation,
        &network,
        submission,
    );

    let packet_metadata =
        fs::metadata(&packet_file).map_err(|e| {
            fail(format!(
                "wire-packet file verification failed: substrate={substrate} activation={activation} network={network} submission={submission} path={}: {e}",
                packet_file.display(),
            ))
        })?;

    if !packet_metadata.is_file() {
        return Err(fail(format!(
            "wire-packet persistence did not produce a regular file: substrate={substrate} activation={activation} network={network} submission={submission} path={}",
            packet_file.display(),
        )));
    }

    // -------------------------------------------------------------
    // Reload and validate the canonical persisted packet file.
    // -------------------------------------------------------------

    let persisted_bytes = load_wirepackets(
        substrate,
        activation,
        &network,
        submission,
    )
    .map_err(|e| {
        fail(format!(
            "wire-packet reload failed: substrate={substrate} activation={activation} network={network} submission={submission}: {e}"
        ))
    })?;

    let wire_packets =
        decode_wirepackets(&persisted_bytes)?;

    if wire_packets.len() != generated.len() {
        return Err(fail(format!(
            "persisted wire-packet count mismatch: persisted={} generated={}",
            wire_packets.len(),
            generated.len(),
        )));
    }

    for (index, (persisted, expected)) in wire_packets
        .iter()
        .zip(&generated)
        .enumerate()
    {
        if persisted.txid() != expected.txid()
            || persisted.vout() != expected.vout()
            || persisted.value != expected.value
            || persisted.script_pubkey != expected.script_pubkey
            || persisted.commitment != commitment
        {
            return Err(fail(format!(
                "persisted wire packet differs from generated packet: index={index}",
            )));
        }
    }

    println!(
        "qtm_wirepackets=persisted substrate={substrate} activation={activation} network={network} submission={submission} commitment={} packets={} bytes={}",
        commitment_hex,
        wire_packets.len(),
        persisted_bytes.len(),
    );

    // -------------------------------------------------------------
    // Broadcast QTM packets only.
    // Bitcoin transaction submission is a separate operation.
    // -------------------------------------------------------------

    for packet in wire_packets {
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

/// Decode a length-prefixed WirePacket blob produced by
/// `persist_wirepackets` / `load_wirepackets`.
pub fn decode_wirepackets(
    bytes: &[u8],
) -> Result<Vec<WirePacket>, SettlementError> {
    let mut rest = bytes;
    let mut packets = Vec::new();

    while !rest.is_empty() {
        let (head, tail) = rest.split_at_checked(4).ok_or_else(|| {
            fail("truncated wire-packet frame header")
        })?;

        let len = u32::from_be_bytes(head.try_into().map_err(|_| {
            fail("invalid wire-packet frame header")
        })?) as usize;

        if !(WirePacket::MIN_SIZE..=WirePacket::MAX_SIZE).contains(&len) {
            return Err(fail(format!(
                "invalid wire-packet frame length={len}"
            )));
        }

        let (frame, tail) = tail.split_at_checked(len).ok_or_else(|| {
            fail("truncated wire-packet frame payload")
        })?;

        packets.push(WirePacket::deserialize(frame).map_err(|e| {
            fail(format!("wire-packet deserialization failed: {e}"))
        })?);

        rest = tail;
    }

    if packets.is_empty() {
        return Err(fail("persisted wire-packet file is empty"));
    }

    Ok(packets)
}