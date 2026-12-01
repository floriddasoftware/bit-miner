use std::{
    collections::{HashMap, HashSet, VecDeque},
    error::Error,
    fs,
    io,
    path::PathBuf,
    str::FromStr,
    sync::{atomic::{AtomicU64, Ordering}, Mutex, OnceLock},
};

use bitcoin::{
    Amount,
    OutPoint,
    TxOut,
    Txid,
};

use futures_util::{SinkExt, StreamExt};
use qp_hd::{
    commands::{
        load_budget,
        load_wirepackets,
        persist_input,
        persist_psbt,
        persist_wirepackets,
        substrate_root,
        wirepackets_file_path,
        wirepackets_path,
    },
    pathsregistry::CoinType,
};

use serde_json::Value;
use tokio::net::TcpStream;
use tokio_tungstenite::{
    connect_async,
    tungstenite::Message,
    MaybeTlsStream,
    WebSocketStream,
};

use crate::{
    bitcoinpsbt::{BitcoinPsbt, ResolvedPrevout},
    broadcast::{FinalizedSettlement, WirePacket},
    observebitcointransaction::ObservedBitcoinTransaction,
    settlement::SettlementError,
    BitcoinObservationPipeline,
};

pub type Blockchain = CoinType;
pub type ObservationResult<T> = Result<T, Box<dyn Error + Send + Sync>>;
type ParentIndex = HashMap<OutPoint, Vec<(u64, WirePacket)>>;

pub type PipelineOutcome = Result<
    Option<(FinalizedSettlement, BitcoinPsbt, u128, [u8; 32], u64)>,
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
    ) -> ObservationResult<PipelineOutcome> {
        let BitcoinObservation::Transaction(transaction) =
            self.next_observation().await?;

        let observed =
            ObservedBitcoinTransaction::from_observedtransaction(
                transaction,
                self.source,
            );

        Ok(refresh(pipeline, substrate, observed).await)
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

#[inline(always)]
fn packet_outpoint(packet: &WirePacket) -> OutPoint {
    OutPoint::new(packet.txid(), packet.vout())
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

fn store_persisted_sequence(path: &PathBuf, value: u64) -> Result<(), SettlementError> {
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
    static GATE_LOCKS: OnceLock<Mutex<HashMap<(String, u64, String), AtomicU64>>> =
        OnceLock::new();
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

/// Validates the clip and budget, advances the persisted sequential submission
/// gate before calling `pipeline.process()`, enforces `submission <= budget.max_events`,
/// persists Bitcoin inputs under the submission directory, persists serialized
/// WirePackets at `wirepackets/<submission>/wirepackets`, reloads and validates
/// the persisted packets, builds `ParentIndex`, resolves prevouts, verifies
/// the settlement receipt's signing coordinate against its script, prepares
/// and signs the PSBT, and broadcasts the Bitcoin transaction and QTM packets.
pub async fn refresh(
    pipeline: &mut BitcoinObservationPipeline,
    substrate: &str,
    observed: ObservedBitcoinTransaction,
) -> PipelineOutcome {
    let activation = pipeline.activation();
    let network = pipeline.network().to_owned();

    pipeline
        .miner
        .clip(substrate)
        .ok_or_else(|| {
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

    let budget = load_budget(substrate, activation, &network)
        .map_err(|e| {
            fail(format!(
                "budget load failed: substrate={substrate} activation={activation} network={network}: {e}"
            ))
        })?;

    // Persisted pre-processing submission gate: increments once per observation
    // attempt across refresh() calls and blocks pipeline.process() once exhausted.
    let submission = next_persisted_submission(substrate, activation, &network)?;

    if submission > budget.max_events {
        return Err(fail(format!(
            "submission budget exhausted before processing: substrate={substrate} activation={activation} network={network} submission={submission} max={}",
            budget.max_events,
        )));
    }

    let Some((
        finalized,
        mut payload,
        retained_mass,
        commitment,
    )) = pipeline.process(substrate, observed)?
    else {
        return Ok(None);
    };

        let tx = &finalized.transaction;

    // Validate materialized inputs.
    if payload.inputs.len() != tx.input.len()
        || payload
            .inputs
            .iter()
            .zip(&tx.input)
            .any(|(payload_input, tx_input)| {
                payload_input.previous_output != tx_input.previous_output
            })
    {
        return Err(fail(
            "materialized inputs do not match finalized transaction",
        ));
    }

    // Persist finalized Bitcoin inputs behind this submission ordinal.
    //
    // Each input is persisted independently:
    //
    // wirepackets/<submission>/inputs/<input_index>/input
    // wirepackets/<submission>/inputs/<input_index>/vout/<vout>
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

    // Validate materialized outputs.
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

    // Generate packet bytes for this submission.
    let generated = finalized.wire_packets(commitment);

    if generated.is_empty() {
        return Err(fail(
            "finalized settlement produced no wire packets",
        ));
    }

    let txid = tx.compute_txid();

    let matches = |packet: &WirePacket| {
        packet.txid() == txid && packet.commitment == commitment
    };

    if !generated.iter().all(matches) {
        return Err(fail(
            "generated packet does not match finalized settlement",
        ));
    }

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

    // Persist serialized WirePackets inside the submission directory.
//
// Submission directory:
// wirepackets/<submission>/
//
// Serialized packet file:
// wirepackets/<submission>/wirepackets
//
// Input records remain inside:
// wirepackets/<submission>/inputs/<input_index>/...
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

// Verify the canonical serialized packet-file path exists as a regular file.
let packet_file = wirepackets_file_path(
    substrate,
    activation,
    &network,
    submission,
);

let packet_metadata = fs::metadata(&packet_file)
    .map_err(|e| {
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

// Reload from the canonical persisted packet file through QP-HD.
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

    // Decode and validate persisted packets.
    let wire_packets = decode_wirepackets(&persisted_bytes)?;

    let first_commitment = wire_packets
        .first()
        .ok_or_else(|| {
            fail(format!(
                "persisted wire packets are empty: substrate={substrate} activation={activation} network={network} submission={submission}"
            ))
        })?
        .commitment;

    if wire_packets
        .iter()
        .any(|packet| packet.commitment != first_commitment)
    {
        return Err(fail(format!(
            "mixed commitments in persisted wire packets: substrate={substrate} activation={activation} network={network} submission={submission}"
        )));
    }

    if wire_packets.len() != generated.len()
        || !wire_packets.iter().all(matches)
    {
        return Err(fail(
            "persisted packets differ from finalized submission",
        ));
    }

    // Build ParentIndex from the persisted packets.
    let mut parents = ParentIndex::new();

    for packet in &wire_packets {
        parents
            .entry(packet_outpoint(packet))
            .or_default()
            .push((submission, packet.clone()));
    }

    println!(
        "qtm_wirepackets=persisted substrate={substrate} activation={activation} network={network} submission={submission} commitment={} packets={} bytes={}",
        hex::encode(commitment),
        wire_packets.len(),
        persisted_bytes.len(),
    );

    // Resolve prevouts against QTM ParentIndex first, then Bitcoin fallback.
    let client = reqwest::Client::new();
    let mut prevouts = Vec::with_capacity(tx.input.len());

    for (i, input) in tx.input.iter().enumerate() {
        let outpoint = &input.previous_output;

        let resolved = match parents.get(outpoint).map(Vec::as_slice) {
            Some([(parent_submission, packet)]) => {
                let resolved = ResolvedPrevout {
                    outpoint: packet.outpoint,
                    output: TxOut {
                        value: Amount::from_sat(packet.value),
                        script_pubkey: packet.script_pubkey.clone(),
                    },
                    submission: *parent_submission,
                    commitment: packet.commitment,
                };

                if resolved.outpoint != *outpoint {
                    return Err(fail(format!(
                        "resolved QTM prevout mismatch: input={i} expected={outpoint} resolved={}",
                        resolved.outpoint,
                    )));
                }

                if resolved.output.value.to_sat() != packet.value
                    || resolved.output.script_pubkey != packet.script_pubkey
                {
                    return Err(fail(format!(
                        "resolved QTM prevout output mismatch: input={i} outpoint={outpoint}"
                    )));
                }

                resolved
            }

            Some(_) => {
                return Err(fail(format!(
                    "ambiguous parent packets: input={i} outpoint={outpoint}"
                )));
            }

            None => {
                let parent_txid = outpoint.txid;

                let parent_transaction = fetch_decode(
                    &client,
                    format!(
                        "{MEMPOOL_SPACE_API}/tx/{parent_txid}/raw"
                    ),
                )
                .await
                .map_err(|e| {
                    fail(format!(
                        "Bitcoin parent transaction lookup failed: input={i} outpoint={outpoint}: {e}"
                    ))
                })?;

                let actual_parent_txid =
                    parent_transaction.compute_txid();

                if actual_parent_txid != parent_txid {
                    return Err(fail(format!(
                        "Bitcoin parent transaction ID mismatch: input={i} expected={parent_txid} actual={actual_parent_txid}"
                    )));
                }

                let parent_output = parent_transaction
                    .output
                    .get(outpoint.vout as usize)
                    .ok_or_else(|| {
                        fail(format!(
                            "Bitcoin parent output not found: input={i} outpoint={outpoint} outputs={}",
                            parent_transaction.output.len(),
                        ))
                    })?;

                ResolvedPrevout {
                    outpoint: *outpoint,
                    output: parent_output.clone(),
                    submission: 0,
                    commitment: [0u8; 32],
                }
            }
        };

        if resolved.outpoint != *outpoint {
            return Err(fail(format!(
                "resolved prevout mismatch: input={i} expected={outpoint} resolved={}",
                resolved.outpoint,
            )));
        }

        prevouts.push(resolved);
    }

    // Prepare PSBT using the finalized settlement and resolved prevouts.
    let mut psbt = BitcoinPsbt::from_settlement(&finalized, prevouts)
        .map_err(|e| {
            fail(format!(
                "Bitcoin PSBT preparation failed: {e}"
            ))
        })?;
        
        // Persist the unsigned PSBT behind the finalized submission ordinal.
//
// Storage:
//
// wirepackets/<submission>/psbt
//
// This is the PSBT constructed from the finalized settlement.
// Final signatures and witness data are added to the PSBT later.
let psbt_bytes = psbt.psbt.serialize();

persist_psbt(
    substrate,
    activation,
    &network,
    submission,
    &psbt_bytes,
)
.map_err(|e| {
    fail(format!(
        "Bitcoin PSBT persistence failed: substrate={substrate} activation={activation} network={network} submission={submission}: {e}"
    ))
})?;

let psbt_file = qp_hd::commands::psbt_file_path(
    substrate,
    activation,
    &network,
    submission,
);

let psbt_metadata = fs::metadata(&psbt_file)
    .map_err(|e| {
        fail(format!(
            "Bitcoin PSBT file verification failed: substrate={substrate} activation={activation} network={network} submission={submission} path={}: {e}",
            psbt_file.display(),
        ))
    })?;

if !psbt_metadata.is_file() {
    return Err(fail(format!(
        "Bitcoin PSBT persistence did not produce a regular file: substrate={substrate} activation={activation} network={network} submission={submission} path={}",
        psbt_file.display(),
    )));
}

println!(
    "bitcoin_psbt=persisted submission={submission} bytes={}",
    psbt_bytes.len(),
);

    println!(
        "bitcoin_psbt=prepared submission={submission} unsigned_txid={}",
        psbt.unsigned_txid(),
    );

    // Sign using the finalized settlement receipt's heritage state
    // and QTM coordinate.
    let settlementreceipt = finalized
        .receipt
        .as_ref()
        .ok_or_else(|| {
            fail("finalized settlement has no receipt")
        })?;

    let manifold = &settlementreceipt.event.heritage.state;
    let signing_coordinate = settlementreceipt.event.qtm.coordinate;

    let expected_script = crate::bit_block::derive_script_pubkey(
        signing_coordinate,
    )
    .map_err(|e| {
        fail(format!(
            "settlement signing script derivation failed: {e}"
        ))
    })?;

    if settlementreceipt.script_pubkey != expected_script {
        return Err(fail(
            "settlement receipt script does not match its QTM signing coordinate",
        ));
    }

    let unsigned_transaction = &psbt.psbt.unsigned_tx;
    let mut signed_transaction = unsigned_transaction.clone();

    // Sign each materialized input against its resolved previous output.
    for (index, payload_input) in payload.inputs.iter_mut().enumerate() {
        let transaction_input = unsigned_transaction
            .input
            .get(index)
            .ok_or_else(|| {
                fail(format!(
                    "PSBT transaction input missing: index={index}"
                ))
            })?;

        let outpoint = transaction_input.previous_output;

        let psbt_input = psbt
            .psbt
            .inputs
            .get(index)
            .ok_or_else(|| {
                fail(format!(
                    "PSBT input metadata missing: index={index}"
                ))
            })?;

        let previous_output = psbt_input
            .witness_utxo
            .as_ref()
            .ok_or_else(|| {
                fail(format!(
                    "PSBT witness UTXO missing: input={index} outpoint={outpoint}"
                ))
            })?;

        let value = previous_output.value.to_sat();

        if payload_input.previous_output != outpoint {
            return Err(fail(format!(
                "Bitcoin input outpoint mismatch: input={index} PSBT={outpoint} payload={}",
                payload_input.previous_output,
            )));
        }

        if payload_input.value != value {
            return Err(fail(format!(
                "Bitcoin input value mismatch: input={index} PSBT={value} payload={}",
                payload_input.value,
            )));
        }

        payload_input
            .sign(
                manifold,
                signing_coordinate,
                unsigned_transaction,
                index,
                value,
                &previous_output.script_pubkey,
            )
            .map_err(|e| {
                fail(format!(
                    "Bitcoin input signing failed: input={index} outpoint={outpoint}: {e}"
                ))
            })?;

        signed_transaction.input[index].script_sig =
            payload_input.script_sig.clone();

        signed_transaction.input[index].witness =
            payload_input.witness.clone();

        psbt.psbt.inputs[index].final_script_sig =
            Some(payload_input.script_sig.clone());

        psbt.psbt.inputs[index].final_script_witness =
            Some(payload_input.witness.clone());

        println!(
            "bitcoin_input=signed index={index} outpoint={outpoint} value_sat={value} witness_items={}",
            payload_input.witness.len(),
        );
    }

    // Submit the fully signed Bitcoin transaction to Electrum.
    let broadcast_txid = pipeline
        .electrum
        .submit(signed_transaction.clone())
        .map_err(|e| {
            fail(format!(
                "Electrum broadcast submission failed: {e}"
            ))
        })?;

    println!(
        "bitcoin_broadcast=submitted submission={submission} txid={broadcast_txid}",
    );

    println!(
        "bitcoin_psbt=signed submission={submission} txid={broadcast_txid}",
    );

    // Broadcast QTM packets after Bitcoin submission.
    for packet in wire_packets {
        pipeline.miner().broadcaster.publish(packet);
    }

    Ok(Some((
        finalized,
        psbt,
        retained_mass,
        commitment,
        submission,
    )))
}

pub fn decode_wirepackets(
    bytes: &[u8],
) -> Result<Vec<WirePacket>, SettlementError> {
    let mut rest = bytes;
    let mut packets = Vec::new();

    while !rest.is_empty() {
        let (head, tail) = rest
            .split_at_checked(4)
            .ok_or_else(|| {
                fail("truncated wire-packet frame header")
            })?;

        let len = u32::from_be_bytes(
            head.try_into()
                .map_err(|_| {
                    fail("invalid wire-packet frame header")
                })?,
        ) as usize;

        if !(WirePacket::MIN_SIZE..=WirePacket::MAX_SIZE)
            .contains(&len)
        {
            return Err(fail(format!(
                "invalid wire-packet frame length={len}"
            )));
        }

        let (frame, tail) = tail
            .split_at_checked(len)
            .ok_or_else(|| {
                fail("truncated wire-packet frame payload")
            })?;

        packets.push(
            WirePacket::deserialize(frame)
                .map_err(|e| {
                    fail(format!(
                        "wire-packet deserialization failed: {e}"
                    ))
                })?,
        );

        rest = tail;
    }

    if packets.is_empty() {
        return Err(fail(
            "persisted wire-packet file is empty",
        ));
    }

    Ok(packets)
}
