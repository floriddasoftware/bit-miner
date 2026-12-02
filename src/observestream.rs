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
    bitcoinpsbt::BitcoinPsbt,
    broadcast::{FinalizedSettlement, WirePacket},
    observebitcointransaction::ObservedBitcoinTransaction,
    settlement::SettlementError,
    BitcoinObservationPipeline,
};

pub type Blockchain = CoinType;
pub type ObservationResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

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

/// Validates the clip and budget, advances the persisted sequential submission
/// gate before calling `pipeline.process()`, enforces `submission <= budget.max_events`,
/// persists Bitcoin inputs under the submission directory, persists serialized
/// WirePackets at `wirepackets/<submission>/wirepackets`, reloads and validates
/// the persisted packets, constructs the PSBT (prevout resolution happens inside
/// `BitcoinPsbt::from_settlement`), verifies the settlement receipt's signing
/// coordinate against its script, signs the PSBT, and broadcasts the Bitcoin
/// transaction and QTM packets.
pub async fn refresh(
    pipeline: &mut BitcoinObservationPipeline,
    substrate: &str,
    observed: ObservedBitcoinTransaction,
) -> PipelineOutcome {
    let activation = pipeline.activation();
    let network = pipeline.network().to_owned();

    pipeline.miner.clip(substrate).ok_or_else(|| {
        fail(format!("no active miner clip: substrate={substrate}"))
    })?;

    if observed.source.activation != activation {
        return Err(fail(format!(
            "observation activation mismatch: substrate={substrate} observation={} active={activation}",
            observed.source.activation,
        )));
    }

    let budget = load_budget(substrate, activation, &network).map_err(|e| {
        fail(format!(
            "budget load failed: substrate={substrate} activation={activation} network={network}: {e}"
        ))
    })?;

    // Persisted pre-processing submission gate: increments once per observation
    // attempt across refresh() calls and blocks pipeline.process() once exhausted.
    let submission =
        next_persisted_submission(substrate, activation, &network)?;

    if submission > budget.max_events {
        return Err(fail(format!(
            "submission budget exhausted before processing: substrate={substrate} activation={activation} network={network} submission={submission} max={}",
            budget.max_events,
        )));
    }

    
let Some((finalized, mut payload, retained_mass, commitment)) =
    pipeline.process(substrate, observed)?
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

// Validate materialized outputs against the finalized transaction.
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

// Persist all finalized outputs in one output file.
//
// wirepackets/<submission>/outputs/outputs
//
// The output file contains one record per output:
// output_index<TAB>vout<TAB>value<TAB>script_pubkey_hex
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

// Log the persisted output records.
// Keep the beginning and end of each script visible.
for (output_index, output) in payload.outputs.iter().enumerate() {
    let script_hex = hex::encode(output.script_pubkey.as_bytes());

    let abbreviated_script = if script_hex.len() > 16 {
        format!(
            "{}.....{}",
            &script_hex[..8],
            &script_hex[script_hex.len() - 8..],
        )
    } else {
        script_hex.clone()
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


    // Generate packet bytes for this submission.
    let generated = finalized.wire_packets(commitment);

    if generated.is_empty() {
        return Err(fail("finalized settlement produced no wire packets"));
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
            return Err(fail("wire-packet serialization failed"));
        }

        let len = u32::try_from(body.len()).map_err(|e| fail(e.to_string()))?;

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
    let packet_file =
        wirepackets_file_path(substrate, activation, &network, submission);

    let packet_metadata = fs::metadata(&packet_file).map_err(|e| {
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
    let persisted_bytes =
        load_wirepackets(substrate, activation, &network, submission).map_err(
            |e| {
                fail(format!(
                    "wire-packet reload failed: substrate={substrate} activation={activation} network={network} submission={submission}: {e}"
                ))
            },
        )?;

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

    if wire_packets.len() != generated.len() || !wire_packets.iter().all(matches)
    {
        return Err(fail(
            "persisted packets differ from finalized submission",
        ));
    }

    println!(
        "qtm_wirepackets=persisted substrate={substrate} activation={activation} network={network} submission={submission} commitment={} packets={} bytes={}",
        hex::encode(commitment),
        wire_packets.len(),
        persisted_bytes.len(),
    );

    // -----------------------------------------------------------------
    // PSBT construction.
    //
    // Prevout resolution is performed inside
    // BitcoinPsbt::from_settlement.
    // -----------------------------------------------------------------

    let observedtransaction =
    ObservedBitcoinTransaction::from_observedtransaction(
        tx.clone(),
        observed.source,
    );

let unsigned_tx = &observedtransaction.transaction;
let unsigned_tx_bytes = unsigned_tx.serialize();
let unsigned_txid = unsigned_tx.compute_txid();

println!(
    "\n========== BITCOIN PSBT OBSERVATION =========="
);

println!(
    "bitcoin_psbt=observed submission={submission} txid={unsigned_txid} version={} lock_time={} inputs={} outputs={} bytes={}",
    unsigned_tx.version,
    unsigned_tx.lock_time,
    unsigned_tx.input.len(),
    unsigned_tx.output.len(),
    unsigned_tx_bytes.len(),
);

// Instrument unsigned transaction inputs.
for (index, input) in unsigned_tx.input.iter().enumerate() {
    println!(
        "[psbt-input] index={index} outpoint={} sequence={} script_sig_bytes={} witness_items={} witness_bytes={}",
        input.previous_output,
        input.sequence.to_consensus_u32(),
        input.script_sig.len(),
        input.witness.len(),
        input.witness.iter().map(|item| item.len()).sum::<usize>(),
    );

    println!(
        "[psbt-input-script-sig] index={index} hex={}",
        hex::encode(input.script_sig.as_bytes()),
    );

    if input.witness.is_empty() {
        println!(
            "[psbt-input-witness] index={index} empty=true",
        );
    }

    for (witness_index, item) in input.witness.iter().enumerate() {
        println!(
            "[psbt-input-witness-item] input={index} item={witness_index} bytes={} hex={}",
            item.len(),
            hex::encode(item),
        );
    }
}

// Instrument unsigned transaction outputs.
for (index, output) in unsigned_tx.output.iter().enumerate() {
    println!(
        "[psbt-output] index={index} value_sat={} script_bytes={} script_hex={}",
        output.value.to_sat(),
        output.script_pubkey.len(),
        hex::encode(output.script_pubkey.as_bytes()),
    );
}

println!(
    "[psbt-transaction-hex] submission={submission} hex={}",
    hex::encode(&unsigned_tx_bytes),
);

// Persist the unsigned transaction/PSBT observation bytes.
persist_psbt(
    substrate,
    activation,
    &network,
    submission,
    &unsigned_tx_bytes,
)
.map_err(|e| {
    fail(format!(
        "Bitcoin PSBT persistence failed: substrate={substrate} activation={activation} network={network} submission={submission}: {e}"
    ))
})?;

println!(
    "bitcoin_psbt=persisted submission={submission} txid={unsigned_txid} bytes={}",
    unsigned_tx_bytes.len(),
);

println!(
    "bitcoin_psbt=prepared submission={submission} unsigned_txid={unsigned_txid}",
);

println!(
    "========== BITCOIN PSBT RE-OBSERVATION =========="
);

let Some((processed_finalized, payload, _, _)) =
    pipeline.process(substrate, observedtransaction)?
else {
    println!(
        "bitcoin_psbt=reobservation_skipped submission={submission}",
    );

    return Ok(None);
};

// The second pipeline process returns the authoritative
// payload for this spend transition.
let spendtxpayload = &payload;

let spendtx = &processed_finalized.transaction;
let spend_txid = spendtx.compute_txid();

println!(
    "\n========== BITCOIN SPEND TRANSITION =========="
);

println!(
    "[spend-transaction] submission={submission} txid={spend_txid} version={} lock_time={} inputs={} outputs={}",
    spendtx.version,
    spendtx.lock_time,
    spendtx.input.len(),
    spendtx.output.len(),
);

println!(
    "[spend-payload] inputs={} outputs={}",
    spendtxpayload.inputs.len(),
    spendtxpayload.outputs.len(),
);

// ---------------------------------------------------------
// Authoritative payload inputs.
// ---------------------------------------------------------

for (index, input) in spendtxpayload.inputs.iter().enumerate() {
    println!(
        "[spend-payload-input] index={index} outpoint={} value_sat={} sequence={} script_sig_bytes={} witness_items={} witness_bytes={}",
        input.previous_output,
        input.value,
        input.sequence.to_consensus_u32(),
        input.script_sig.len(),
        input.witness.len(),
        input.witness.iter().map(|item| item.len()).sum::<usize>(),
    );

    println!(
        "[spend-payload-input-script] index={index} hex={}",
        hex::encode(input.script_sig.as_bytes()),
    );

    for (witness_index, item) in input.witness.iter().enumerate() {
        println!(
            "[spend-payload-witness] input={index} item={witness_index} bytes={} hex={}",
            item.len(),
            hex::encode(item),
        );
    }

    if input.witness.is_empty() {
        println!(
            "[spend-payload-witness] input={index} empty=true",
        );
    }
}

// ---------------------------------------------------------
// Validate transaction inputs against the payload.
// ---------------------------------------------------------

if spendtxpayload.inputs.len() != spendtx.input.len() {
    return Err(fail(format!(
        "spend input count mismatch: payload={} transaction={}",
        spendtxpayload.inputs.len(),
        spendtx.input.len(),
    )));
}

for (index, (payload_input, tx_input)) in spendtxpayload
    .inputs
    .iter()
    .zip(&spendtx.input)
    .enumerate()
{
    if payload_input.previous_output != tx_input.previous_output {
        return Err(fail(format!(
            "spend input outpoint mismatch: index={index} payload={} transaction={}",
            payload_input.previous_output,
            tx_input.previous_output,
        )));
    }

    if payload_input.script_sig != tx_input.script_sig {
        return Err(fail(format!(
            "spend input scriptSig mismatch: index={index}",
        )));
    }

    if payload_input.witness != tx_input.witness {
        return Err(fail(format!(
            "spend input witness mismatch: index={index} payload_items={} transaction_items={}",
            payload_input.witness.len(),
            tx_input.witness.len(),
        )));
    }

    if payload_input.sequence != tx_input.sequence {
        return Err(fail(format!(
            "spend input sequence mismatch: index={index}",
        )));
    }

    println!(
        "[spend-input-validation] index={index} result=passed outpoint={} witness_items={}",
        tx_input.previous_output,
        tx_input.witness.len(),
    );
}

// ---------------------------------------------------------
// Authoritative payload outputs.
// ---------------------------------------------------------

for (index, output) in spendtxpayload.outputs.iter().enumerate() {
    let script_hex = hex::encode(output.script_pubkey.as_bytes());

    // Preserve the beginning and end of the script while
    // keeping the middle out of the log.
    let script_preview = if script_hex.len() > 16 {
        format!(
            "{}.....{}",
            &script_hex[..8],
            &script_hex[script_hex.len() - 8..],
        )
    } else {
        script_hex
    };

    println!(
        "[spend-payload-output] index={index} vout={} value_sat={} script_bytes={} script_pubkey={}",
        output.vout,
        output.value,
        output.script_pubkey.len(),
        script_preview,
    );
}

// ---------------------------------------------------------
// Validate transaction outputs against the payload.
// ---------------------------------------------------------

if spendtxpayload.outputs.len() != spendtx.output.len() {
    return Err(fail(format!(
        "spend output count mismatch: payload={} transaction={}",
        spendtxpayload.outputs.len(),
        spendtx.output.len(),
    )));
}

for (index, (payload_output, tx_output)) in spendtxpayload
    .outputs
    .iter()
    .zip(&spendtx.output)
    .enumerate()
{
    if payload_output.vout as usize != index {
        return Err(fail(format!(
            "spend output vout mismatch: index={index} payload_vout={}",
            payload_output.vout,
        )));
    }

    if payload_output.value != tx_output.value.to_sat() {
        return Err(fail(format!(
            "spend output value mismatch: index={index} payload={} transaction={}",
            payload_output.value,
            tx_output.value.to_sat(),
        )));
    }

    if payload_output.script_pubkey != tx_output.script_pubkey {
        return Err(fail(format!(
            "spend output scriptPubKey mismatch: index={index}",
        )));
    }

    println!(
        "[spend-output-validation] index={index} result=passed value_sat={} script_bytes={}",
        tx_output.value.to_sat(),
        tx_output.script_pubkey.len(),
    );
}

// ---------------------------------------------------------
// Persist authoritative second-pass spend outputs.
// ---------------------------------------------------------

let spend_outputs = spendtxpayload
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
    &spend_outputs,
)
.map_err(|e| {
    fail(format!(
        "spend output persistence failed: substrate={substrate} activation={activation} network={network} submission={submission}: {e}"
    ))
})?;

println!(
    "bitcoin_spend_outputs=persisted substrate={substrate} activation={activation} network={network} submission={submission} outputs={}",
    spend_outputs.len(),
);

println!(
    "[spend-validation] submission={submission} result=passed txid={spend_txid} inputs={} outputs={}",
    spendtxpayload.inputs.len(),
    spendtxpayload.outputs.len(),
);

println!(
    "========== END BITCOIN SPEND TRANSITION ==========\n"
);

    // -----------------------------------------------------------------
    // Signing.
    //
    // Use the original finalized settlement receipt and its QTM
    // coordinate to sign the persisted PSBT.
    // -----------------------------------------------------------------

    let settlementreceipt = finalized
        .receipt
        .as_ref()
        .ok_or_else(|| fail("finalized settlement has no receipt"))?;

    let manifold = &settlementreceipt.event.heritage.state;
    let signing_coordinate = settlementreceipt.event.qtm.coordinate;

    let expected_script =
        processed_finalized.transaction.outpu.script_pubkey;

    if settlementreceipt.script_pubkey != expected_script {
        return Err(fail(
            "settlement receipt script does not match its QTM signing coordinate",
        ));
    }

    let unsigned_transaction = &psbt.psbt.unsigned_tx;
    let mut signed_transaction = unsigned_transaction.clone();

    for (index, payload_input) in payload.inputs.iter_mut().enumerate() {
        let transaction_input =
            unsigned_transaction.input.get(index).ok_or_else(|| {
                fail(format!(
                    "PSBT transaction input missing: index={index}"
                ))
            })?;

        let outpoint = transaction_input.previous_output;

        let psbt_input = psbt.psbt.inputs.get(index).ok_or_else(|| {
            fail(format!(
                "PSBT input metadata missing: index={index}"
            ))
        })?;

        let previous_output =
            psbt_input.witness_utxo.as_ref().ok_or_else(|| {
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

    // -----------------------------------------------------------------
    // Bitcoin broadcast.
    // -----------------------------------------------------------------

    let broadcast_txid = pipeline
        .electrum
        .submit(signed_transaction)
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

    // -----------------------------------------------------------------
    // QTM broadcast.
    // -----------------------------------------------------------------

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