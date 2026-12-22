
use std::{
    error::Error,
    io::{Error as IoError, ErrorKind},
};

use qp_hd::{
    qp44::Flow,
    PersistedEvent,
};

use qtm_graph::graph::scale::Scale;

use bit_miner::{
    bitcoinevent_block::BitcoinEventBlock,
    miner::Miner,
    observestream::{
        MempoolSpaceStream,
        MempoolStreamMode,
    },
    settlement::SettlementError,
    BitcoinObservationPipeline,
    RenderState,
};

fn parse_flow(value: &str) -> Result<Flow, IoError> {
    let value = value.trim();

    if value.eq_ignore_ascii_case("receive") {
        return Ok(Flow::Receive);
    }

    if let Some(delta) = value
        .strip_prefix("change:")
        .or_else(|| value.strip_prefix("CHANGE:"))
    {
        let delta = delta.parse::<u128>().map_err(|error| {
            IoError::new(
                ErrorKind::InvalidInput,
                format!("invalid change delta: {error}"),
            )
        })?;

        return Ok(Flow::Change(delta));
    }

    Err(IoError::new(
        ErrorKind::InvalidInput,
        format!(
            "invalid flow '{value}'. Expected receive or change:<delta>"
        ),
    ))
}

#[tokio::main]
async fn main() -> Result<(), SettlementError> {
    let _ = rustls::crypto::ring::default_provider()
        .install_default();

    let args = std::env::args().collect::<Vec<_>>();

    let activation = args
    .get(1)
    .ok_or_else(|| {
        IoError::new(ErrorKind::InvalidInput, "missing activation")
    })?
    .parse::<u64>()
    .map_err(|error| {
        SettlementError::Backend(format!(
            "invalid activation: {error}"
        ))
    })?;

    let substrate = args
        .get(2)
        .ok_or_else(|| {
            IoError::new(ErrorKind::InvalidInput, "missing substrate")
        })?
        .clone();

    let network = args
        .get(3)
        .ok_or_else(|| {
            IoError::new(ErrorKind::InvalidInput, "missing network")
        })?
        .clone();

    let flow_argument = args
        .get(4)
        .ok_or_else(|| {
            IoError::new(
                ErrorKind::InvalidInput,
                "missing flow: expected receive or change:<delta>",
            )
        })?
        .clone();

    let flow = parse_flow(&flow_argument)?;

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
            IoError::new(
                ErrorKind::NotFound,
                "miner did not retain its initial QuantumTransaction",
            )
        })?;

    let sender_heritage = match transaction.constant {
        PersistedEvent::Exile(event) => event.heritage,

        _ => {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                "initial miner constant is not a pre-receive Exile event",
            )
            .into());
        }
    };

    // RenderState owns the initial Direction for this event block.
    let mut window = RenderState::window(substrate.clone());

    window.frames(sender_heritage, Scale::Global);

    let blockchain = window.direction.take().ok_or_else(|| {
        IoError::new(
            ErrorKind::InvalidData,
            "RenderState did not initialize its blockchain direction",
        )
    })?;

    let mut event_block = BitcoinEventBlock::new(
        pipeline,
        blockchain,
    )?;

    // One event-block-owned connection can subscribe to multiple modes.
    let stream_modes = [
        MempoolStreamMode::TransactionIds,
        MempoolStreamMode::FullTransactions,
    ];

    println!(
        "bitcoin_runtime=initialized substrate={} activation={} network={} flow={}",
        substrate,
        activation,
        network,
        flow_argument,
    );

    println!(
        "bitcoin_event_block=initialized height={} coordinate={} commitment={}",
        event_block.blockchain_height(),
        hex::encode(event_block.blockchain_coordinate()),
        hex::encode(event_block.blockchain_commitment()),
    );

    // The EventBlock owns all external stream clients and connection
    // lifecycles. No WebSocket client is created or retained by main.
    println!(
        "bitcoin_event_block=starting_stream substrate={} activation={} network={} modes={}",
        substrate,
        activation,
        network,
        stream_modes.len(),
    );

    loop {
        let outcome = event_block
            .stream(
                &window.substrate,
                flow,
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

                // Preserve and propagate the original settlement error.
                return Err(error.into());
            }
        }
    }
}
