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
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let _ = rustls::crypto::ring::default_provider()
        .install_default();

    let args = std::env::args().collect::<Vec<_>>();

    let activation = args
        .get(1)
        .ok_or_else(|| {
            IoError::new(ErrorKind::InvalidInput, "missing activation")
        })?
        .parse::<u64>()?;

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

    // Create the observation pipeline.
    // Explicitly coerce SettlementError into the main error type.
    let mut pipeline = BitcoinObservationPipeline::new(
        activation,
        &substrate,
        &network,
    )
    .map_err(
        |error| -> Box<dyn Error + Send + Sync> {
            Box::new(error)
        },
    )?;

    // Establish the pre-receive Exile direction.
    //
    // The Exile constant is the blockchain direction.
    // The later Receive event remains the post-receive direction.
    pipeline
        .miner_mut()
        .submit(&substrate, activation)?;

    let transaction = pipeline
        .miner_mut()
        .transaction
        .take()
        .ok_or_else(|| {
            IoError::new(
                ErrorKind::NotFound,
                "miner did not retain its initial QuantumTransaction",
            )
        })?;

    let sender_heritage = match transaction.constant {
        PersistedEvent::Exile(event) => event.heritage,

        _ => {
            let error: Box<dyn Error + Send + Sync> =
                Box::new(IoError::new(
                    ErrorKind::InvalidData,
                    "initial miner constant is not a pre-receive Exile event",
                ));

            return Err(error);
        }
    };

    let blockchain = Miner::direction(
        sender_heritage,
        Scale::Global,
    );

    // BitcoinEventBlock takes ownership of the pipeline and takes
    // the inbound TCP receiver exactly once in its constructor.
    let mut event_block = BitcoinEventBlock::new(
        pipeline,
        blockchain,
    )?;

    // Build render windows from the pipeline now owned by EventBlock.
    let mut windows = event_block
        .pipeline()
        .miner()
        .clips()
        .iter()
        .map(|clip| {
            RenderState::window(clip.substrate.clone())
        })
        .collect::<Vec<_>>();

    let mut stream = MempoolSpaceStream::connect(
        activation,
        MempoolStreamMode::TransactionIds,
    )
    .await?;

    loop {
        for window in &mut windows {
            let substrate = window.substrate.clone();

            let flow = parse_flow(&flow_argument)?;

            match stream
                .stream(
                    &substrate,
                    event_block.pipeline_mut(),
                    flow,
                )
                .await?
            {
                Ok(Some(_)) => {}

                Ok(None) => {}

                Err(error) => {
                    eprintln!(
                        "Pipeline settlement failed for {}: {}",
                        substrate,
                        error,
                    );

                    let error: Box<dyn Error + Send + Sync> =
                        Box::new(error);

                    // Stop the entire BitMiner run.
                    return Err(error);
                }
            }
        }
    }
}
