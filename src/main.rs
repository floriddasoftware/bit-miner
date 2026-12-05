use std::{
    error::Error,
    io::{Error as IoError, ErrorKind},
};

use qp_hd::qp44::Flow;

use bit_miner::{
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
        .ok_or("missing activation")?
        .parse::<u64>()?;

    let substrate = args
        .get(2)
        .ok_or("missing substrate")?
        .clone();

    let network = args
        .get(3)
        .ok_or("missing network")?
        .clone();

    let flow_argument = args
        .get(4)
        .ok_or(
            "missing flow: expected receive or change:<delta>"
        )?
        .clone();

    let mut pipeline = BitcoinObservationPipeline::new(
        activation,
        &substrate,
        &network,
    )?;

    // Take ownership of the inbound TCP receiver exactly once.
    let mut inbound = pipeline
        .miner_mut()
        .take_inbound()
        .ok_or_else(|| {
            IoError::new(
                ErrorKind::AlreadyExists,
                "inbound TCP receiver already taken",
            )
        })?;

    let mut windows = pipeline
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

            // Resolve the caller-supplied flow for this observation.
            let flow = parse_flow(&flow_argument)?;

            match stream
                .stream(
                    &substrate,
                    &mut pipeline,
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

                    // Explicitly coerce SettlementError into the
                    // main() error type before returning.
                    let error: Box<dyn Error + Send + Sync> =
                        Box::new(error);

                    // Stop the entire BitMiner run.
                    return Err(error);
                }
            }
        }
    }
}
