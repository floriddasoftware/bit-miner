use std::io::{Error as IoError, ErrorKind};

use qp_hd::qp44::Flow;

use bit_miner::{
    bitcoinevent_block::BitcoinEventBlockRuntime,
    observestream::ObservationResult,
};

fn parse_flow(value: &str) -> Result<Flow, IoError> {
    let value = value.trim();

    if value.eq_ignore_ascii_case("receive") {
        return Ok(Flow::Receive);
    }

    if let Some((kind, delta)) = value.split_once(':') {
        if kind.trim().eq_ignore_ascii_case("change") {
            let delta = delta.trim().parse::<u128>().map_err(|error| {
                IoError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid change delta: {error}"),
                )
            })?;

            return Ok(Flow::Change(delta));
        }
    }

    Err(IoError::new(
        ErrorKind::InvalidInput,
        format!(
            "invalid flow '{value}'. Expected receive or change:<delta>"
        ),
    ))
}

#[tokio::main]
async fn main() -> ObservationResult<()> {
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
        })?;

    let flow = parse_flow(flow_argument)?;

    let runtime = BitcoinEventBlockRuntime::initialize(
        activation,
        substrate,
        network,
        flow,
    )?;

    runtime.run().await
}
