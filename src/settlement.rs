use std::{
    error::Error,
    fmt,
    io,
};

use bitcoin::Transaction;
use qp_hd::{PQ44Event, QP44Event};
use quantom_value::QuantPerm;
use qtm_graph::graph::{
    frame::Direction,
    scale::Scale,
};

use crate::{
    bitcoinpayload::BitcoinPayload,
    bitcoinreceipt::SettlementReceipt,
    broadcast::FinalizedSettlement,
    observebitcointransaction::ObservedBitcoinTransaction,
    qpeventreceipt::EventReceipt,
    qpoutputsbitcoininput::BitcoinInput,
    sharedtypes::SettlementState,
};

#[derive(Debug)]
pub enum SettlementError {
    Backend(String),
    Unsupported(&'static str),
    Io(io::Error),
}

impl fmt::Display for SettlementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend(message) => write!(f, "{message}"),
            Self::Unsupported(message) => write!(f, "Unsupported: {message}"),
            Self::Io(error) => write!(f, "{error}"),
        }
    }
}

impl Error for SettlementError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for SettlementError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub struct SettlementEngine;

impl SettlementEngine {
    
#[inline(always)]
fn settle(
    receipt: EventReceipt,
    script_sig: bitcoin::ScriptBuf,
) -> Result<SettlementReceipt, SettlementError> {
    let EventReceipt {
        event,
        locked,
        ..
    } = receipt;

    Ok(SettlementReceipt::new(
        Self::balance(event),
        SettlementState::Success,
        locked,
        script_sig,
    ))
}


    #[inline(always)]
    pub fn balance(event: QP44Event) -> PQ44Event {
        let activation = event
            .heritage
            .state
            .activations()
            .saturating_sub(1);

        PQ44Event::balance_until(
            event.heritage,
            &event.qtm,
            event.depth,
            activation,
        )
    }

#[inline(always)]
pub fn evict(
    &self,
    receipt: EventReceipt,
) -> Result<SettlementReceipt, SettlementError> {
    Self::settle(receipt, bitcoin::ScriptBuf::new())
}

    #[inline(always)]
    pub fn new(_substrate: impl Into<String>) -> Self {
        Self
    }

    #[inline(always)]
    pub fn confirmation_report(
        &self,
        txid: bitcoin::Txid,
        block_height: u64,
        confirmations: u64,
    ) {
        println!(
            "\n==============================================\n\
             BITCOIN CONFIRMATION UPDATE\n\
             ==============================================\n\
             Chain        : Bitcoin\n\
             TXID         : {txid}\n\
             Block Height : {block_height}\n\
             Confirmations: {confirmations}\n\
             Finality     : {}\n\
             ==============================================\n",
            if confirmations >= 6 {
                "CONFIRMED"
            } else {
                "WAITING"
            }
        );
    }



#[inline(always)]
pub fn process(
    &self,
    receipt: EventReceipt,
    bitcoin_inputs: Vec<BitcoinInput>,
    observed: ObservedBitcoinTransaction,
    submission: usize,
) -> Result<(FinalizedSettlement, BitcoinPayload), SettlementError> {
    let EventReceipt {
        event,
        state,
        locked,
        script_pubkey,
    } = receipt;

    let QP44Event {
        heritage,
        qtm,
        depth,
    } = event;

    let direction = Direction::from_heritage(
        heritage,
        Scale::Global,
    );

    let manifold = &direction.heritage().state;
    
    let source = observed.source;

    // Materialize before settlement.
    let (transaction, payload) = Self::materialize(
        manifold,
        bitcoin_inputs,
        observed,
        &direction,
        submission,
    )?;

    // The materialized transaction must contain an input.
    let script_sig = transaction
        .input
        .first()
        .map(|input| input.script_sig.clone())
        .ok_or_else(|| {
            SettlementError::Backend(
                "Materialized transaction has no inputs".into(),
            )
        })?;

    // Preserve the original EventReceipt locking script.
    let receipt = EventReceipt {
        event: QP44Event {
            heritage: direction.into_heritage(),
            qtm,
            depth,
        },
        state,
        locked,
        script_pubkey,
    };

    // Settlement occurs only after successful materialization.
    let receipt = Self::settle(receipt, script_sig)?;

    let finalized = FinalizedSettlement::new(
        Some(receipt),
        transaction,
        Some(source),
        Some(payload.clone()),
        Some(submission),
    );

    Ok((
        finalized,
        payload,
    ))
}


    #[inline(always)]
    pub fn coinbase(
        &self,
        transaction: Transaction,
    ) -> FinalizedSettlement {
        FinalizedSettlement::new(
            None,
            transaction,
            None,
            None,
            None,
        )
    }

    #[inline(always)]
    fn materialize(
        manifold: &QuantPerm,
        bitcoin_inputs: Vec<BitcoinInput>,
        observed: ObservedBitcoinTransaction,
        direction: &Direction,
        submission: usize,
    ) -> Result<(Transaction, BitcoinPayload), SettlementError> {
        if bitcoin_inputs.is_empty() {
            return Err(SettlementError::Unsupported(
                "cannot materialize a transaction without inputs",
            ));
        }

        let (materialized, payload) =
            ObservedBitcoinTransaction::new_transact(
                manifold,
                bitcoin_inputs,
                observed.source,
                direction,
                submission,
            )
            .map_err(|error| SettlementError::Backend(error.to_string()))?;

        Ok((materialized.transaction, payload))
    }
}
