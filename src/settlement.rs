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
    ) -> Result<SettlementReceipt, SettlementError> {
        let EventReceipt { event, locked, .. } = receipt;

        let script_pubkey =
            crate::bit_block::derive_script_pubkey(event.qtm.coordinate)
                .map_err(|error| SettlementError::Backend(error.to_string()))?;

        Ok(SettlementReceipt::new(
            Self::balance(event),
            SettlementState::Success,
            locked,
            script_pubkey,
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
        Self::settle(receipt)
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
        ..
    } = receipt;

    let QP44Event {
        heritage,
        qtm,
        depth,
    } = event;

    let direction = Direction::from_heritage(heritage, Scale::Global);
    let manifold = &direction.heritage().state;

    // Materialize before settlement.
    let (transaction, payload) = Self::materialize(
        manifold,
        bitcoin_inputs,
        observed,
        &direction,
        submission,
    )?;

    // Obtain script_sig from the materialized transaction.
    let script_sig = transaction
        .input
        .first()
        .map(|input| input.script_sig.clone())
        .ok_or_else(|| {
            SettlementError::Materialization(
                "Materialized transaction has no inputs".into(),
            )
        })?;

    // Reconstruct the event receipt with the derived heritage.
    let receipt = EventReceipt {
        event: QP44Event {
            heritage: direction.into_heritage(),
            qtm,
            depth,
        },
        state,
        locked,
        script_pubkey: ScriptBuf::new(),
    };

    // Settle only after successful materialization.
    let SettlementReceipt {
        event,
        state,
        locked,
        ..
    } = Self::settle(receipt)?;

    let receipt = SettlementReceipt::new(
        event,
        state,
        locked,
        script_sig,
    );

    Ok((
        FinalizedSettlement::new(Some(receipt), transaction),
        payload,
    ))
}

    #[inline(always)]
    pub fn coinbase(
        &self,
        transaction: Transaction,
    ) -> FinalizedSettlement {
        FinalizedSettlement::new(None, transaction)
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
