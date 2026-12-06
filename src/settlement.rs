
use std::{
    error::Error,
    fmt,
    io,
};

use bitcoin::{ScriptBuf, Transaction, Txid};
use qp_hd::{PQ44Event, QP44Event};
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

const BITCOIN_FINALITY_CONFIRMATIONS: u64 = 6;

/// Confirmation status returned alongside a finalized transaction.
///
/// `confirmations == 0` and `block_height == None` means that no
/// on-chain confirmation has been established yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmationFinality {
    Pending,
    Waiting,
    Confirmed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmationReport {
    pub txid: Txid,
    pub block_height: Option<u64>,
    pub confirmations: u64,
    pub finality: ConfirmationFinality,
}

impl ConfirmationReport {
    #[inline(always)]
    pub fn pending(txid: Txid) -> Self {
        Self {
            txid,
            block_height: None,
            confirmations: 0,
            finality: ConfirmationFinality::Pending,
        }
    }

    #[inline(always)]
    pub fn from_chain(
        txid: Txid,
        block_height: u64,
        confirmations: u64,
    ) -> Self {
        Self {
            txid,
            block_height: Some(block_height),
            confirmations,
            finality: if confirmations >= BITCOIN_FINALITY_CONFIRMATIONS {
                ConfirmationFinality::Confirmed
            } else {
                ConfirmationFinality::Waiting
            },
        }
    }

    #[inline(always)]
    pub fn is_confirmed(&self) -> bool {
        self.finality == ConfirmationFinality::Confirmed
    }
}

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
            Self::Unsupported(message) => {
                write!(f, "Unsupported: {message}")
            }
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
    /// Create a settlement receipt after the requested processing stage.
    ///
    /// `Pending` is used by `process`: a signed transaction is not
    /// proof that Bitcoin has accepted or confirmed it.
    #[inline(always)]
    fn settle(
        receipt: EventReceipt,
        script_sig: ScriptBuf,
        state: SettlementState,
    ) -> Result<SettlementReceipt, SettlementError> {
        let EventReceipt {
            event,
            locked,
            ..
        } = receipt;

        Ok(SettlementReceipt::new(
            Self::balance(event),
            state,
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

    /// Eviction is an internal QP settlement operation. It does not
    /// represent a Bitcoin transaction confirmation.
    #[inline(always)]
    pub fn evict(
        &self,
        receipt: EventReceipt,
    ) -> Result<SettlementReceipt, SettlementError> {
        Self::settle(
            receipt,
            ScriptBuf::new(),
            SettlementState::Success,
        )
    }

    #[inline(always)]
    pub fn new(_substrate: impl Into<String>) -> Self {
        Self
    }

    /// Convert known chain data into a confirmation report.
    ///
    /// Call this when an Electrum/node lookup supplies the transaction's
    /// containing block height and current confirmation count.
    #[inline(always)]
    pub fn confirmation_report(
        &self,
        txid: Txid,
        block_height: u64,
        confirmations: u64,
    ) -> ConfirmationReport {
        let report = ConfirmationReport::from_chain(
            txid,
            block_height,
            confirmations,
        );

        println!(
            "\n==============================================\n\
             BITCOIN CONFIRMATION UPDATE\n\
             ==============================================\n\
             Chain        : Bitcoin\n\
             TXID         : {}\n\
             Block Height : {}\n\
             Confirmations: {}\n\
             Finality     : {}\n\
             ==============================================\n",
            report.txid,
            report
                .block_height
                .map(|height| height.to_string())
                .unwrap_or_else(|| "pending".to_owned()),
            report.confirmations,
            match report.finality {
                ConfirmationFinality::Pending => "PENDING",
                ConfirmationFinality::Waiting => "WAITING",
                ConfirmationFinality::Confirmed => "CONFIRMED",
            },
        );

        report
    }

    /// Materialize and sign the transaction, then return its initial
    /// confirmation state.
    ///
    /// The returned confirmation report is Pending. This method does not
    /// claim that the transaction has been broadcast or mined.
    #[inline]
    pub fn process(
        &self,
        receipt: EventReceipt,
        bitcoin_inputs: Vec<BitcoinInput>,
        observed: ObservedBitcoinTransaction,
        submission: usize,
    ) -> Result<
        (FinalizedSettlement, BitcoinPayload, ConfirmationReport),
        SettlementError,
    > {
        if bitcoin_inputs.is_empty() {
            return Err(SettlementError::Unsupported(
                "cannot settle a transaction without authorized Bitcoin inputs",
            ));
        }

        // Preserve the event fields while constructing the transition
        // direction needed by transaction materialization.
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

        // Rebuild the receipt so the signing helper receives the complete
        // authoritative event, including its QTM coordinate and script.
        let signing_receipt = EventReceipt {
            event: QP44Event {
                heritage: direction.heritage(),
                qtm,
                depth,
            },
            state,
            locked,
            script_pubkey,
        };

        let source = observed.source;

        // Materialization constructs the exact transaction and signs every
        // input against its actual previous-output value and script.
        let (transaction, payload) = Self::materialize(
            &signing_receipt,
            bitcoin_inputs,
            observed,
            &direction,
            submission,
        )?;

        let txid = transaction.compute_txid();

        // Native SegWit inputs normally have an empty scriptSig. Preserve
        // the first input's scriptSig in the QP settlement receipt.
        let script_sig = transaction
            .input
            .first()
            .map(|input| input.script_sig.clone())
            .ok_or_else(|| {
                SettlementError::Backend(
                    "Materialized transaction has no inputs".into(),
                )
            })?;

        // A signed transaction is still pending until chain confirmation.
        let settlement_receipt = Self::settle(
            signing_receipt,
            script_sig,
            SettlementState::Pending,
        )?;

        let finalized = FinalizedSettlement::new(
            Some(settlement_receipt),
            transaction,
            Some(source),
            Some(payload.clone()),
            Some(submission),
        );

        let confirmations = ConfirmationReport::pending(txid);

        Ok((
            finalized,
            payload,
            confirmations,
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

    #[inline]
    fn materialize(
        event_receipt: &EventReceipt,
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
                event_receipt,
                bitcoin_inputs,
                observed.source,
                direction,
                submission,
            )
            .map_err(|error| {
                SettlementError::Backend(error.to_string())
            })?;

        Ok((materialized.transaction, payload))
    }
}
