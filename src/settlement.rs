use std::{
    error::Error,
    fmt,
    io,
};

use bitcoin::{ScriptBuf, Transaction, Txid};
use qp_hd::{PQ44Event, QP44Event};

use crate::{
    bitcoinoutputqpinput::BitcoinOutput,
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
    /// Create a settlement receipt for the requested processing stage.
    ///
    /// `Pending` is used by `process`: a signed transaction is not proof
    /// that Bitcoin has accepted or confirmed it.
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

    /// Materialize and sign the consolidation transaction, then return
    /// its initial confirmation state.
    ///
    /// The collector supplies both the selected inputs and the single
    /// destination output whose scriptPubKey it has already assigned.
    ///
    /// The output is forwarded unchanged to `new_transact()`. This
    /// layer does not create, mutate, or reassign destination outputs.
    ///
    /// The receipt is transferred into `new_transact()`, where Direction
    /// is constructed from its Heritage. The same Heritage is returned
    /// in the receipt after signing, without cloning.
    ///
    /// The returned confirmation report is Pending. This method does not
    /// claim that the transaction has been broadcast or mined.
    #[inline]
    pub fn process(
        &self,
        receipt: EventReceipt,
        bitcoin_inputs: Vec<BitcoinInput>,
        bitcoin_outputs: Vec<BitcoinOutput>,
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

        if bitcoin_outputs.len() != 1 {
            return Err(SettlementError::Backend(format!(
                "Bitcoin consolidation requires exactly one collector-assigned output; received {}",
                bitcoin_outputs.len(),
            )));
        }

        // Preserve the source before materialization consumes the
        // observed transaction wrapper.
        let source = observed.source.clone();

        // Materialization consumes the receipt, constructs Direction
        // internally, signs the inputs, and returns the receipt with
        // its original Heritage ownership restored.
        //
        // The already-assigned collector output is passed through.
        let (
            transaction,
            payload,
            signing_receipt,
        ) = Self::materialize(
            receipt,
            bitcoin_inputs,
            bitcoin_outputs,
            source.clone(),
            submission,
        )?;

        let txid = transaction.compute_txid();

        let script_sig = transaction
            .input
            .first()
            .map(|input| input.script_sig.clone())
            .ok_or_else(|| {
                SettlementError::Backend(
                    "Materialized transaction has no inputs".into(),
                )
            })?;

        // The returned receipt is now consumed by settlement.
        // No Heritage clone or second Direction is required.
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

    /// Materialize using the receipt-owned Heritage.
    ///
    /// `new_transact()` constructs Direction internally and returns
    /// the receipt after signing, so this layer never constructs or
    /// separately owns a Direction.
    ///
    /// The collector-assigned output is consumed by the transaction
    /// builder without being reassigned here.
    #[inline]
    fn materialize(
        receipt: EventReceipt,
        bitcoin_inputs: Vec<BitcoinInput>,
        bitcoin_outputs: Vec<BitcoinOutput>,
        source: crate::observestream::BitcoinObservationSource,
        submission: usize,
    ) -> Result<
        (Transaction, BitcoinPayload, EventReceipt),
        SettlementError,
    > {
        if bitcoin_inputs.is_empty() {
            return Err(SettlementError::Unsupported(
                "cannot materialize a transaction without inputs",
            ));
        }

        if bitcoin_outputs.len() != 1 {
            return Err(SettlementError::Backend(format!(
                "cannot materialize consolidation with {} destination outputs; expected exactly one",
                bitcoin_outputs.len(),
            )));
        }

        let (materialized, payload, receipt) =
            ObservedBitcoinTransaction::new_transact(
                receipt,
                bitcoin_inputs,
                bitcoin_outputs,
                source,
                submission,
            )
            .map_err(|error| {
                SettlementError::Backend(error.to_string())
            })?;

        Ok((
            materialized.transaction,
            payload,
            receipt,
        ))
    }
}
