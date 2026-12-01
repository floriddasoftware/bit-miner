use std::{
    collections::HashSet,
    error::Error,
    io::{Error as IoError, ErrorKind},
};

use bitcoin::{
    psbt::Psbt,
    OutPoint,
    TxOut,
    Txid,
};

use crate::{
    broadcast::{
        FinalizedSettlement,
        WirePacket,
    },
};

pub type BitcoinPsbtResult<T> =
    Result<T, Box<dyn Error + Send + Sync>>;

pub struct ResolvedPrevout {
    pub outpoint: OutPoint,
    pub output: TxOut,
    pub submission: u64,
    pub commitment: [u8; 32],
}

pub trait PrevoutResolver {
    /// Resolve a previous output using its persisted parent context.
    ///
    /// The submission and commitment identify the parent context
    /// associated with the previous output.
    fn resolve(
        &self,
        outpoint: &OutPoint,
        submission: u64,
        commitment: [u8; 32],
    ) -> BitcoinPsbtResult<ResolvedPrevout>;

    /// Resolve one transaction input using its input index.
    ///
    /// Implementations must map input_index to the persisted input
    /// context, then resolve the corresponding parent submission
    /// and commitment.
    fn resolve_input(
        &self,
        outpoint: &OutPoint,
        input_index: usize,
        settlement_commitment: [u8; 32],
    ) -> BitcoinPsbtResult<ResolvedPrevout>;

    #[inline]
    fn resolve_packet(
        &self,
        packet: &WirePacket,
        submission: u64,
    ) -> BitcoinPsbtResult<ResolvedPrevout> {
        let resolved = self.resolve(
            &packet.outpoint,
            submission,
            packet.commitment,
        )?;

        let invalid = |message: String| {
            IoError::new(ErrorKind::InvalidData, message)
        };

        if resolved.outpoint != packet.outpoint {
            return Err(invalid(format!(
                "parent outpoint mismatch: expected={} resolved={}",
                packet.outpoint,
                resolved.outpoint,
            ))
            .into());
        }

        if resolved.submission != submission {
            return Err(invalid(format!(
                "parent submission mismatch: expected={} resolved={}",
                submission,
                resolved.submission,
            ))
            .into());
        }

        if resolved.commitment != packet.commitment {
            return Err(invalid(format!(
                "parent commitment mismatch: submission={}",
                submission,
            ))
            .into());
        }

        if resolved.output.value.to_sat() != packet.value {
            return Err(invalid(format!(
                "parent value mismatch: outpoint={} expected={} resolved={}",
                packet.outpoint,
                packet.value,
                resolved.output.value.to_sat(),
            ))
            .into());
        }

        if resolved.output.script_pubkey != packet.script_pubkey {
            return Err(invalid(format!(
                "parent script mismatch: outpoint={}",
                packet.outpoint,
            ))
            .into());
        }

        Ok(resolved)
    }
}

pub struct BitcoinPsbt {
    pub psbt: Psbt,
    pub unsigned_txid: Txid,
}

impl BitcoinPsbt {
    #[inline]
    pub fn from_settlement(
        finalized: &FinalizedSettlement,
        resolver: &dyn PrevoutResolver,
    ) -> BitcoinPsbtResult<Self> {
        let transaction = &finalized.transaction;

        // Derive the settlement commitment from the finalized receipt.
        let settlement_receipt = finalized
            .receipt
            .as_ref()
            .ok_or_else(|| {
                IoError::new(
                    ErrorKind::InvalidData,
                    "finalized settlement has no receipt",
                )
            })?;

        let settlement_commitment =
            settlement_receipt.event.qtm.commitment;

        // Resolve each transaction input internally.
        //
        // Input indexes are independent of parent submission
        // ordinals. The resolver owns the persisted input-context
        // mapping for each input.
        let mut resolved_prevouts =
            Vec::with_capacity(transaction.input.len());

        let mut seen = HashSet::with_capacity(
            transaction.input.len(),
        );

        for (input_index, transaction_input) in
            transaction.input.iter().enumerate()
        {
            let outpoint =
                &transaction_input.previous_output;

            let prevout = resolver
                .resolve_input(
                    outpoint,
                    input_index,
                    settlement_commitment,
                )
                .map_err(|error| {
                    IoError::new(
                        ErrorKind::InvalidData,
                        format!(
                            "prevout resolution failed: input_index={} outpoint={}: {}",
                            input_index,
                            outpoint,
                            error,
                        ),
                    )
                })?;

            // Validate that the resolver returned the exact
            // transaction input being resolved.
            if prevout.outpoint != *outpoint {
                return Err(IoError::new(
                    ErrorKind::InvalidData,
                    format!(
                        "prevout order mismatch at input_index={}: expected={} resolved={}",
                        input_index,
                        outpoint,
                        prevout.outpoint,
                    ),
                )
                .into());
            }

            // Prevent the same previous output from being used
            // more than once in this Bitcoin transaction.
            if !seen.insert(prevout.outpoint) {
                return Err(IoError::new(
                    ErrorKind::InvalidData,
                    format!(
                        "duplicate input outpoint: {}",
                        prevout.outpoint,
                    ),
                )
                .into());
            }

            resolved_prevouts.push(prevout);
        }

        // Create the unsigned PSBT from the finalized transaction.
        let unsigned_txid =
            transaction.compute_txid();

        let mut psbt =
            Psbt::from_unsigned_tx(transaction.clone())?;

        // Populate witness UTXO metadata in transaction input order.
        if psbt.inputs.len() != resolved_prevouts.len() {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                format!(
                    "PSBT input count mismatch: transaction={} PSBT={} resolved={}",
                    transaction.input.len(),
                    psbt.inputs.len(),
                    resolved_prevouts.len(),
                ),
            )
            .into());
        }

        for (input_index, (psbt_input, prevout)) in psbt
            .inputs
            .iter_mut()
            .zip(resolved_prevouts.into_iter())
            .enumerate()
        {
            psbt_input.witness_utxo =
                Some(prevout.output);

            // Parent provenance remains available to the resolver
            // and is validated before PSBT construction.
            let _parent_submission = prevout.submission;
            let _parent_commitment = prevout.commitment;

            let _input_index = input_index;
        }

        Ok(Self {
            psbt,
            unsigned_txid,
        })
    }

    #[inline(always)]
    pub fn unsigned_txid(&self) -> Txid {
        self.unsigned_txid
    }
}
