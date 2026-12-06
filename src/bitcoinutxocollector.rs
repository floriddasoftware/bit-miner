use bitcoin::{
    OutPoint,
    ScriptBuf,
    Sequence,
    Witness,
};

use qtm_graph::graph::frame::Depth;
use quantom_value::QuantPerm;

use crate::{
    bit_block::derive_public_key,
    observebitcointransaction::ObservedBitcoinTransaction,
    qpoutputsbitcoininput::BitcoinInput,
    qpeventreceipt::EventReceipt,
    settlement::SettlementError,
    sharedtypes::AuthorizationState,
};

pub struct BitcoinUTXOCollector;

impl BitcoinUTXOCollector {
    #[inline(always)]
    pub fn new() -> Self {
        Self
    }

    /// Collect outputs explicitly authorized for spending.
    ///
    /// `authorization_states` is indexed by the original transaction
    /// output index (vout), not by the filtered input position.
    ///
    /// Only outputs satisfying all of these conditions are collected:
    /// - AuthorizationState::Authorized
    /// - Non-zero value
    /// - Not an OP_RETURN output
    /// - Locking script matches the EventReceipt signing key
    ///
    /// Returns:
    /// - Collected Bitcoin inputs.
    /// - Aggregate value in satoshis.
    /// - Retained input depth.
    #[inline]
    pub fn collect(
        &mut self,
        observed: &ObservedBitcoinTransaction,
        event_receipt: &EventReceipt,
        authorization_states: &[AuthorizationState],
    ) -> Result<(Vec<BitcoinInput>, u128, Depth), SettlementError> {
        let transaction = &observed.transaction;

        if transaction.compute_txid() != observed.txid {
            return Err(SettlementError::Backend(
                "observed transaction txid does not match its transaction".into(),
            ));
        }

        if authorization_states.len() != transaction.output.len() {
            return Err(SettlementError::Backend(format!(
                "authorization state count does not match transaction output count: states={} outputs={}",
                authorization_states.len(),
                transaction.output.len(),
            )));
        }

        let manifold = &event_receipt.event.heritage.state;
        let private_key = event_receipt.event.qtm.coordinate;

        let (public_key, _) = derive_public_key(private_key)
            .map_err(|error| {
                SettlementError::Backend(format!(
                    "failed to derive EventReceipt public key: {}",
                    error,
                ))
            })?;

        let expected_script = &event_receipt.script_pubkey;

        let mut depth = Depth::new("qp/payload");
        let mut total_value = 0u128;
        let mut inputs = Vec::new();

        for (vout, output) in transaction.output.iter().enumerate() {
            // Authorization is evaluated against the original vout.
            match authorization_states[vout] {
                AuthorizationState::Authorized => {}
                AuthorizationState::Unauthorized
                | AuthorizationState::Spent
                | AuthorizationState::Invalidated => continue,
            }

            // Authorization alone does not make an invalid output spendable.
            if output.value.to_sat() == 0
                || output.script_pubkey.is_op_return()
            {
                continue;
            }

            // The actual on-chain locking script must be controlled by
            // the EventReceipt signing key.
            if &output.script_pubkey != expected_script {
                return Err(SettlementError::Backend(format!(
                    "authorized output {} is not controlled by the EventReceipt signing key",
                    vout,
                )));
            }

            let vout = u32::try_from(vout).map_err(|_| {
                SettlementError::Backend(
                    "observed transaction output index exceeds u32".into(),
                )
            })?;

            let value = output.value.to_sat();

            total_value = total_value
                .checked_add(u128::from(value))
                .ok_or_else(|| {
                    SettlementError::Backend(
                        "total Bitcoin input value overflowed u128".into(),
                    )
                })?;

            let previous_output = OutPoint {
                txid: observed.txid,
                vout,
            };

            let (retained, input) = BitcoinInput::new(
                manifold,
                previous_output,
                value,
                output.script_pubkey.clone(),
                public_key,
                ScriptBuf::new(),
                Witness::new(),
                Sequence::MAX,
            );

            depth.insert(
                "input",
                inputs.len(),
                retained,
            );

            inputs.push(input);
        }

        if inputs.is_empty() {
            return Err(SettlementError::Unsupported(
                "observed transaction has no authorized spendable outputs",
            ));
        }

        println!(
            "bitcoin_utxo_collector=complete txid={} authorized_inputs={} total_value_sat={}",
            observed.txid,
            inputs.len(),
            total_value,
        );

        Ok((inputs, total_value, depth))
    }
}
