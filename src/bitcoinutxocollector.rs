
use bitcoin::Transaction;

use crate::{
    observebitcointransaction::ObservedBitcoinTransaction,
    settlement::SettlementError,
    sharedtypes::AuthorizationState,
};

pub struct BitcoinUTXOCollector;

impl BitcoinUTXOCollector {
    #[inline(always)]
    pub fn new() -> Self {
        Self
    }

    #[inline]
    pub fn collect(
        &self,
        observed: &ObservedBitcoinTransaction,
        authorization_states: &[AuthorizationState],
    ) -> Result<(Transaction, u128), SettlementError> {
        let transaction = &observed.transaction;

        // Validate the exact observed blockchain transaction.
        if transaction.compute_txid() != observed.txid {
            return Err(SettlementError::Backend(
                "observed transaction txid does not match its transaction".into(),
            ));
        }

        // Require authorization before collecting the transaction.
        let observation_authorized = authorization_states
            .iter()
            .any(|state| matches!(state, AuthorizationState::Authorized));

        if !observation_authorized {
            return Err(SettlementError::Unsupported(
                "observed transaction is not authorized for UTXO collection",
            ));
        }

        // Collect the exact aggregate output value without filtering
        // or modifying any transaction outputs.
        let total_output_value = transaction
            .output
            .iter()
            .try_fold(0u128, |total, output| {
                total.checked_add(u128::from(output.value.to_sat()))
            })
            .ok_or_else(|| {
                SettlementError::Backend(
                    "aggregate Bitcoin output value overflowed u128".into(),
                )
            })?;

        // Preserve the complete original Bitcoin transaction.
        // No input or output reconstruction or mutation.
        let collected_transaction = transaction.clone();

        println!(
            "bitcoin_transaction_collector=complete \
             txid={} inputs={} outputs={} total_output_value_sat={}",
            observed.txid,
            collected_transaction.input.len(),
            collected_transaction.output.len(),
            total_output_value,
        );

        Ok((collected_transaction, total_output_value))
    }
}
