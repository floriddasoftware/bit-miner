use bitcoin::Transaction;

use crate::{
    bitcoinoutputqpinput::BitcoinOutput,
    bitcoinpayload::BitcoinPayload,
    observebitcointransaction::ObservedBitcoinTransaction,
    qpoutputsbitcoininput::BitcoinInput,
    settlement::SettlementError,
    sharedtypes::AuthorizationState,
};

pub struct BitcoinUTXOCollector;

impl BitcoinUTXOCollector {
    #[inline(always)]
    pub fn new() -> Self {
        Self
    }

pub fn collect(
    &self,
    observed: &ObservedBitcoinTransaction,
    authorization_states: &[AuthorizationState],
    manifold: &QuantPerm,
    output_assignment_address: &str,
) -> Result<(Transaction, u128, BitcoinPayload), SettlementError> {
        let transaction = &observed.transaction;

        if transaction.compute_txid() != observed.txid {
            return Err(SettlementError::Backend(
                "observed transaction txid does not match its transaction".into(),
            ));
        }

        if !authorization_states
            .iter()
            .any(|state| matches!(state, AuthorizationState::Authorized))
        {
            return Err(SettlementError::Unsupported(
                "observed transaction is not authorized for UTXO collection",
            ));
        }

        let total_output_value = transaction.output.iter().try_fold(
            0u128,
            |total, output| {
                total.checked_add(u128::from(output.value.to_sat()))
            },
        ).ok_or_else(|| {
            SettlementError::Backend(
                "aggregate Bitcoin output value overflowed u128".into(),
            )
        })?;

        let inputs = transaction.input.iter()
            .cloned()
            .map(BitcoinInput::new)
            .collect();

        let outputs = transaction.output.iter()
            .enumerate()
            .map(|(index, output)| {
                let vout = u32::try_from(index).map_err(|_| {
                    SettlementError::Backend(
                        "Bitcoin output index exceeds u32".into(),
                    )
                })?;

                Ok(BitcoinOutput {
                    vout,
                    value: output.value.to_sat(),
                    script_pubkey: output.script_pubkey.clone(),
                })
            })
            .collect::<Result<Vec<_>, SettlementError>>()?;

        let payload = BitcoinPayload::new(inputs, outputs);

        Ok((transaction.clone(), total_output_value, payload))
    }
}
