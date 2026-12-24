use std::collections::HashMap;

use bitcoin::{Transaction, Txid};

use qp_hd::commands::PersistedInput;
use quantom_value::QuantPerm;

use crate::{
    bitcoinoutputqpinput::BitcoinOutput,
    bitcoinpayload::BitcoinPayload,
    observebitcointransaction::ObservedBitcoinTransaction,
    observestream::resolve_input_value,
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

    pub async fn collect(
        &self,
        client: &reqwest::Client,
        observed: &ObservedBitcoinTransaction,
        authorization_states: &[AuthorizationState],
        _manifold: &QuantPerm,
    ) -> Result<(Transaction, u128, u128, BitcoinPayload), SettlementError> {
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

        if transaction.input.is_empty() {
            return Err(SettlementError::Unsupported(
                "cannot collect a transaction without inputs",
            ));
        }

        let mut previous_transactions =
            HashMap::<Txid, Transaction>::new();

        let mut inputs = Vec::with_capacity(transaction.input.len());

        for (input_index, input) in transaction.input.iter().enumerate() {
            let outpoint = input.previous_output;

            if outpoint.is_null() {
                return Err(SettlementError::Unsupported(
                    "coinbase inputs cannot be collected as spend inputs",
                ));
            }

            let (value, previous_output_script_pubkey) =
                resolve_input_value(
                    client,
                    outpoint.txid,
                    outpoint.vout,
                    &mut previous_transactions,
                )
                .await?;

            let persisted = PersistedInput {
                input_index,
                previous_output_txid: outpoint.txid.to_string(),
                previous_output_vout: outpoint.vout,
                value,
                script_sig: Vec::new(),
                witness: Vec::new(),
                sequence: input.sequence.to_consensus_u32(),
            };

            inputs.push(BitcoinInput::new(
                persisted,
                previous_output_script_pubkey,
            ));
        }

        let total_input_value = inputs
            .iter()
            .try_fold(0u128, |total, input| {
                total.checked_add(u128::from(input.persisted.value))
            })
            .ok_or_else(|| {
                SettlementError::Backend(
                    "aggregate Bitcoin input value overflowed u128".into(),
                )
            })?;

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

        let fees = total_input_value
            .checked_sub(total_output_value)
            .ok_or_else(|| {
                SettlementError::Backend(
                    "Bitcoin transaction outputs exceed its input value".into(),
                )
            })?;

        let outputs = transaction
            .output
            .iter()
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

        Ok((
            transaction.clone(),
            total_input_value,
            fees,
            payload,
        ))
    }
}