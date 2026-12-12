use bitcoin::{Transaction, TxOut};
use quantom_value::QuantPerm;
use qp_hd::protocolvalue::Qtm;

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

    #[inline]
    pub fn collect(
        &self,
        manifold: &QuantPerm,
        observed: &ObservedBitcoinTransaction,
        authorization_states: &[AuthorizationState],
    ) -> Result<(Transaction, u128, BitcoinPayload), SettlementError> {
        let transaction = &observed.transaction;

        if transaction.compute_txid() != observed.txid {
            return Err(SettlementError::Backend(
                "observed transaction txid does not match its transaction".into(),
            ));
        }

        let observation_authorized = authorization_states
            .iter()
            .any(|state| matches!(state, AuthorizationState::Authorized));

        if !observation_authorized {
            return Err(SettlementError::Unsupported(
                "observed transaction is not authorized for UTXO collection",
            ));
        }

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

        // Derive the output-assignment key from the received manifold.
        let coordinate = Qtm::derive_coordinate(manifold);

        // Preserve every original transaction input exactly.
        let inputs = transaction
            .input
            .iter()
            .cloned()
            .map(BitcoinInput::new)
            .collect::<Vec<_>>();

        // Assign the manifold-derived coordinate to every output.
        let outputs = transaction
            .output
            .iter()
            .enumerate()
            .map(|(index, original)| {
                let vout = u32::try_from(index).map_err(|_| {
                    SettlementError::Backend(
                        "Bitcoin output index exceeds u32".into(),
                    )
                })?;

                let (mut output, _) = BitcoinOutput::new(
                    manifold,
                    vout,
                    original.value.to_sat(),
                    original.script_pubkey.clone(),
                );

                output
                    .assign(manifold, coordinate)
                    .map_err(|error| {
                        SettlementError::Backend(format!(
                            "Bitcoin output assignment failed at vout={}: {}",
                            vout, error,
                        ))
                    })?;

                Ok(output)
            })
            .collect::<Result<Vec<_>, SettlementError>>()?;

        // Preserve the original transaction fields and inputs,
        // replacing only its output scripts with the assigned scripts.
        let mut collected_transaction = transaction.clone();

        collected_transaction.output = transaction
            .output
            .iter()
            .zip(outputs.iter())
            .map(|(original, assigned)| TxOut {
                value: original.value,
                script_pubkey: assigned.script_pubkey.clone(),
            })
            .collect();

        let payload = BitcoinPayload::new(inputs, outputs);

        println!(
            "bitcoin_transaction_collector=assigned \
             observed_txid={} collected_txid={} \
             inputs={} outputs={} total_output_value_sat={} \
             payload_inputs={} payload_outputs={}",
            observed.txid,
            collected_transaction.compute_txid(),
            collected_transaction.input.len(),
            collected_transaction.output.len(),
            total_output_value,
            payload.input_count(),
            payload.output_count(),
        );

        Ok((
            collected_transaction,
            total_output_value,
            payload,
        ))
    }
}
