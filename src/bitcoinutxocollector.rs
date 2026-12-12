use bitcoin::Transaction;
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

        // Collect the exact aggregate output value.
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

        // Preserve every original transaction input as a BitcoinInput.
        let inputs = transaction
            .input
            .iter()
            .cloned()
            .map(BitcoinInput::new)
            .collect::<Vec<_>>();

        // Preserve every original transaction output as a BitcoinOutput.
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

        // Construct the payload from the exact transaction components.
        let payload = BitcoinPayload::new(inputs, outputs);

        // Preserve the complete original Bitcoin transaction.
        let collected_transaction = transaction.clone();

        println!(
            "bitcoin_transaction_collector=complete \
             txid={} inputs={} outputs={} total_output_value_sat={} \
             payload_inputs={} payload_outputs={}",
            observed.txid,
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
