use bitcoin::{
    OutPoint,
    ScriptBuf,
    Sequence,
    Witness,
};

use qtm_graph::graph::frame::Depth;

use crate::{
    bit_block::derive_public_key,
    bitcoinoutputqpinput::BitcoinOutput,
    bitcoinpayload::BitcoinPayload,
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

    #[inline]
    pub fn collect(
        &mut self,
        observed: &ObservedBitcoinTransaction,
        event_receipt: &EventReceipt,
        authorization_states: &[AuthorizationState],
    ) -> Result<
        (Vec<BitcoinInput>, Vec<BitcoinOutput>, u128, Depth),
        SettlementError,
    > {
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

        let manifold = &event_receipt.event.heritage.state;
        let private_key = event_receipt.event.qtm.coordinate;

        let (public_key, _) = derive_public_key(private_key)
            .map_err(|error| {
                SettlementError::Backend(format!(
                    "failed to derive EventReceipt public key: {}",
                    error,
                ))
            })?;

        let mut depth = Depth::new("qp/payload");
        let mut total_value = 0u128;
        let mut total_fee = 0u64;
        let mut inputs = Vec::new();

        for (vout_index, observed_output) in
            transaction.output.iter().enumerate()
        {
            let value = observed_output.value.to_sat();

            if value == 0 || observed_output.script_pubkey.is_op_return() {
                continue;
            }

            let vout = u32::try_from(vout_index).map_err(|_| {
                SettlementError::Backend(
                    "observed transaction output index exceeds u32".into(),
                )
            })?;

            let previous_output = OutPoint {
                txid: observed.txid,
                vout,
            };

            let input_fee = BitcoinPayload::replay_sat(value);

            total_fee = total_fee
                .checked_add(input_fee)
                .ok_or_else(|| {
                    SettlementError::Backend(
                        "aggregate Bitcoin replay fee overflowed u64".into(),
                    )
                })?;

            total_value = total_value
                .checked_add(u128::from(value))
                .ok_or_else(|| {
                    SettlementError::Backend(
                        "total Bitcoin input value overflowed u128".into(),
                    )
                })?;

            let (retained, input) = BitcoinInput::new(
                manifold,
                previous_output,
                value,
                public_key,
                ScriptBuf::new(),
                Witness::new(),
                Sequence::MAX,
            );

            depth.insert("input", inputs.len(), retained);
            inputs.push(input);
        }

        if inputs.is_empty() {
            return Err(SettlementError::Unsupported(
                "authorized observation has no eligible spendable outputs",
            ));
        }

        let total_value_sat = u64::try_from(total_value).map_err(|_| {
            SettlementError::Backend(
                "aggregate Bitcoin input value exceeds u64".into(),
            )
        })?;

        let consolidated_value = total_value_sat
            .checked_sub(total_fee)
            .ok_or_else(|| {
                SettlementError::Backend(
                    "aggregate input value is below the replay fee".into(),
                )
            })?;

        if consolidated_value == 0 {
            return Err(SettlementError::Unsupported(
                "consolidated output value is zero after fees",
            ));
        }

        let (mut destination, _) = BitcoinOutput::new(
            manifold,
            0,
            consolidated_value,
            ScriptBuf::new(),
        );

        let destination_retained = destination
            .assign(manifold, private_key)
            .map_err(|error| {
                SettlementError::Backend(format!(
                    "failed to assign consolidation destination script: {}",
                    error,
                ))
            })?;

        eprintln!(
            "[bitcoin-consolidation-output] vout={} value_sat={} fee_sat={} script_pubkey={} retained_mass={}",
            destination.vout,
            destination.value,
            total_fee,
            hex::encode(destination.script_pubkey.as_bytes()),
            destination_retained.mass,
        );

        let outputs = vec![destination];

        println!(
            "bitcoin_utxo_collector=complete txid={} authorized_inputs={} consolidated_outputs={} total_value_sat={} fee_sat={}",
            observed.txid,
            inputs.len(),
            outputs.len(),
            total_value,
            total_fee,
        );

        Ok((inputs, outputs, total_value, depth))
    }
}
