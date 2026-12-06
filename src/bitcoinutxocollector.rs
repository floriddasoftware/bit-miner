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

    /// Collect authorized UTXOs and prepare one consolidated destination.
    ///
    /// Authorization states are indexed by the original transaction
    /// output index (vout), not by the filtered input position.
    ///
    /// The actual previous-output scripts are preserved on BitcoinInput.
    /// A single new BitcoinOutput is assigned to the EventReceipt key.
    ///
    /// Returns:
    /// - Collected Bitcoin inputs.
    /// - One assigned consolidation output.
    /// - Aggregate input value in satoshis.
    /// - Retained input depth.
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

        let mut depth = Depth::new("qp/payload");
        let mut total_value = 0u128;
        let mut total_fee = 0u64;
        let mut inputs = Vec::new();

        for (vout_index, observed_output) in
            transaction.output.iter().enumerate()
        {
            match authorization_states[vout_index] {
                AuthorizationState::Authorized => {}
                AuthorizationState::Unauthorized
                | AuthorizationState::Spent
                | AuthorizationState::Invalidated => continue,
            }

            // Skip outputs that cannot be spent as ordinary UTXOs.
            let value = observed_output.value.to_sat();

            if value == 0 || observed_output.script_pubkey.is_op_return() {
                continue;
            }

            let vout = u32::try_from(vout_index).map_err(|_| {
                SettlementError::Backend(
                    "observed transaction output index exceeds u32".into(),
                )
            })?;

            // Preserve the actual locking script of the previous output.
            // This is required later to validate the input signature.
            let previous_output_script =
                observed_output.script_pubkey.clone();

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
                previous_output_script,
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

        // ---------------------------------------------------------
        // Build ONE destination output for the selected UTXOs.
        // ---------------------------------------------------------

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

        // This is a NEW output, not one of the previous outputs being
        // spent. Its vout is zero because this transaction has one output.
        let (mut destination, _) = BitcoinOutput::new(
            manifold,
            0,
            consolidated_value,
            ScriptBuf::new(),
        );

        // Assign the destination locking script here, in the collector.
        // new_transact() must consume this already-assigned output without
        // assigning or replacing its scriptPubKey.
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

        Ok((
            inputs,
            outputs,
            total_value,
            depth,
        ))
    }
}
