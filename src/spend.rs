use sha2::{Digest, Sha256};

pub const SIGHASH_ALL: u32 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpendSigningError {
    InputIndexOutOfRange,
    InputSequenceCountMismatch,
    SighashTypeUnsupported,
}

#[inline]
pub fn dsha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    second.into()
}

#[inline]
fn compact_size(value: u64, output: &mut Vec<u8>) {
    match value {
        0..=252 => output.push(value as u8),

        253..=0xffff => {
            output.push(0xfd);
            output.extend_from_slice(&(value as u16).to_le_bytes());
        }

        0x1_0000..=0xffff_ffff => {
            output.push(0xfe);
            output.extend_from_slice(&(value as u32).to_le_bytes());
        }

        _ => {
            output.push(0xff);
            output.extend_from_slice(&value.to_le_bytes());
        }
    }
}

/// BIP143 P2WPKH SIGHASH_ALL.
///
/// `txid_le_32` must contain the 32-byte transaction ID
/// in serialized outpoint byte order.
pub fn p2wpkh_sighash(
    version: i32,
    prevouts: &[(&[u8; 32], u32)],
    sequences: &[u32],
    input_index: usize,
    pubkey_20_hash: &[u8; 20],
    utxo_value_sats: i64,
    outputs: &[(i64, &[u8])],
    locktime: u32,
    sighash_type: u32,
) -> Result<[u8; 32], SpendSigningError> {
    if input_index >= prevouts.len() {
        return Err(SpendSigningError::InputIndexOutOfRange);
    }

    if sequences.len() != prevouts.len() {
        return Err(
            SpendSigningError::InputSequenceCountMismatch,
        );
    }

    // This implementation deliberately supports SIGHASH_ALL only.
    if sighash_type != SIGHASH_ALL {
        return Err(
            SpendSigningError::SighashTypeUnsupported,
        );
    }

    if utxo_value_sats < 0 || outputs.iter().any(|(value, _)| *value < 0) {
        return Err(SpendSigningError::SighashTypeUnsupported);
    }

    // BIP143 hashPrevouts.
    let mut all_prevouts = Vec::with_capacity(
        prevouts.len() * 36,
    );

    for (txid_le, vout) in prevouts {
        all_prevouts.extend_from_slice(*txid_le);
        all_prevouts.extend_from_slice(&vout.to_le_bytes());
    }

    let hash_prevouts = dsha256(&all_prevouts);

    // BIP143 hashSequence.
    let mut all_sequences = Vec::with_capacity(
        sequences.len() * 4,
    );

    for sequence in sequences {
        all_sequences.extend_from_slice(
            &sequence.to_le_bytes(),
        );
    }

    let hash_sequence = dsha256(&all_sequences);

    // Current input outpoint.
    let mut outpoint = Vec::with_capacity(36);

    outpoint.extend_from_slice(
        prevouts[input_index].0,
    );

    outpoint.extend_from_slice(
        &prevouts[input_index].1.to_le_bytes(),
    );

    // P2WPKH scriptCode: OP_DUP OP_HASH160 PUSH20 <hash>
    // OP_EQUALVERIFY OP_CHECKSIG.
    let mut script_code = Vec::with_capacity(25);

    script_code.extend_from_slice(&[
        0x76, 0xa9, 0x14,
    ]);

    script_code.extend_from_slice(pubkey_20_hash);

    script_code.extend_from_slice(&[
        0x88, 0xac,
    ]);

    let mut script_code_field = Vec::with_capacity(26);

    compact_size(
        script_code.len() as u64,
        &mut script_code_field,
    );

    script_code_field.extend_from_slice(&script_code);

    // BIP143 hashOutputs.
    let mut all_outputs = Vec::new();

    for (value, script_pubkey) in outputs {
        all_outputs.extend_from_slice(
            &value.to_le_bytes(),
        );

        compact_size(
            script_pubkey.len() as u64,
            &mut all_outputs,
        );

        all_outputs.extend_from_slice(script_pubkey);
    }

    let hash_outputs = dsha256(&all_outputs);

    // BIP143 preimage.
    let mut preimage = Vec::new();

    preimage.extend_from_slice(&version.to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    preimage.extend_from_slice(&outpoint);
    preimage.extend_from_slice(&script_code_field);
    preimage.extend_from_slice(&utxo_value_sats.to_le_bytes());

    preimage.extend_from_slice(
        &sequences[input_index].to_le_bytes(),
    );

    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&locktime.to_le_bytes());
    preimage.extend_from_slice(&sighash_type.to_le_bytes());

    Ok(dsha256(&preimage))
}

/// Build a native SegWit P2WPKH witness.
///
/// `sign_der_fn` must return a DER-encoded ECDSA signature
/// without the trailing sighash byte.
pub fn sign_p2wpkh_input<F>(
    sighash: &[u8; 32],
    privkey_bytes: &[u8],
    compressed_pubkey: &[u8],
    sign_der_fn: F,
    sighash_type: u32,
) -> Vec<Vec<u8>>
where
    F: FnOnce(&[u8], &[u8; 32]) -> Vec<u8>,
{
    let der_signature =
        sign_der_fn(privkey_bytes, sighash);

    let mut witness_signature = der_signature;

    witness_signature.push(sighash_type as u8);

    vec![
        witness_signature,
        compressed_pubkey.to_vec(),
    ]
}
