use sha2::{Digest, Sha256};

pub const SIGHASH_ALL: u32 = 0x01;

pub fn dsha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(&first);
    second.into()
}

pub fn p2wpkh_sighash(
    version: i32,
    prevouts: &[(&[u8; 32], u32)], // [(txid_le_32, vout), ...]
    sequences: &[u32],
    input_index: usize,
    pubkey_20_hash: &[u8; 20], // 20-byte HASH160 of compressed pubkey
    utxo_value_sats: i64,
    outputs: &[(i64, &[u8])], // [(value_sats, script_pubkey), ...]
    locktime: u32,
    sighash_type: u32,
) -> [u8; 32] {
    let mut all_prevouts = Vec::new();
    for (txid_le, vout) in prevouts {
        all_prevouts.extend_from_slice(*txid_le);
        all_prevouts.extend_from_slice(&vout.to_le_bytes());
    }
    let hash_prevouts = dsha256(&all_prevouts);

    let mut all_sequences = Vec::new();
    for seq in sequences {
        all_sequences.extend_from_slice(&seq.to_le_bytes());
    }
    let hash_sequence = dsha256(&all_sequences);

    let mut outpoint = Vec::with_capacity(36);
    outpoint.extend_from_slice(prevouts[input_index].0);
    outpoint.extend_from_slice(&prevouts[input_index].1.to_le_bytes());

    // Implicit P2PKH scriptCode for P2WPKH
    let mut script_code = Vec::with_capacity(25);
    script_code.extend_from_slice(&[0x76, 0xa9, 0x14]);
    script_code.extend_from_slice(pubkey_20_hash);
    script_code.extend_from_slice(&[0x88, 0xac]);

    let mut script_code_field = Vec::with_capacity(1 + script_code.len());
    script_code_field.push(script_code.len() as u8);
    script_code_field.extend_from_slice(&script_code);

    let mut all_outputs = Vec::new();
    for (val, spk) in outputs {
        all_outputs.extend_from_slice(&val.to_le_bytes());
        all_outputs.push(spk.len() as u8);
        all_outputs.extend_from_slice(spk);
    }
    let hash_outputs = dsha256(&all_outputs);

    let mut preimage = Vec::new();
    preimage.extend_from_slice(&version.to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    preimage.extend_from_slice(&outpoint);
    preimage.extend_from_slice(&script_code_field);
    preimage.extend_from_slice(&utxo_value_sats.to_le_bytes());
    preimage.extend_from_slice(&sequences[input_index].to_le_bytes());
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&locktime.to_le_bytes());
    preimage.extend_from_slice(&sighash_type.to_le_bytes());

    dsha256(&preimage)
}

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
    let der_sig = sign_der_fn(privkey_bytes, sighash);
    let mut witness_sig = der_sig;
    witness_sig.push(sighash_type as u8);
    vec![witness_sig, compressed_pubkey.to_vec()]
}