use bitcoin::{
    hashes::{hash160, Hash},
    secp256k1::{
        ecdsa::Signature, Message, PublicKey, Secp256k1, SecretKey,
    },
    Transaction, TxOut, Witness,
};
use sha2::{Digest, Sha256};

pub const SIGHASH_ALL: u32 = 0x01;
pub const SIGHASH_NONE: u32 = 0x02;
pub const SIGHASH_SINGLE: u32 = 0x03;
pub const SIGHASH_ANYONECANPAY: u32 = 0x80;

const MAX_MONEY_SATS: i64 = 2_100_000_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpendSigningError {
    InputIndexOutOfRange,
    InputSequenceCountMismatch,
    PrevoutCountMismatch,
    PrivateKeyCountMismatch,
    SighashTypeUnsupported,
    SingleOutputOutOfRange,
    NegativeValue,
    ValueOutOfRange,
    InvalidPrevoutScript,
    InvalidCompressedPublicKey,
    PublicKeyHashMismatch,
    InvalidSignature,
    SignatureVerificationFailed,
}

#[inline]
pub fn dsha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    Sha256::digest(first).into()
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

#[inline]
fn encode_output(value: i64, script_pubkey: &[u8], output: &mut Vec<u8>) {
    output.extend_from_slice(&value.to_le_bytes());
    compact_size(script_pubkey.len() as u64, output);
    output.extend_from_slice(script_pubkey);
}

fn parse_sighash(sighash_type: u32) -> Result<(u32, bool), SpendSigningError> {
    let base = sighash_type & 0x1f;
    let anyone_can_pay = (sighash_type & SIGHASH_ANYONECANPAY) != 0;
    let valid_base = matches!(base, SIGHASH_ALL | SIGHASH_NONE | SIGHASH_SINGLE);
    let no_extra_bits = (sighash_type & !(0x1f | SIGHASH_ANYONECANPAY)) == 0;

    if !valid_base || !no_extra_bits {
        return Err(SpendSigningError::SighashTypeUnsupported);
    }

    Ok((base, anyone_can_pay))
}

fn extract_p2wpkh_hash(script_pubkey: &[u8]) -> Result<[u8; 20], SpendSigningError> {
    if script_pubkey.len() != 22
        || script_pubkey[0] != 0x00
        || script_pubkey[1] != 0x14
    {
        return Err(SpendSigningError::InvalidPrevoutScript);
    }

    let mut hash = [0u8; 20];
    hash.copy_from_slice(&script_pubkey[2..22]);
    Ok(hash)
}

fn sighash_parts(
    base: u32,
    anyone_can_pay: bool,
    prevouts: &[(&[u8; 32], u32)],
    sequences: &[u32],
    input_index: usize,
    outputs: &[(i64, &[u8])],
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let hash_prevouts = if anyone_can_pay {
        [0u8; 32]
    } else {
        let mut buf = Vec::with_capacity(prevouts.len() * 36);

        for (txid, vout) in prevouts {
            buf.extend_from_slice(*txid);
            buf.extend_from_slice(&vout.to_le_bytes());
        }

        dsha256(&buf)
    };

    let hash_sequence = if anyone_can_pay || base != SIGHASH_ALL {
        [0u8; 32]
    } else {
        let mut buf = Vec::with_capacity(sequences.len() * 4);

        for sequence in sequences {
            buf.extend_from_slice(&sequence.to_le_bytes());
        }

        dsha256(&buf)
    };

    let hash_outputs = match base {
        SIGHASH_ALL => {
            let mut buf = Vec::new();

            for (value, script_pubkey) in outputs {
                encode_output(*value, script_pubkey, &mut buf);
            }

            dsha256(&buf)
        }
        SIGHASH_SINGLE => {
            let (value, script_pubkey) = &outputs[input_index];
            let mut buf = Vec::new();

            encode_output(*value, script_pubkey, &mut buf);
            dsha256(&buf)
        }
        _ => [0u8; 32],
    };

    (hash_prevouts, hash_sequence, hash_outputs)
}

/// Computes the BIP143 P2WPKH signature hash.
///
/// `txid_le_32` must use serialized outpoint byte order,
/// which is the reverse of the conventional displayed txid.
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
        return Err(SpendSigningError::InputSequenceCountMismatch);
    }

    if utxo_value_sats < 0 || outputs.iter().any(|(value, _)| *value < 0) {
        return Err(SpendSigningError::NegativeValue);
    }

    if utxo_value_sats > MAX_MONEY_SATS
        || outputs.iter().any(|(value, _)| *value > MAX_MONEY_SATS)
    {
        return Err(SpendSigningError::ValueOutOfRange);
    }

    let (base, anyone_can_pay) = parse_sighash(sighash_type)?;

    if base == SIGHASH_SINGLE && input_index >= outputs.len() {
        return Err(SpendSigningError::SingleOutputOutOfRange);
    }

    let (hash_prevouts, hash_sequence, hash_outputs) = sighash_parts(
        base,
        anyone_can_pay,
        prevouts,
        sequences,
        input_index,
        outputs,
    );

    let mut outpoint = Vec::with_capacity(36);
    outpoint.extend_from_slice(prevouts[input_index].0);
    outpoint.extend_from_slice(&prevouts[input_index].1.to_le_bytes());

    let mut script_code = Vec::with_capacity(26);
    compact_size(25, &mut script_code);
    script_code.extend_from_slice(&[0x76, 0xa9, 0x14]);
    script_code.extend_from_slice(pubkey_20_hash);
    script_code.extend_from_slice(&[0x88, 0xac]);

    let mut preimage = Vec::with_capacity(182);
    preimage.extend_from_slice(&version.to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    preimage.extend_from_slice(&outpoint);
    preimage.extend_from_slice(&script_code);
    preimage.extend_from_slice(&utxo_value_sats.to_le_bytes());
    preimage.extend_from_slice(&sequences[input_index].to_le_bytes());
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&locktime.to_le_bytes());
    preimage.extend_from_slice(&sighash_type.to_le_bytes());

    Ok(dsha256(&preimage))
}

/// Builds and verifies a native P2WPKH witness using a DER signer.
pub fn sign_p2wpkh_input_with_sig<F>(
    sighash: &[u8; 32],
    privkey_bytes: &[u8],
    compressed_pubkey: &[u8],
    sign_der_fn: F,
    sighash_type: u32,
) -> Result<(Vec<Vec<u8>>, Signature), SpendSigningError>
where
    F: FnOnce(&[u8], &[u8; 32]) -> Vec<u8>,
{
    parse_sighash(sighash_type)?;

    if compressed_pubkey.len() != 33
        || !matches!(compressed_pubkey[0], 0x02 | 0x03)
    {
        return Err(SpendSigningError::InvalidCompressedPublicKey);
    }

    let public_key = PublicKey::from_slice(compressed_pubkey)
        .map_err(|_| SpendSigningError::InvalidCompressedPublicKey)?;

    let der_signature = sign_der_fn(privkey_bytes, sighash);

    let mut signature = Signature::from_der(&der_signature)
        .map_err(|_| SpendSigningError::InvalidSignature)?;

    // BIP66-compatible low-S signature normalization.
    signature.normalize_s();

    let secp = Secp256k1::verification_only();
    let message = Message::from_digest(*sighash);

    secp.verify_ecdsa(&message, &signature, &public_key)
        .map_err(|_| SpendSigningError::SignatureVerificationFailed)?;

    let mut witness_signature = signature.serialize_der().to_vec();
    witness_signature.push(sighash_type as u8);

    Ok((
        vec![witness_signature, compressed_pubkey.to_vec()],
        signature,
    ))
}

pub fn sign_p2wpkh_input<F>(
    sighash: &[u8; 32],
    privkey_bytes: &[u8],
    compressed_pubkey: &[u8],
    sign_der_fn: F,
    sighash_type: u32,
) -> Result<Vec<Vec<u8>>, SpendSigningError>
where
    F: FnOnce(&[u8], &[u8; 32]) -> Vec<u8>,
{
    let (witness, _) = sign_p2wpkh_input_with_sig(
        sighash,
        privkey_bytes,
        compressed_pubkey,
        sign_der_fn,
        sighash_type,
    )?;

    Ok(witness)
}

pub fn sign_p2wpkh_transaction_default(
    transaction: &mut Transaction,
    prevouts: &[TxOut],
    private_keys: &[SecretKey],
) -> Result<(), SpendSigningError> {
    sign_p2wpkh_transaction(
        transaction,
        prevouts,
        private_keys,
        SIGHASH_ALL,
    )
}

/// Signs all native P2WPKH inputs atomically.
pub fn sign_p2wpkh_transaction(
    transaction: &mut Transaction,
    prevouts: &[TxOut],
    private_keys: &[SecretKey],
    sighash_type: u32,
) -> Result<(), SpendSigningError> {
    let input_count = transaction.input.len();

    if prevouts.len() != input_count {
        return Err(SpendSigningError::PrevoutCountMismatch);
    }

    if private_keys.len() != input_count {
        return Err(SpendSigningError::PrivateKeyCountMismatch);
    }

    parse_sighash(sighash_type)?;

    // Validate amounts before converting u64 satoshis to i64.
    if prevouts
        .iter()
        .any(|output| output.value.to_sat() > MAX_MONEY_SATS as u64)
        || transaction
            .output
            .iter()
            .any(|output| output.value.to_sat() > MAX_MONEY_SATS as u64)
    {
        return Err(SpendSigningError::ValueOutOfRange);
    }

    let secp = Secp256k1::new();

    let serialized_prevouts: Vec<([u8; 32], u32)> = transaction
        .input
        .iter()
        .map(|input| {
            (
                input.previous_output.txid.to_byte_array(),
                input.previous_output.vout,
            )
        })
        .collect();

    let prevout_refs: Vec<(&[u8; 32], u32)> = serialized_prevouts
        .iter()
        .map(|(txid, vout)| (txid, *vout))
        .collect();

    let sequences: Vec<u32> = transaction
        .input
        .iter()
        .map(|input| input.sequence.0)
        .collect();

    let outputs: Vec<(i64, &[u8])> = transaction
        .output
        .iter()
        .map(|output| {
            (
                output.value.to_sat() as i64,
                output.script_pubkey.as_bytes(),
            )
        })
        .collect();

    let mut pending_witnesses = Vec::with_capacity(input_count);

    for input_index in 0..input_count {
        let utxo = &prevouts[input_index];
        let private_key = &private_keys[input_index];

        let expected_pubkey_hash =
            extract_p2wpkh_hash(utxo.script_pubkey.as_bytes())?;

        let public_key = PublicKey::from_secret_key(&secp, private_key);
        let compressed_pubkey = public_key.serialize();

        let actual_pubkey_hash =
            hash160::Hash::hash(&compressed_pubkey).to_byte_array();

        if actual_pubkey_hash != expected_pubkey_hash {
            return Err(SpendSigningError::PublicKeyHashMismatch);
        }

        let sighash = p2wpkh_sighash(
            transaction.version.0,
            &prevout_refs,
            &sequences,
            input_index,
            &expected_pubkey_hash,
            utxo.value.to_sat() as i64,
            &outputs,
            transaction.lock_time.to_consensus_u32(),
            sighash_type,
        )?;

        let (witness, _) = sign_p2wpkh_input_with_sig(
            &sighash,
            &private_key.secret_bytes(),
            &compressed_pubkey,
            |_, digest| {
                let message = Message::from_digest(*digest);
                secp.sign_ecdsa(&message, private_key)
                    .serialize_der()
                    .to_vec()
            },
            sighash_type,
        )?;

        pending_witnesses.push(witness);
    }

    // Commit witnesses only after every input has been signed and verified.
    for (input, witness) in transaction.input.iter_mut().zip(pending_witnesses) {
        input.witness = Witness::from_slice(&witness);
    }

    Ok(())
}
