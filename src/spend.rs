use bitcoin::{
    consensus::serialize,
    hashes::{hash160, sha256, Hash},
    script::{Builder, PushBytesBuf},
    secp256k1::{
        ecdsa::Signature,
        Keypair, Message, PublicKey, Scalar, Secp256k1, SecretKey,
        XOnlyPublicKey,
    },
    Amount, Script, ScriptBuf, Transaction, TxOut, Witness,
};
use sha2::{Digest, Sha256};
use rand::{rngs::OsRng, RngCore};
pub const SIGHASH_DEFAULT: u32 = 0x00;
pub const SIGHASH_ALL: u32 = 0x01;
pub const SIGHASH_NONE: u32 = 0x02;
pub const SIGHASH_SINGLE: u32 = 0x03;
pub const SIGHASH_ANYONECANPAY: u32 = 0x80;

const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;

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
    InvalidRedeemScript,
    InvalidWitnessScript,
    InvalidCompressedPublicKey,
    PublicKeyHashMismatch,
    InvalidSignature,
    SignatureVerificationFailed,
    MissingRedeemScript,
    MissingWitnessScript,
    MissingPrevouts,
    InvalidTaprootKey,
    InvalidTaprootTweak,
    TaprootOutputKeyMismatch,
    UnsupportedScriptTemplate,
    InvalidPushData,
}

impl std::fmt::Display for SpendSigningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SpendSigningError {}

impl From<SpendSigningError> for String {
    fn from(error: SpendSigningError) -> Self {
        error.to_string()
    }
}
#[derive(Debug, Clone)]
pub struct SignedInput {
    pub script_sig: ScriptBuf,
    pub witness: Witness,
}

impl SignedInput {
    #[inline]
    pub fn legacy(script_sig: ScriptBuf) -> Self {
        Self {
            script_sig,
            witness: Witness::new(),
        }
    }

    #[inline]
    pub fn segwit(script_sig: ScriptBuf, witness: Witness) -> Self {
        Self { script_sig, witness }
    }
}

/// `prevouts` must contain the UTXO for every transaction input.
/// `taproot_merkle_root` is None for a key-only Taproot output, or
/// Some(root) when the internal key was tweaked with a script-tree root.
pub struct InputSignContext<'a> {
    pub transaction: &'a Transaction,
    pub input_index: usize,
    pub prevout: &'a TxOut,
    pub prevouts: Option<&'a [TxOut]>,
    pub private_key: &'a SecretKey,
    pub sighash_type: u32,
    pub redeem_script: Option<&'a Script>,
    pub witness_script: Option<&'a Script>,
    pub taproot_merkle_root: Option<&'a [u8; 32]>,
}

#[inline]
pub fn dsha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    Sha256::digest(first).into()
}

#[inline]
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[inline]
fn tagged_hash(tag: &str, data: &[u8]) -> [u8; 32] {
    let tag_hash = sha256_bytes(tag.as_bytes());
    let mut engine = Sha256::new();
    engine.update(tag_hash);
    engine.update(tag_hash);
    engine.update(data);
    engine.finalize().into()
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
    let no_extra_bits =
        (sighash_type & !(0x1f | SIGHASH_ANYONECANPAY)) == 0;

    if !valid_base || !no_extra_bits || sighash_type > u8::MAX as u32 {
        return Err(SpendSigningError::SighashTypeUnsupported);
    }

    Ok((base, anyone_can_pay))
}

fn parse_taproot_sighash(
    sighash_type: u32,
) -> Result<(u8, u8, bool), SpendSigningError> {
    if sighash_type > u8::MAX as u32 {
        return Err(SpendSigningError::SighashTypeUnsupported);
    }

    let hash_type = sighash_type as u8;

    if !matches!(
        hash_type,
        0x00 | 0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83
    ) {
        return Err(SpendSigningError::SighashTypeUnsupported);
    }

    let base = if hash_type == 0 {
        SIGHASH_ALL as u8
    } else {
        hash_type & 0x03
    };

    let anyone_can_pay = (hash_type & SIGHASH_ANYONECANPAY as u8) != 0;

    Ok((hash_type, base, anyone_can_pay))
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

fn extract_p2pkh_hash(script_pubkey: &Script) -> Result<[u8; 20], SpendSigningError> {
    let bytes = script_pubkey.as_bytes();

    if bytes.len() != 25
        || bytes[0] != 0x76
        || bytes[1] != 0xa9
        || bytes[2] != 0x14
        || bytes[23] != 0x88
        || bytes[24] != 0xac
    {
        return Err(SpendSigningError::InvalidPrevoutScript);
    }

    let mut hash = [0u8; 20];
    hash.copy_from_slice(&bytes[3..23]);
    Ok(hash)
}

fn verify_p2pkh_key(
    script_pubkey: &Script,
    public_key: &PublicKey,
) -> Result<(), SpendSigningError> {
    let expected = extract_p2pkh_hash(script_pubkey)?;
    let actual = hash160::Hash::hash(&public_key.serialize()).to_byte_array();

    if actual != expected {
        return Err(SpendSigningError::PublicKeyHashMismatch);
    }

    Ok(())
}

fn verify_p2wpkh_key(
    script_pubkey: &Script,
    public_key: &PublicKey,
) -> Result<(), SpendSigningError> {
    let expected = extract_p2wpkh_hash(script_pubkey.as_bytes())?;
    let actual = hash160::Hash::hash(&public_key.serialize()).to_byte_array();

    if actual != expected {
        return Err(SpendSigningError::PublicKeyHashMismatch);
    }

    Ok(())
}

fn sign_digest(
    digest: &[u8; 32],
    private_key: &SecretKey,
    sighash_type: u32,
) -> Result<Vec<u8>, SpendSigningError> {
    parse_sighash(sighash_type)?;

    let secp = Secp256k1::new();
    let message = Message::from_digest(*digest);
    let mut signature = secp.sign_ecdsa(&message, private_key);

    signature.normalize_s();

    secp.verify_ecdsa(
        &message,
        &signature,
        &PublicKey::from_secret_key(&secp, private_key),
    )
    .map_err(|_| SpendSigningError::SignatureVerificationFailed)?;

    let mut encoded = signature.serialize_der().to_vec();
    encoded.push(sighash_type as u8);
    Ok(encoded)
}

fn push_data(builder: Builder, data: &[u8]) -> Result<Builder, SpendSigningError> {
    let bytes = PushBytesBuf::try_from(data.to_vec())
        .map_err(|_| SpendSigningError::InvalidPushData)?;
    Ok(builder.push_slice(bytes))
}

pub fn legacy_sighash(
    transaction: &Transaction,
    input_index: usize,
    script_code: &Script,
    sighash_type: u32,
) -> Result<[u8; 32], SpendSigningError> {
    if input_index >= transaction.input.len() {
        return Err(SpendSigningError::InputIndexOutOfRange);
    }

    let (base, anyone_can_pay) = parse_sighash(sighash_type)?;

    // Legacy SIGHASH_SINGLE preserves the historical out-of-range result.
    if base == SIGHASH_SINGLE
        && input_index >= transaction.output.len()
    {
        let mut one = [0u8; 32];
        one[0] = 1;
        return Ok(one);
    }

    // Prepare an independent transaction for legacy signing.
    // The original transaction remains unchanged.
    let mut signing_tx = transaction.clone();

    // Remove every existing unlocking ScriptSig.
    // Existing signatures must never be included in this preimage.
    for input in &mut signing_tx.input {
        input.script_sig = ScriptBuf::new();
    }

    // Remove all witness data.
    // This also ensures serialization does not include SegWit
    // marker, flag, or witness sections for this legacy preimage.
    for input in &mut signing_tx.input {
        input.witness = Witness::new();
    }

    // Insert the locking script placeholder for the input being signed.
    //
    // P2PKH: script_code is the previous output's ScriptPubKey.
    // P2SH-P2PKH: script_code is the validated redeemScript.
    signing_tx.input[input_index].script_sig =
        ScriptBuf::from_bytes(script_code.as_bytes().to_vec());

    // Apply the selected signature-hash mode.
    match base {
        SIGHASH_ALL => {
            // Keep all inputs and outputs unchanged.
        }

        SIGHASH_NONE => {
            // Do not commit to any transaction outputs.
            signing_tx.output.clear();

            // Other inputs' sequences are not committed.
            for (index, input) in
                signing_tx.input.iter_mut().enumerate()
            {
                if index != input_index {
                    input.sequence = bitcoin::Sequence::ZERO;
                }
            }
        }

        SIGHASH_SINGLE => {
            // Keep only the output corresponding to this input.
            let selected_output =
                signing_tx.output[input_index].clone();

            signing_tx.output.truncate(input_index + 1);

            // Earlier outputs become null outputs.
            for output in
                signing_tx.output.iter_mut().take(input_index)
            {
                output.value = Amount::from_sat(u64::MAX);
                output.script_pubkey = ScriptBuf::new();
            }

            signing_tx.output[input_index] = selected_output;

            // Other inputs' sequences are not committed.
            for (index, input) in
                signing_tx.input.iter_mut().enumerate()
            {
                if index != input_index {
                    input.sequence = bitcoin::Sequence::ZERO;
                }
            }
        }

        _ => {
            return Err(
                SpendSigningError::SighashTypeUnsupported
            );
        }
    }

    // ANYONECANPAY signs only the selected input.
    // Its ScriptSig placeholder is retained.
    if anyone_can_pay {
        let selected_input =
            signing_tx.input[input_index].clone();

        signing_tx.input.clear();
        signing_tx.input.push(selected_input);
    }

    // Serialize the prepared legacy transaction.
    // All witnesses are empty, so no SegWit marker/flag is emitted.
    let mut preimage = serialize(&signing_tx);

    // Append this input's exact sighash type as four-byte LE.
    preimage.extend_from_slice(&sighash_type.to_le_bytes());

    // Bitcoin legacy signature hash: HASH256(preimage).
    Ok(dsha256(&preimage))
}

/// Creates a legacy ECDSA signature using fresh OS-provided
/// nonce entropy, normalizes S to low-S, and verifies the result.
///
/// The secp256k1 implementation combines this entropy with its
/// RFC6979 nonce derivation.
fn sign_legacy_digest(
    digest: &[u8; 32],
    private_key: &SecretKey,
    public_key: &PublicKey,
    sighash_type: u32,
) -> Result<Vec<u8>, SpendSigningError> {
    parse_sighash(sighash_type)?;

    let secp = Secp256k1::new();
    let message = Message::from_digest(*digest);

    // Obtain fresh cryptographically secure entropy for this signature.
    let mut nonce_data = [0u8; 32];
    OsRng.fill_bytes(&mut nonce_data);

    // RFC6979 nonce derivation with additional fresh entropy.
    let mut signature = secp.sign_ecdsa_with_noncedata(
        &message,
        private_key,
        &nonce_data,
    );

    // Enforce the Bitcoin low-S signature requirement.
    signature.normalize_s();

    // Verify the generated signature against the expected public key.
    secp.verify_ecdsa(
        &message,
        &signature,
        public_key,
    )
    .map_err(|_| {
        SpendSigningError::SignatureVerificationFailed
    })?;

    // DER encode the signature.
    let mut encoded = signature.serialize_der().to_vec();

    // Append the exact one-byte sighash type used in the preimage.
    encoded.push(sighash_type as u8);

    Ok(encoded)
}

pub fn segwit_v0_sighash(
    transaction: &Transaction,
    input_index: usize,
    script_code: &Script,
    value_sats: u64,
    sighash_type: u32,
) -> Result<[u8; 32], SpendSigningError> {
    let input_count = transaction.input.len();

    if input_index >= input_count {
        return Err(SpendSigningError::InputIndexOutOfRange);
    }

    if value_sats > MAX_MONEY_SATS {
        return Err(SpendSigningError::ValueOutOfRange);
    }

    if transaction.output.iter().any(|o| o.value.to_sat() > MAX_MONEY_SATS) {
        return Err(SpendSigningError::ValueOutOfRange);
    }

    let (base, anyone_can_pay) = parse_sighash(sighash_type)?;

    if base == SIGHASH_SINGLE && input_index >= transaction.output.len() {
        return Err(SpendSigningError::SingleOutputOutOfRange);
    }

    let hash_prevouts = if anyone_can_pay {
        [0u8; 32]
    } else {
        let mut bytes = Vec::with_capacity(input_count * 36);

        for input in &transaction.input {
            bytes.extend_from_slice(&input.previous_output.txid.to_byte_array());
            bytes.extend_from_slice(&input.previous_output.vout.to_le_bytes());
        }

        dsha256(&bytes)
    };

    let hash_sequence = if anyone_can_pay || base != SIGHASH_ALL {
        [0u8; 32]
    } else {
        let mut bytes = Vec::with_capacity(input_count * 4);

        for input in &transaction.input {
            bytes.extend_from_slice(&input.sequence.0.to_le_bytes());
        }

        dsha256(&bytes)
    };

    let hash_outputs = match base {
        SIGHASH_ALL => {
            let mut bytes = Vec::new();

            for output in &transaction.output {
                encode_output(
                    output.value.to_sat() as i64,
                    output.script_pubkey.as_bytes(),
                    &mut bytes,
                );
            }

            dsha256(&bytes)
        }
        SIGHASH_SINGLE => {
            let output = &transaction.output[input_index];
            let mut bytes = Vec::new();

            encode_output(
                output.value.to_sat() as i64,
                output.script_pubkey.as_bytes(),
                &mut bytes,
            );

            dsha256(&bytes)
        }
        SIGHASH_NONE => [0u8; 32],
        _ => return Err(SpendSigningError::SighashTypeUnsupported),
    };

    let input = &transaction.input[input_index];
    let mut preimage = Vec::with_capacity(156 + script_code.len());

    preimage.extend_from_slice(&transaction.version.0.to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    preimage.extend_from_slice(&input.previous_output.txid.to_byte_array());
    preimage.extend_from_slice(&input.previous_output.vout.to_le_bytes());

    compact_size(script_code.len() as u64, &mut preimage);
    preimage.extend_from_slice(script_code.as_bytes());

    preimage.extend_from_slice(&value_sats.to_le_bytes());
    preimage.extend_from_slice(&input.sequence.0.to_le_bytes());
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&transaction.lock_time.to_consensus_u32().to_le_bytes());
    preimage.extend_from_slice(&sighash_type.to_le_bytes());

    Ok(dsha256(&preimage))
}

/// BIP341 key-path signature hash.
///
/// This implementation supports the standard key-path spend without an annex.
/// The `prevouts` slice must be aligned with transaction.input.
pub fn taproot_sighash(
    transaction: &Transaction,
    prevouts: &[TxOut],
    input_index: usize,
    sighash_type: u8,
) -> Result<[u8; 32], SpendSigningError> {
    let (hash_type, base, anyone_can_pay) =
        parse_taproot_sighash(sighash_type as u32)?;

    let input_count = transaction.input.len();

    if input_index >= input_count {
        return Err(SpendSigningError::InputIndexOutOfRange);
    }

    if prevouts.len() != input_count {
        return Err(SpendSigningError::PrevoutCountMismatch);
    }

    if prevouts.iter().any(|o| o.value.to_sat() > MAX_MONEY_SATS)
        || transaction.output.iter().any(|o| o.value.to_sat() > MAX_MONEY_SATS)
    {
        return Err(SpendSigningError::ValueOutOfRange);
    }

    if base == SIGHASH_SINGLE as u8
        && input_index >= transaction.output.len()
    {
        return Err(SpendSigningError::SingleOutputOutOfRange);
    }

    let mut message = Vec::with_capacity(256);

    // Epoch byte and hash type.
    message.push(0x00);
    message.push(hash_type);

    message.extend_from_slice(&transaction.version.0.to_le_bytes());
    message.extend_from_slice(&transaction.lock_time.to_consensus_u32().to_le_bytes());

    if !anyone_can_pay {
        let mut outpoints = Vec::with_capacity(input_count * 36);
        let mut amounts = Vec::with_capacity(input_count * 8);
        let mut script_pubkeys = Vec::new();
        let mut sequences = Vec::with_capacity(input_count * 4);

        for (txin, prevout) in transaction.input.iter().zip(prevouts.iter()) {
            outpoints.extend_from_slice(&txin.previous_output.txid.to_byte_array());
            outpoints.extend_from_slice(&txin.previous_output.vout.to_le_bytes());

            amounts.extend_from_slice(&prevout.value.to_sat().to_le_bytes());

            compact_size(prevout.script_pubkey.len() as u64, &mut script_pubkeys);
            script_pubkeys.extend_from_slice(prevout.script_pubkey.as_bytes());

            sequences.extend_from_slice(&txin.sequence.0.to_le_bytes());
        }

        message.extend_from_slice(&sha256_bytes(&outpoints));
        message.extend_from_slice(&sha256_bytes(&amounts));
        message.extend_from_slice(&sha256_bytes(&script_pubkeys));
        message.extend_from_slice(&sha256_bytes(&sequences));
    }

    if base != SIGHASH_NONE as u8
        && base != SIGHASH_SINGLE as u8
    {
        let mut outputs = Vec::new();

        for output in &transaction.output {
            outputs.extend_from_slice(&serialize(output));
        }

        message.extend_from_slice(&sha256_bytes(&outputs));
    }

    // Key-path spend, no annex: spend_type = ext_flag * 2 + annex_present = 0.
    message.push(0x00);

    if anyone_can_pay {
        let txin = &transaction.input[input_index];
        let prevout = &prevouts[input_index];

        message.extend_from_slice(&txin.previous_output.txid.to_byte_array());
        message.extend_from_slice(&txin.previous_output.vout.to_le_bytes());
        message.extend_from_slice(&prevout.value.to_sat().to_le_bytes());

        compact_size(prevout.script_pubkey.len() as u64, &mut message);
        message.extend_from_slice(prevout.script_pubkey.as_bytes());

        message.extend_from_slice(&txin.sequence.0.to_le_bytes());
    } else {
        message.extend_from_slice(&(input_index as u32).to_le_bytes());
    }

    if base == SIGHASH_SINGLE as u8 {
        let output = &transaction.output[input_index];
        message.extend_from_slice(&sha256_bytes(&serialize(output)));
    }

    // BIP341: TapSighash tagged hash over epoch || SigMsg.
    Ok(tagged_hash("TapSighash", &message))
}

fn p2pkh_script_sig(
    signature: &[u8],
    public_key: &PublicKey,
) -> Result<ScriptBuf, SpendSigningError> {
    let builder = push_data(Builder::new(), signature)?;
    let builder = push_data(builder, &public_key.serialize())?;

    Ok(builder.into_script())
}

fn p2sh_p2pkh_script_sig(
    signature: &[u8],
    public_key: &PublicKey,
    redeem_script: &Script,
) -> Result<ScriptBuf, SpendSigningError> {
    let builder = push_data(Builder::new(), signature)?;
    let builder = push_data(builder, &public_key.serialize())?;
    let builder = push_data(builder, redeem_script.as_bytes())?;

    Ok(builder.into_script())
}

pub fn sign_input_legacy(
    ctx: &mut InputSignContext<'_>,
) -> Result<SignedInput, String> {
    // ---------------------------------------------------------
    // 1. Resolve the legacy script to use in the preimage.
    // ---------------------------------------------------------

    let is_p2sh = ctx.prevout.script_pubkey.is_p2sh();

    let script_code: &Script = if ctx.prevout.script_pubkey.is_p2pkh() {
        // P2PKH uses the spent output's ScriptPubKey as scriptCode.
        &ctx.prevout.script_pubkey
    } else if is_p2sh {
        // P2SH requires its redeemScript.
        let redeem_script = ctx.redeem_script
            .ok_or(SpendSigningError::MissingRedeemScript)
            .map_err(|e| e.to_string())?;

        // Validate HASH160(redeemScript) against the outer P2SH lock.
        let expected =
            hash160::Hash::hash(redeem_script.as_bytes())
                .to_byte_array();

        let bytes = ctx.prevout.script_pubkey.as_bytes();

        if bytes.len() != 23
            || bytes[0] != 0xa9
            || bytes[1] != 0x14
            || bytes[22] != 0x87
            || bytes[2..22] != expected[..]
        {
            return Err(
                SpendSigningError::InvalidRedeemScript.to_string()
            );
        }

        // This implementation supports P2SH-P2PKH only.
        if !redeem_script.is_p2pkh() {
            return Err(
                SpendSigningError::UnsupportedScriptTemplate.to_string()
            );
        }

        redeem_script
    } else {
        return Err(
            SpendSigningError::InvalidPrevoutScript.to_string()
        );
    };

    // ---------------------------------------------------------
    // 2. Prepare and hash the legacy transaction FIRST.
    // ---------------------------------------------------------
    //
    // legacy_sighash:
    // - clones the transaction;
    // - removes every existing ScriptSig;
    // - removes all witness data;
    // - inserts this input's scriptCode placeholder;
    // - applies this input's distinct sighash type;
    // - serializes the legacy transaction;
    // - appends the four-byte LE sighash type;
    // - computes HASH256.
    //
    // The original transaction and its outputs are not modified.

    let digest = legacy_sighash(
        ctx.transaction,
        ctx.input_index,
        script_code,
        ctx.sighash_type,
    )
    .map_err(|e| e.to_string())?;

    // ---------------------------------------------------------
    // 3. Derive and validate the public key.
    // ---------------------------------------------------------

    let secp = Secp256k1::new();

    let public_key =
        PublicKey::from_secret_key(&secp, ctx.private_key);

    verify_p2pkh_key(script_code, &public_key)
        .map_err(|e| e.to_string())?;

    // ---------------------------------------------------------
    // 4. Sign the prepared transaction hash.
    // ---------------------------------------------------------

    let signature = sign_legacy_digest(
        &digest,
        ctx.private_key,
        &public_key,
        ctx.sighash_type,
    )
    .map_err(|e| e.to_string())?;

    // ---------------------------------------------------------
    // 5. Construct the final unlocking ScriptSig.
    // ---------------------------------------------------------

    let script_sig = if is_p2sh {
        // P2SH-P2PKH:
        // <signature> <public key> <redeemScript>
        p2sh_p2pkh_script_sig(
            &signature,
            &public_key,
            script_code,
        )
        .map_err(|e| e.to_string())?
    } else {
        // P2PKH:
        // <signature> <public key>
        p2pkh_script_sig(
            &signature,
            &public_key,
        )
        .map_err(|e| e.to_string())?
    };

    // ---------------------------------------------------------
    // 6. Return unlocking data for the API to insert.
    // ---------------------------------------------------------

    Ok(SignedInput::legacy(script_sig))
}

pub fn sign_input_p2wpkh(
    ctx: &mut InputSignContext<'_>,
) -> Result<SignedInput, String> {
    let script_pubkey = &ctx.prevout.script_pubkey;
    let expected_hash = extract_p2wpkh_hash(script_pubkey.as_bytes())
        .map_err(|e| e.to_string())?;

    let secp = Secp256k1::new();
    let public_key = PublicKey::from_secret_key(&secp, ctx.private_key);

    verify_p2wpkh_key(script_pubkey, &public_key)
        .map_err(|e| e.to_string())?;

    let mut script_code = Vec::with_capacity(25);
    script_code.extend_from_slice(&[0x76, 0xa9, 0x14]);
    script_code.extend_from_slice(&expected_hash);
    script_code.extend_from_slice(&[0x88, 0xac]);

    let script_code = ScriptBuf::from_bytes(script_code);

    let digest = segwit_v0_sighash(
        ctx.transaction,
        ctx.input_index,
        &script_code,
        ctx.prevout.value.to_sat(),
        ctx.sighash_type,
    )
    .map_err(|e| e.to_string())?;

    let signature = sign_digest(&digest, ctx.private_key, ctx.sighash_type)
        .map_err(|e| e.to_string())?;

    let witness = Witness::from_slice(&[
        signature,
        public_key.serialize().to_vec(),
    ]);

    Ok(SignedInput::segwit(ScriptBuf::new(), witness))
}

pub fn sign_input_p2wsh(
    ctx: &mut InputSignContext<'_>,
) -> Result<SignedInput, String> {
    let witness_script = ctx.witness_script
        .ok_or(SpendSigningError::MissingWitnessScript)
        .map_err(|e| e.to_string())?;

    let expected =
        sha256::Hash::hash(witness_script.as_bytes()).to_byte_array();

    let program = ctx.prevout.script_pubkey.as_bytes();

    if program.len() != 34
        || program[0] != 0x00
        || program[1] != 0x20
        || program[2..34] != expected[..]
    {
        return Err(SpendSigningError::InvalidWitnessScript.to_string());
    }

    if !witness_script.is_p2pkh() {
        return Err(SpendSigningError::UnsupportedScriptTemplate.to_string());
    }

    let secp = Secp256k1::new();
    let public_key = PublicKey::from_secret_key(&secp, ctx.private_key);

    verify_p2pkh_key(witness_script, &public_key)
        .map_err(|e| e.to_string())?;

    let digest = segwit_v0_sighash(
        ctx.transaction,
        ctx.input_index,
        witness_script,
        ctx.prevout.value.to_sat(),
        ctx.sighash_type,
    )
    .map_err(|e| e.to_string())?;

    let signature = sign_digest(&digest, ctx.private_key, ctx.sighash_type)
        .map_err(|e| e.to_string())?;

    let witness = Witness::from_slice(&[
        signature,
        public_key.serialize().to_vec(),
        witness_script.as_bytes().to_vec(),
    ]);

    Ok(SignedInput::segwit(ScriptBuf::new(), witness))
}

/// Signs a Taproot key-path input using BIP341 and BIP340.
///
/// Steps:
/// 1. Read the 32-byte x-only internal public key from the private key.
/// 2. Compute TapTweak(internal_key || optional_merkle_root).
/// 3. Tweak the keypair, including the BIP340 even-Y normalization.
/// 4. Verify the tweaked x-only public key equals the P2TR output key.
/// 5. Compute the BIP341 TapSighash over the transaction and all prevouts.
/// 6. Create and verify a BIP340 Schnorr signature.
/// 7. Put the signature into the input witness.
///
/// This is a key-path signer. It does not construct a Tapscript witness.
pub fn sign_input_p2tr(
    ctx: &mut InputSignContext<'_>,
) -> Result<SignedInput, String> {
    let prevouts = ctx.prevouts
        .ok_or(SpendSigningError::MissingPrevouts)
        .map_err(|e| e.to_string())?;

    if prevouts.len() != ctx.transaction.input.len() {
        return Err(SpendSigningError::PrevoutCountMismatch.to_string());
    }

    if ctx.input_index >= ctx.transaction.input.len() {
        return Err(SpendSigningError::InputIndexOutOfRange.to_string());
    }

    let script_pubkey = ctx.prevout.script_pubkey.as_bytes();

    // P2TR scriptPubKey: OP_1 PUSH32 <32-byte output key>.
    if script_pubkey.len() != 34
        || script_pubkey[0] != 0x51
        || script_pubkey[1] != 0x20
    {
        return Err(SpendSigningError::InvalidPrevoutScript.to_string());
    }

    let expected_output_key: [u8; 32] = script_pubkey[2..34]
        .try_into()
        .map_err(|_| SpendSigningError::InvalidPrevoutScript)?;

    let secp = Secp256k1::new();

    // The internal x-only public key is derived from the supplied secret.
    let internal_keypair = Keypair::from_secret_key(&secp, ctx.private_key);
    let (internal_xonly, _) = XOnlyPublicKey::from_keypair(&internal_keypair);

    // TapTweak(internal_key || merkle_root), with no root for key-only outputs.
    let mut tweak_preimage = Vec::with_capacity(64);
    tweak_preimage.extend_from_slice(&internal_xonly.serialize());

    if let Some(merkle_root) = ctx.taproot_merkle_root {
        tweak_preimage.extend_from_slice(merkle_root);
    }

    let tweak_hash = tagged_hash("TapTweak", &tweak_preimage);

    let tweak = Scalar::from_be_bytes(tweak_hash)
        .map_err(|_| SpendSigningError::InvalidTaprootTweak)?;

    // add_xonly_tweak applies the BIP340 even-Y normalization before tweaking.
    let tweaked_keypair = internal_keypair
        .add_xonly_tweak(&secp, &tweak)
        .map_err(|_| SpendSigningError::InvalidTaprootKey)?;

    let (output_xonly, _) = XOnlyPublicKey::from_keypair(&tweaked_keypair);

    if output_xonly.serialize() != expected_output_key {
        return Err(SpendSigningError::TaprootOutputKeyMismatch.to_string());
    }

    let hash_type = u8::try_from(ctx.sighash_type)
        .map_err(|_| SpendSigningError::SighashTypeUnsupported)?;

    let digest = taproot_sighash(
        ctx.transaction,
        prevouts,
        ctx.input_index,
        hash_type,
    )
    .map_err(|e| e.to_string())?;

    let message = Message::from_digest(digest);

    // BIP340 Schnorr signing. The library uses secure auxiliary randomness
    // for the normal signing API; no DER encoding or ECDSA sighash byte.
    let signature = secp.sign_schnorr_no_aux_rand(&message, &tweaked_keypair);

    secp.verify_schnorr(&signature, &message, &output_xonly)
        .map_err(|_| SpendSigningError::SignatureVerificationFailed)
        .map_err(|e| e.to_string())?;

    let mut signature_bytes = signature.as_ref().to_vec();

    // SIGHASH_DEFAULT is represented by a 64-byte signature.
    // Non-default hash types are appended as the 65th byte.
    if hash_type != SIGHASH_DEFAULT as u8 {
        signature_bytes.push(hash_type);
    }

    let witness = Witness::from_slice(&[signature_bytes]);

    Ok(SignedInput::segwit(ScriptBuf::new(), witness))
}

pub fn sign_input_legacy_or_p2wsh(
    ctx: &mut InputSignContext<'_>,
) -> Result<SignedInput, String> {
    if ctx.prevout.script_pubkey.is_p2pkh()
        || ctx.prevout.script_pubkey.is_p2sh()
    {
        return sign_input_legacy(ctx);
    }

    if ctx.prevout.script_pubkey.is_p2wsh() {
        return sign_input_p2wsh(ctx);
    }

    Err(SpendSigningError::UnsupportedScriptTemplate.to_string())
}

pub fn sign_input(
    ctx: &mut InputSignContext<'_>,
) -> Result<SignedInput, String> {
    if ctx.prevout.script_pubkey.is_p2tr() {
        return sign_input_p2tr(ctx);
    }

    if ctx.prevout.script_pubkey.is_p2wpkh() {
        return sign_input_p2wpkh(ctx);
    }

    sign_input_legacy_or_p2wsh(ctx)
}

/// Signs every transaction input atomically.
///
/// `prevouts`, `private_keys`, `sighash_types`, `redeem_scripts`,
/// `witness_scripts`, and `taproot_merkle_roots` are indexed by input index.
pub fn sign_transaction(
    transaction: &mut Transaction,
    prevouts: &[TxOut],
    private_keys: &[SecretKey],
    sighash_types: &[u32],
    redeem_scripts: &[Option<ScriptBuf>],
    witness_scripts: &[Option<ScriptBuf>],
    taproot_merkle_roots: &[Option<[u8; 32]>],
) -> Result<(), String> {
    let input_count = transaction.input.len();

    if prevouts.len() != input_count {
        return Err(SpendSigningError::PrevoutCountMismatch.to_string());
    }

    if private_keys.len() != input_count {
        return Err(SpendSigningError::PrivateKeyCountMismatch.to_string());
    }

    if sighash_types.len() != input_count
        || redeem_scripts.len() != input_count
        || witness_scripts.len() != input_count
        || taproot_merkle_roots.len() != input_count
    {
        return Err(SpendSigningError::InputSequenceCountMismatch.to_string());
    }

    if input_count == 0 {
        return Err("transaction has no inputs".into());
    }

    if prevouts.iter().any(|o| o.value.to_sat() > MAX_MONEY_SATS)
        || transaction.output.iter().any(|o| o.value.to_sat() > MAX_MONEY_SATS)
    {
        return Err(SpendSigningError::ValueOutOfRange.to_string());
    }

    let mut signed_inputs = Vec::with_capacity(input_count);

    for index in 0..input_count {
        let mut ctx = InputSignContext {
            transaction,
            input_index: index,
            prevout: &prevouts[index],
            prevouts: Some(prevouts),
            private_key: &private_keys[index],
            sighash_type: sighash_types[index],
            redeem_script: redeem_scripts[index].as_deref(),
            witness_script: witness_scripts[index].as_deref(),
            taproot_merkle_root: taproot_merkle_roots[index].as_ref(),
        };

        let signed = sign_input(&mut ctx)
            .map_err(|error| format!("input {index} signing failed: {error}"))?;

        signed_inputs.push(signed);
    }

    // Apply unlocking data only after every input has signed successfully.
    for (txin, signed) in transaction.input.iter_mut().zip(signed_inputs) {
        txin.script_sig = signed.script_sig;
        txin.witness = signed.witness;
    }

    Ok(())
}

/// Backwards-compatible P2WPKH transaction signer.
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

    let sighash_types = vec![sighash_type; input_count];
    let redeem_scripts = vec![None; input_count];
    let witness_scripts = vec![None; input_count];
    let taproot_merkle_roots = vec![None; input_count];

    sign_transaction(
        transaction,
        prevouts,
        private_keys,
        &sighash_types,
        &redeem_scripts,
        &witness_scripts,
        &taproot_merkle_roots,
    )
    .map_err(|_| SpendSigningError::InvalidSignature)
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