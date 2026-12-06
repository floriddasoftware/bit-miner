use std::{error::Error, fmt};

use bitcoin::{
    hashes::Hash,
    secp256k1::{Message, PublicKey as SecpPublicKey, Secp256k1, SecretKey},
    sighash::{EcdsaSighashType, SighashCache},
    Amount, CompressedPublicKey, OutPoint, PublicKey, ScriptBuf, Sequence,
    Transaction, Witness,
};

use quantom_value::{QuantPerm, Retain};
use qtm_graph::graph::frame::Depth;

use crate::{
    bitcoinpayload::PayloadComponent,
    miner::Miner,
    qpeventreceipt::EventReceipt,
};

#[derive(Debug)]
pub enum SigningError {
    InputIndexOutOfRange { index: usize, input_count: usize },
    PreviousOutputMismatch { index: usize },
    PreviousOutputValueMismatch { index: usize },
    InvalidPrivateKey(String),
    PublicKeyMismatch { index: usize },
    Sighash(String),
}

impl fmt::Display for SigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputIndexOutOfRange { index, input_count } => write!(
                f,
                "input index {} exceeds transaction input count {}",
                index, input_count,
            ),
            Self::PreviousOutputMismatch { index } => write!(
                f,
                "transaction outpoint does not match BitcoinInput at index {}",
                index,
            ),
            Self::PreviousOutputValueMismatch { index } => write!(
                f,
                "previous-output value does not match BitcoinInput at index {}",
                index,
            ),
            Self::InvalidPrivateKey(error) => {
                write!(f, "invalid Bitcoin private key: {}", error)
            }
            Self::PublicKeyMismatch { index } => write!(
                f,
                "stored public key does not match signing key at input {}",
                index,
            ),
            Self::Sighash(error) => {
                write!(f, "Bitcoin signature hash failed: {}", error)
            }
        }
    }
}

impl Error for SigningError {}

#[derive(Clone, Debug)]
pub struct BitcoinInput {
    pub previous_output: OutPoint,
    pub value: u64,
    pub public_key: PublicKey,
    pub script_sig: ScriptBuf,
    pub witness: Witness,
    pub sequence: Sequence,
}

impl BitcoinInput {
    #[inline(always)]
    fn byte_mass(&self, bytes: &[u8]) -> u128 {
        bytes.iter().fold(0u128, |mass, byte| {
            mass.saturating_add(u128::from(*byte))
        })
    }

    #[inline(always)]
    fn hash_mass(&self, bytes: &[u8]) -> u128 {
        self.byte_mass(bytes)
    }

    #[inline(always)]
    fn previous_output_mass(&self) -> u128 {
        self.hash_mass(
            self.previous_output.txid.as_raw_hash().as_byte_array(),
        )
        .saturating_add(u128::from(self.previous_output.vout))
    }

    #[inline(always)]
    fn public_key_mass(&self) -> u128 {
        self.byte_mass(&self.public_key.to_bytes())
    }

    #[inline(always)]
    fn witness_mass(&self) -> u128 {
        self.witness.iter().fold(0u128, |mass, item| {
            mass.saturating_add(self.byte_mass(item))
        })
    }

    #[inline(always)]
    fn payload_mass(&self) -> u128 {
        self.previous_output_mass()
            .saturating_add(u128::from(self.value))
            .saturating_add(self.public_key_mass())
            .saturating_add(self.byte_mass(self.script_sig.as_bytes()))
            .saturating_add(self.witness_mass())
    }

    #[inline(always)]
    pub(crate) fn deep(
        &self,
        manifold: &QuantPerm,
        position: usize,
    ) -> Retain {
        let mut depth = Depth::new("qp/payload");

        depth.insert(
            "previous_output",
            position,
            manifold.retain(
                self.previous_output_mass(),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "value",
            position.saturating_add(1),
            manifold.retain(
                u128::from(self.value),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "public_key",
            position.saturating_add(2),
            manifold.retain(
                self.public_key_mass(),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "script_sig",
            position.saturating_add(3),
            manifold.retain(
                self.byte_mass(self.script_sig.as_bytes()),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "witness",
            position.saturating_add(4),
            manifold.retain(
                self.witness_mass(),
                manifold.dimension(),
            ),
        );

        Miner::deep(manifold, &depth)
    }

    pub fn new(
        manifold: &QuantPerm,
        previous_output: OutPoint,
        value: u64,
        public_key: PublicKey,
        script_sig: ScriptBuf,
        witness: Witness,
        sequence: Sequence,
    ) -> (Retain, Self) {
        let input = Self {
            previous_output,
            value,
            public_key,
            script_sig,
            witness,
            sequence,
        };

        let retained = input.deep(manifold, 0);
        (retained, input)
    }

    /// Signs this input using the provided private key and BIP-143
    /// P2WPKH signature hash.
    pub fn sign(
        &mut self,
        private_key: [u8; 32],
        tx: &mut Transaction,
        input_index: usize,
        sighash_type: EcdsaSighashType,
    ) -> Result<(), SigningError> {
        let secret_key = SecretKey::from_slice(&private_key)
            .map_err(|error| {
                SigningError::InvalidPrivateKey(error.to_string())
            })?;

        self.sign_with_secret(tx, input_index, sighash_type, &secret_key)
    }

    /// Signs this input using the QP event coordinate as the private key.
    /// Copies the resulting script_sig and witness back onto this input and
    /// returns the retained depth metric.
    pub fn sign_with_event(
        &mut self,
        event_receipt: &EventReceipt,
        tx: &mut Transaction,
        input_index: usize,
        sighash_type: EcdsaSighashType,
    ) -> Result<Retain, SigningError> {
        let secret_key = SecretKey::from_slice(
            &event_receipt.event.qtm.coordinate,
        )
        .map_err(|error| {
            SigningError::InvalidPrivateKey(error.to_string())
        })?;

        self.sign_with_secret(tx, input_index, sighash_type, &secret_key)?;

        let transaction_input = tx
            .input
            .get(input_index)
            .ok_or(SigningError::InputIndexOutOfRange {
                index: input_index,
                input_count: tx.input.len(),
            })?;

        self.script_sig = transaction_input.script_sig.clone();
        self.witness = transaction_input.witness.clone();

        Ok(self.deep(
            &event_receipt.event.heritage.state,
            input_index,
        ))
    }

    fn sign_with_secret(
        &self,
        tx: &mut Transaction,
        input_index: usize,
        sighash_type: EcdsaSighashType,
        secret_key: &SecretKey,
    ) -> Result<(), SigningError> {
        let transaction_input = tx
            .input
            .get(input_index)
            .ok_or(SigningError::InputIndexOutOfRange {
                index: input_index,
                input_count: tx.input.len(),
            })?;

        if transaction_input.previous_output != self.previous_output {
            return Err(SigningError::PreviousOutputMismatch {
                index: input_index,
            });
        }

        let secp = Secp256k1::new();

        let secp_pubkey =
            SecpPublicKey::from_secret_key(&secp, secret_key);

        let compressed_pubkey = CompressedPublicKey(secp_pubkey);
        let pubkey = PublicKey::from(compressed_pubkey);

        if self.public_key != pubkey {
            return Err(SigningError::PublicKeyMismatch {
                index: input_index,
            });
        }

        let script_code = ScriptBuf::new_p2pkh(&pubkey.pubkey_hash());

        let sighash = {
            let mut sighash_cache = SighashCache::new(&*tx);

            sighash_cache
                .p2wpkh_signature_hash(
                    input_index,
                    &script_code,
                    Amount::from_sat(self.value),
                    sighash_type,
                )
                .map_err(|error| {
                    SigningError::Sighash(error.to_string())
                })?
        };

        let message = Message::from_digest(sighash.to_byte_array());
        let signature = secp.sign_ecdsa(&message, secret_key);

        let bitcoin_signature = bitcoin::ecdsa::Signature {
            signature,
            sighash_type,
        };

        let mut witness = Witness::new();
        witness.push(bitcoin_signature.to_vec());
        witness.push(compressed_pubkey.to_bytes());

        let transaction_input = tx
            .input
            .get_mut(input_index)
            .ok_or(SigningError::InputIndexOutOfRange {
                index: input_index,
                input_count: tx.input.len(),
            })?;

        transaction_input.script_sig = ScriptBuf::new();
        transaction_input.witness = witness;

        Ok(())
    }
}

impl PayloadComponent for BitcoinInput {
    #[inline(always)]
    fn retained(&self, manifold: &QuantPerm) -> Retain {
        manifold.retain(
            self.payload_mass(),
            manifold.dimension(),
        )
    }
}