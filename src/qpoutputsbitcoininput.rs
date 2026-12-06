use std::{
    error::Error,
    fmt,
};

use bitcoin::{
    hashes::Hash,
    secp256k1::{
        Message,
        PublicKey as SecpPublicKey,
        Secp256k1,
        SecretKey,
    },
    OutPoint,
    PublicKey,
    ScriptBuf,
    Sequence,
    Witness,
};

use quantom_value::{
    QuantPerm,
    Retain,
};

use qtm_graph::graph::frame::Depth;

use crate::{
    bitcoinpayload::PayloadComponent,
    miner::Miner,
    qpeventreceipt::EventReceipt,
    spend::{
        p2wpkh_sighash,
        sign_p2wpkh_input,
        SIGHASH_ALL,
    },
};

#[derive(Debug)]
pub enum SigningError {
    InputIndexOutOfRange {
        index: usize,
        input_count: usize,
    },
    PreviousOutputMismatch {
        index: usize,
    },
    PreviousOutputValueMismatch {
        index: usize,
    },
    InvalidPrivateKey(String),
    PreviousOutputScriptMismatch {
        index: usize,
    },
    PublicKeyMismatch {
        index: usize,
    },
    Sighash(String),
    InvalidMessage(String),
}

impl fmt::Display for SigningError {
    fn fmt(
        &self,
        f: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        match self {
            Self::InputIndexOutOfRange {
                index,
                input_count,
            } => write!(
                f,
                "input index {} exceeds transaction input count {}",
                index,
                input_count,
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

            Self::InvalidPrivateKey(error) => write!(
                f,
                "invalid Bitcoin private key: {}",
                error,
            ),

            Self::PreviousOutputScriptMismatch { index } => write!(
                f,
                "wallet public key does not control previous output at input {}",
                index,
            ),

            Self::PublicKeyMismatch { index } => write!(
                f,
                "stored public key does not match EventReceipt signing key at input {}",
                index,
            ),

            Self::Sighash(error) => write!(
                f,
                "Bitcoin signature hash failed: {}",
                error,
            ),

            Self::InvalidMessage(error) => write!(
                f,
                "invalid Bitcoin signing message: {}",
                error,
            ),
        }
    }
}

impl Error for SigningError {}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct BitcoinInput {
    /// Transaction outpoint being spent.
    pub previous_output: OutPoint,

    /// Value of the actual previous transaction output, in satoshis.
    pub value: u64,

    /// Actual scriptPubKey locking the previous transaction output.
    pub previous_output_scriptpubkey: ScriptBuf,

    /// Public key assigned to this input.
    pub public_key: PublicKey,

    /// ScriptSig for the spending input.
    pub script_sig: ScriptBuf,

    /// Final witness for native SegWit spending.
    pub witness: Witness,

    /// Input sequence.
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
            self.previous_output
                .txid
                .as_raw_hash()
                .as_byte_array(),
        )
        .saturating_add(
            u128::from(self.previous_output.vout),
        )
    }

    #[inline(always)]
    fn previous_output_script_mass(&self) -> u128 {
        self.byte_mass(
            self.previous_output_scriptpubkey.as_bytes(),
        )
    }

    #[inline(always)]
    fn public_key_mass(&self) -> u128 {
        self.byte_mass(
            &self.public_key.to_bytes(),
        )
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
            .saturating_add(self.previous_output_script_mass())
            .saturating_add(self.public_key_mass())
            .saturating_add(
                self.byte_mass(self.script_sig.as_bytes()),
            )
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
            "previous_output_scriptpubkey",
            position.saturating_add(2),
            manifold.retain(
                self.previous_output_script_mass(),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "public_key",
            position.saturating_add(3),
            manifold.retain(
                self.public_key_mass(),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "script_sig",
            position.saturating_add(4),
            manifold.retain(
                self.byte_mass(self.script_sig.as_bytes()),
                manifold.dimension(),
            ),
        );

        depth.insert(
            "witness",
            position.saturating_add(5),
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
        previous_output_scriptpubkey: ScriptBuf,
        public_key: PublicKey,
        script_sig: ScriptBuf,
        witness: Witness,
        sequence: Sequence,
    ) -> (Retain, Self) {
        let input = Self {
            previous_output,
            value,
            previous_output_scriptpubkey,
            public_key,
            script_sig,
            witness,
            sequence,
        };

        let retained = input.deep(manifold, 0);

        (retained, input)
    }

    /// Sign a native SegWit P2WPKH input using an authoritative QP event receipt.
    ///
    /// The EventReceipt supplies:
    /// - The post-transition QuantPerm manifold.
    /// - The QTM coordinate used as the signing private key.
    ///
    /// The previous-output script, public key, and value must describe
    /// the actual UTXO being spent.
    #[inline]
    pub fn sign_with_event(
        &mut self,
        event_receipt: &EventReceipt,
        transaction: &bitcoin::Transaction,
        input_index: usize,
        output_value: u64,
        output_script: &ScriptBuf,
    ) -> Result<Retain, SigningError> {
        let manifold = &event_receipt.event.heritage.state;
        let private_key = event_receipt.event.qtm.coordinate;

        self.sign(
            manifold,
            private_key,
            transaction,
            input_index,
            output_value,
            output_script,
        )
    }

    pub fn sign(
        &mut self,
        manifold: &QuantPerm,
        private_key: [u8; 32],
        transaction: &bitcoin::Transaction,
        input_index: usize,
        output_value: u64,
        output_script: &ScriptBuf,
    ) -> Result<Retain, SigningError> {
        let transaction_input =
            transaction.input.get(input_index).ok_or(
                SigningError::InputIndexOutOfRange {
                    index: input_index,
                    input_count: transaction.input.len(),
                },
            )?;

        if transaction_input.previous_output != self.previous_output {
            return Err(
                SigningError::PreviousOutputMismatch {
                    index: input_index,
                },
            );
        }

        if output_value != self.value {
            return Err(
                SigningError::PreviousOutputValueMismatch {
                    index: input_index,
                },
            );
        }

        let secret_key =
            SecretKey::from_slice(&private_key).map_err(
                |error| {
                    SigningError::InvalidPrivateKey(
                        error.to_string(),
                    )
                },
            )?;

        let secp = Secp256k1::new();

        let secp_public_key =
            SecpPublicKey::from_secret_key(
                &secp,
                &secret_key,
            );

        let derived_public_key =
            PublicKey::new(secp_public_key);

        let public_key_bytes =
            derived_public_key.to_bytes();

        // The collector's assigned public key must match
        // the key derived from the authoritative EventReceipt.
        if self.public_key != derived_public_key {
            return Err(
                SigningError::PublicKeyMismatch {
                    index: input_index,
                },
            );
        }

        let pubkey_hash =
            bitcoin::WPubkeyHash::hash(&public_key_bytes);

        let expected_script =
            ScriptBuf::new_p2wpkh(&pubkey_hash);

        // Verify the actual previous-output locking script.
        if self.previous_output_scriptpubkey != expected_script
            || output_script != &self.previous_output_scriptpubkey
        {
            return Err(
                SigningError::PreviousOutputScriptMismatch {
                    index: input_index,
                },
            );
        }

        let retained = self.deep(manifold, input_index);

        // Build BIP143 transaction-wide input data.
        let txid_bytes: Vec<[u8; 32]> = transaction
            .input
            .iter()
            .map(|input| {
                input.previous_output.txid.to_byte_array()
            })
            .collect();

        let prevouts: Vec<(&[u8; 32], u32)> = transaction
            .input
            .iter()
            .zip(txid_bytes.iter())
            .map(|(input, txid)| {
                (txid, input.previous_output.vout)
            })
            .collect();

        let sequences: Vec<u32> = transaction
            .input
            .iter()
            .map(|input| {
                input.sequence.to_consensus_u32()
            })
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

        let pubkey_hash_bytes =
            pubkey_hash.to_byte_array();

        let sighash = p2wpkh_sighash(
            transaction.version.0,
            &prevouts,
            &sequences,
            input_index,
            &pubkey_hash_bytes,
            self.value as i64,
            &outputs,
            transaction.lock_time.to_consensus_u32(),
            SIGHASH_ALL,
        )
        .map_err(|error| {
            SigningError::Sighash(format!("{error:?}"))
        })?;

        let witness_items = sign_p2wpkh_input(
            &sighash,
            &private_key,
            &public_key_bytes,
            |_, digest| {
                let message =
                    Message::from_digest(*digest);

                secp.sign_ecdsa(
                    &message,
                    &secret_key,
                )
                .serialize_der()
                .to_vec()
            },
            SIGHASH_ALL,
        );

        let witness = Witness::from_slice(
            &witness_items,
        );

        self.script_sig = ScriptBuf::new();
        self.witness = witness;

        Ok(retained)
    }
}

impl PayloadComponent for BitcoinInput {
    #[inline(always)]
    fn retained(
        &self,
        manifold: &QuantPerm,
    ) -> Retain {
        manifold.retain(
            self.payload_mass(),
            manifold.dimension(),
        )
    }
}
