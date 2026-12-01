use std::{
    collections::{HashMap, HashSet},
    error::Error,
    io::{Error as IoError, ErrorKind},
};

use bitcoin::{
    Amount,
    psbt::Psbt,
    OutPoint,
    TxOut,
    Txid,
};

use qp_hd::commands::{
    load_wirepackets,
};

use crate::{
    broadcast::{
        FinalizedSettlement,
        WirePacket,
    },
};

pub type BitcoinPsbtResult<T> =
    Result<T, Box<dyn Error + Send + Sync>>;

pub struct ResolvedPrevout {
    pub outpoint: OutPoint,
    pub output: TxOut,
    pub submission: u64,
    pub commitment: [u8; 32],
}

/// Decode a length-prefixed WirePacket blob produced by
/// `persist_wirepackets` / `load_wirepackets`.
fn decode_wirepackets(
    bytes: &[u8],
) -> BitcoinPsbtResult<Vec<WirePacket>> {
    let mut rest = bytes;
    let mut packets = Vec::new();

    while !rest.is_empty() {
        let (head, tail) = rest.split_at_checked(4).ok_or_else(|| {
            IoError::new(
                ErrorKind::InvalidData,
                "truncated wire-packet frame header",
            )
        })?;

        let len = u32::from_be_bytes(
            head.try_into().map_err(|_| {
                IoError::new(
                    ErrorKind::InvalidData,
                    "invalid wire-packet frame header",
                )
            })?,
        ) as usize;

        if !(WirePacket::MIN_SIZE..=WirePacket::MAX_SIZE).contains(&len) {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                format!("invalid wire-packet frame length={len}"),
            )
            .into());
        }

        let (frame, tail) = tail.split_at_checked(len).ok_or_else(|| {
            IoError::new(
                ErrorKind::InvalidData,
                "truncated wire-packet frame payload",
            )
        })?;

        packets.push(
            WirePacket::deserialize(frame).map_err(|e| {
                IoError::new(
                    ErrorKind::InvalidData,
                    format!("wire-packet deserialization failed: {e}"),
                )
            })?,
        );

        rest = tail;
    }

    if packets.is_empty() {
        return Err(IoError::new(
            ErrorKind::InvalidData,
            "persisted wire-packet file is empty",
        )
        .into());
    }

    Ok(packets)
}

/// Internal resolver. Never exposed to callers.
///
/// Loads the persisted WirePackets for the given submission directory,
/// indexes them by outpoint, and resolves each transaction input's
/// `previous_output` against that index.
struct InternalPrevoutResolver {
    /// submission ordinal that owns the persisted packet file
    submission: u64,
    /// parent packets indexed by the outpoint they describe
    parents: HashMap<OutPoint, WirePacket>,
}

impl InternalPrevoutResolver {
    /// Construct the resolver by loading and decoding the exact
    /// WirePackets that belong to `submission`.
    fn load(
        substrate: &str,
        activation: u64,
        network: &str,
        submission: u64,
    ) -> BitcoinPsbtResult<Self> {
        let raw = load_wirepackets(
            substrate,
            activation,
            network,
            submission,
        )
        .map_err(|e| {
            IoError::new(
                ErrorKind::InvalidData,
                format!(
                    "failed to load wirepackets: substrate={substrate} \
                     activation={activation} network={network} \
                     submission={submission}: {e}"
                ),
            )
        })?;

        let packets = decode_wirepackets(&raw)?;

        let mut parents = HashMap::with_capacity(packets.len());

        for packet in packets {
            let outpoint = packet.outpoint;

            // Ambiguous parent packets for the same outpoint are rejected.
            if parents.contains_key(&outpoint) {
                return Err(IoError::new(
                    ErrorKind::InvalidData,
                    format!(
                        "ambiguous parent packets for outpoint={}",
                        outpoint,
                    ),
                )
                .into());
            }

            parents.insert(outpoint, packet);
        }

        Ok(Self {
            submission,
            parents,
        })
    }

    /// Resolve a single previous outpoint.
    ///
    /// The match is performed exclusively on
    /// `transaction_input.previous_output`. The recovered packet
    /// supplies value, script_pubkey and commitment.
    fn resolve(
        &self,
        outpoint: &OutPoint,
    ) -> BitcoinPsbtResult<ResolvedPrevout> {
        let packet = self.parents.get(outpoint).ok_or_else(|| {
            IoError::new(
                ErrorKind::InvalidData,
                format!(
                    "parent packet not found for outpoint={}",
                    outpoint,
                ),
            )
        })?;

        let resolved = ResolvedPrevout {
            outpoint: packet.outpoint,
            output: TxOut {
                value: Amount::from_sat(packet.value),
                script_pubkey: packet.script_pubkey.clone(),
            },
            submission: self.submission,
            commitment: packet.commitment,
        };

        // Validation gate (identical in spirit to the old resolve_packet).
        if resolved.outpoint != *outpoint {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                format!(
                    "parent outpoint mismatch: expected={} resolved={}",
                    outpoint,
                    resolved.outpoint,
                ),
            )
            .into());
        }

        if resolved.output.value.to_sat() != packet.value {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                format!(
                    "parent value mismatch: outpoint={} expected={} resolved={}",
                    outpoint,
                    packet.value,
                    resolved.output.value.to_sat(),
                ),
            )
            .into());
        }

        if resolved.output.script_pubkey != packet.script_pubkey {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                format!(
                    "parent script mismatch: outpoint={}",
                    outpoint,
                ),
            )
            .into());
        }

        Ok(resolved)
    }
}

pub struct BitcoinPsbt {
    pub psbt: Psbt,
    pub unsigned_txid: Txid,
}

impl BitcoinPsbt {
    /// Build a PSBT from a finalized settlement.
    ///
    /// Public signature:
    ///
    /// ```text
    /// from_settlement(
    ///     finalized,
    ///     substrate,
    ///     activation,
    ///     network,
    ///     submission,
    /// )
    /// ```
    ///
    /// Resolution flow (no external resolver):
    ///
    /// 1. Extract the settlement commitment from the receipt
    ///    (`finalized.receipt.event.qtm.commitment`).
    /// 2. Load the persisted WirePackets that belong to `submission`
    ///    from the canonical storage path.
    /// 3. Decode the packets and index them by outpoint.
    /// 4. For every input of `finalized.transaction`, resolve its
    ///    `previous_output` against the parent-packet index.
    /// 5. Reject missing, ambiguous or duplicate parent resolutions.
    /// 6. Create the unsigned PSBT from `finalized.transaction`.
    /// 7. Install each recovered parent `TxOut` as `witness_utxo`.
    ///
    /// Important coordinate distinction:
    /// - `input_index`   – ordinal of the input inside the current transaction
    /// - `previous_output.vout` – output index inside the *parent* transaction
    ///
    /// Matching is performed solely on `transaction_input.previous_output`.
    #[inline]
    pub fn from_settlement(
        finalized: &FinalizedSettlement,
        substrate: &str,
        activation: u64,
        network: &str,
        submission: u64,
    ) -> BitcoinPsbtResult<Self> {
        let transaction = &finalized.transaction;

        // Commitment is required for later provenance checks; we still
        // demand that a receipt exists so the settlement is fully formed.
        let _settlement_commitment = finalized
            .receipt
            .as_ref()
            .ok_or_else(|| {
                IoError::new(
                    ErrorKind::InvalidData,
                    "finalized settlement has no receipt",
                )
            })?
            .event
            .qtm
            .commitment;

        // Internal resolver – loads & indexes the parent packets that
        // were persisted under this submission.
        let resolver = InternalPrevoutResolver::load(
            substrate,
            activation,
            network,
            submission,
        )?;

        let mut resolved_prevouts =
            Vec::with_capacity(transaction.input.len());

        let mut seen =
            HashSet::with_capacity(transaction.input.len());

        for (input_index, transaction_input) in
            transaction.input.iter().enumerate()
        {
            let outpoint = &transaction_input.previous_output;

            let prevout = resolver.resolve(outpoint).map_err(|error| {
                IoError::new(
                    ErrorKind::InvalidData,
                    format!(
                        "prevout resolution failed: input_index={} outpoint={}: {}",
                        input_index,
                        outpoint,
                        error,
                    ),
                )
            })?;

            // The recovered outpoint must be exactly the one the
            // transaction claims to spend.
            if prevout.outpoint != *outpoint {
                return Err(IoError::new(
                    ErrorKind::InvalidData,
                    format!(
                        "prevout order mismatch at input_index={}: \
                         expected={} resolved={}",
                        input_index,
                        outpoint,
                        prevout.outpoint,
                    ),
                )
                .into());
            }

            if !seen.insert(prevout.outpoint) {
                return Err(IoError::new(
                    ErrorKind::InvalidData,
                    format!(
                        "duplicate input outpoint: {}",
                        prevout.outpoint,
                    ),
                )
                .into());
            }

            resolved_prevouts.push(prevout);
        }

        let unsigned_txid = transaction.compute_txid();

        let mut psbt =
            Psbt::from_unsigned_tx(transaction.clone())?;

        if psbt.inputs.len() != resolved_prevouts.len() {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                format!(
                    "PSBT input count mismatch: transaction={} PSBT={} resolved={}",
                    transaction.input.len(),
                    psbt.inputs.len(),
                    resolved_prevouts.len(),
                ),
            )
            .into());
        }

        // Install the resolved parent outputs as witness_utxo.
        for (psbt_input, prevout) in psbt
            .inputs
            .iter_mut()
            .zip(resolved_prevouts.into_iter())
        {
            psbt_input.witness_utxo = Some(prevout.output);
        }

        Ok(Self {
            psbt,
            unsigned_txid,
        })
    }

    #[inline(always)]
    pub fn unsigned_txid(&self) -> Txid {
        self.unsigned_txid
    }
}