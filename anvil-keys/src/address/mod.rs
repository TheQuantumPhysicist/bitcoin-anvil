//! Address decode and encode across all five chain profiles.
//!
//! - Decode always takes the profile explicitly; an address string never
//!   selects its own network (spec section 20: incorrect address networks).
//! - A base58 address valid on one testnet-family profile is valid on all of
//!   them (they share version bytes and HRP); wrong-network errors name both
//!   sides by enumerating engine validity per profile.

use anvil_chain::ChainProfile;
use bitcoin::address::{Address, AddressData};
use bitcoin::hashes::Hash;
use bitcoin::{Network, PubkeyHash, Script, ScriptHash, WitnessProgram, WitnessVersion};
use core::str::FromStr;
use serde::Serialize;
use strum::IntoEnumIterator;

/// The address type a payload encumbers.
///
/// Serialize-only output type: produced by validated decode, never parsed
/// back from input, so no `Deserialize` (a raw instance could violate the
/// decode invariants and panic on `to_address`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::Display, Serialize)]
pub enum AddressKind {
    /// Pay to public key hash (legacy base58).
    P2pkh,
    /// Pay to script hash (legacy base58).
    P2sh,
    /// Pay to witness public key hash (bech32 v0, 20-byte program).
    P2wpkh,
    /// Pay to witness script hash (bech32 v0, 32-byte program).
    P2wsh,
    /// Pay to taproot output key (bech32m v1, 32-byte program).
    P2tr,
    /// Witness version 1+ with a program length that is not taproot's 32
    /// bytes; named explicitly instead of silently accepted (spec section 20:
    /// unknown script types).
    UnknownWitness,
}

/// The payload an address encumbers, in raw byte form so it serializes
/// without engine hash types.
///
/// Serialize-only output type, same reasoning as [`AddressKind`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum AddressPayload {
    /// Hash160 of a public key (P2PKH).
    PubkeyHash(
        /// Raw 20-byte hash160.
        [u8; 20],
    ),
    /// Hash160 of a script (P2SH).
    ScriptHash(
        /// Raw 20-byte hash160.
        [u8; 20],
    ),
    /// SegWit witness program.
    Witness {
        /// Witness version 0..=16 (BIP 141 program lengths apply).
        version: u8,
        /// Witness program bytes, 2..=40 long.
        program: Vec<u8>,
    },
}

/// A decoded address: which profile it was validated against, what it pays
/// to, and the exact input string.
///
/// Serialize-only output type, same reasoning as [`AddressKind`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecodedAddress {
    /// The profile the address was validated against (explicit, never guessed).
    #[serde(serialize_with = "serialize_profile")]
    pub profile: ChainProfile,
    /// What the address pays to.
    pub payload: AddressPayload,
    /// The verbatim input string.
    pub original: String,
}

impl DecodedAddress {
    /// The address type this payload encumbers.
    #[must_use]
    pub fn address_kind(&self) -> AddressKind {
        match &self.payload {
            AddressPayload::PubkeyHash(_) => AddressKind::P2pkh,
            AddressPayload::ScriptHash(_) => AddressKind::P2sh,
            AddressPayload::Witness { version, program } => match (version, program.len()) {
                // Engine parsing pins v0 programs to 20/32 bytes, so these
                // arms are exhaustive for v0.
                (0, 20) => AddressKind::P2wpkh,
                (0, 32) => AddressKind::P2wsh,
                (1, 32) => AddressKind::P2tr,
                // Absorbs future witness versions (2..=16) and v1 programs
                // whose length is not 32; surfaced explicitly as
                // UnknownWitness, never silently accepted.
                _ => AddressKind::UnknownWitness,
            },
        }
    }

    /// Witness version, or `None` for legacy base58 payloads.
    #[must_use]
    pub fn witness_version(&self) -> Option<u8> {
        match &self.payload {
            AddressPayload::Witness {
                version,
                program: _,
            } => Some(*version),
            AddressPayload::PubkeyHash(_) | AddressPayload::ScriptHash(_) => None,
        }
    }

    /// Witness program bytes, or `None` for legacy base58 payloads.
    #[must_use]
    pub fn witness_program(&self) -> Option<&[u8]> {
        match &self.payload {
            AddressPayload::Witness {
                version: _,
                program,
            } => Some(program),
            AddressPayload::PubkeyHash(_) | AddressPayload::ScriptHash(_) => None,
        }
    }

    /// Rebuilds the engine address; valid because decode checked the profile.
    #[must_use]
    pub fn to_address(&self) -> Address {
        match &self.payload {
            AddressPayload::PubkeyHash(hash) => Address::p2pkh(
                PubkeyHash::from_byte_array(*hash),
                Network::from(self.profile),
            ),
            AddressPayload::ScriptHash(hash) => Address::p2sh_from_hash(
                ScriptHash::from_byte_array(*hash),
                Network::from(self.profile),
            ),
            AddressPayload::Witness { version, program } => {
                // WitnessProgram::new only rejects lengths BIP 141 forbids;
                // decode already round-tripped this program through the engine.
                let witness = WitnessProgram::new(
                    WitnessVersion::try_from(*version).expect("witness version 0..=16 from decode"),
                    program,
                )
                .expect("witness program length in BIP 141 range from decode");
                Address::from_witness_program(witness, Network::from(self.profile))
            }
        }
    }
}

/// Errors from address decode and encode.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    /// The string is not an address at all (bad checksum, characters, or shape).
    #[error("invalid address string {input:?}: {source}")]
    Parse {
        /// The rejected input, verbatim.
        input: String,
        /// Engine parse failure naming the defect class.
        source: bitcoin::address::ParseError,
    },
    /// The address is real but belongs to a different profile; the error
    /// names both sides (spec section 20).
    #[error("address is not valid on {expected}: only valid on {}", valid_for_names(.valid_for))]
    WrongNetwork {
        /// The profile the caller asked about.
        expected: ChainProfile,
        /// Every profile the address IS valid on (never empty after a
        /// successful engine parse).
        valid_for: Vec<ChainProfile>,
    },
    /// Redeem script exceeds the 520-byte P2SH limit.
    #[error("redeem script exceeds the 520-byte P2SH limit")]
    OversizedScript,
    /// The engine reports an address payload kind this crate does not know
    /// (absorbs future `AddressData` variants from engine upgrades); surfaced
    /// instead of silently accepted.
    #[error(
        "address carries an unrecognized payload kind; the bitcoin engine is newer than this crate"
    )]
    UnknownAddressPayload,
}

/// Formats a profile list for the wrong-network message.
fn valid_for_names(profiles: &[ChainProfile]) -> impl core::fmt::Display + '_ {
    struct Names<'a>(&'a [ChainProfile]);
    impl core::fmt::Display for Names<'_> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            for (i, profile) in self.0.iter().enumerate() {
                if i > 0 {
                    f.write_str(", ")?;
                }
                write!(f, "{profile}")?;
            }
            Ok(())
        }
    }
    Names(profiles)
}

/// Decodes and validates an address string against an explicit profile.
pub fn decode_address(s: &str, profile: ChainProfile) -> Result<DecodedAddress, AddressError> {
    let unchecked = Address::from_str(s).map_err(|source| AddressError::Parse {
        input: s.to_owned(),
        source,
    })?;
    let network = Network::from(profile);
    if !unchecked.is_valid_for_network(network) {
        // Enumerate instead of guessing: report every profile the address
        // would have been valid on.
        let valid_for: Vec<ChainProfile> = ChainProfile::iter()
            .filter(|p| unchecked.is_valid_for_network(Network::from(*p)))
            .collect();
        return Err(AddressError::WrongNetwork {
            expected: profile,
            valid_for,
        });
    }
    let address = unchecked.assume_checked();
    let payload = match address.to_address_data() {
        AddressData::P2pkh { pubkey_hash } => {
            AddressPayload::PubkeyHash(pubkey_hash.to_byte_array())
        }
        AddressData::P2sh { script_hash } => {
            AddressPayload::ScriptHash(script_hash.to_byte_array())
        }
        AddressData::Segwit { witness_program } => AddressPayload::Witness {
            version: witness_program.version().to_num(),
            program: witness_program.program().as_bytes().to_vec(),
        },
        // `AddressData` is a foreign #[non_exhaustive] enum; the arm absorbs
        // payload kinds bitcoin may add and is re-reviewed on engine upgrades.
        _ => return Err(AddressError::UnknownAddressPayload),
    };
    Ok(DecodedAddress {
        profile,
        payload,
        original: s.to_owned(),
    })
}

/// Encodes a P2PKH address from a raw pubkey hash.
#[must_use]
pub fn p2pkh_from_pubkey_hash(hash: [u8; 20], profile: ChainProfile) -> Address {
    Address::p2pkh(PubkeyHash::from_byte_array(hash), Network::from(profile))
}

/// Encodes a P2SH address from a raw script hash.
#[must_use]
pub fn p2sh_from_script_hash(hash: [u8; 20], profile: ChainProfile) -> Address {
    Address::p2sh_from_hash(ScriptHash::from_byte_array(hash), Network::from(profile))
}

/// Encodes a P2SH address from a redeem script.
pub fn p2sh_from_script(script: &Script, profile: ChainProfile) -> Result<Address, AddressError> {
    Address::p2sh(script, Network::from(profile)).map_err(|_| AddressError::OversizedScript)
}

/// Encodes a P2WSH address from a witness script.
#[must_use]
pub fn p2wsh_from_script(script: &Script, profile: ChainProfile) -> Address {
    Address::p2wsh(script, Network::from(profile))
}

/// Serializes the profile as its canonical variant name.
fn serialize_profile<S: serde::Serializer>(
    profile: &ChainProfile,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(<&'static str>::from(profile))
}

#[cfg(test)]
mod tests;
