use crate::profile::ChainProfile;
use bitcoin::p2p::Magic;

/// Network identity parameters of a chain profile.
///
/// Typed so downstream validity layers can name exactly which bytes they used;
/// rule sets (consensus, policy) are separate types, not fields here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Params {
    /// Message-start bytes prefixing every P2P protocol message.
    pub network_magic: Magic,
    /// Base58 version byte prefixing legacy P2PKH address strings.
    pub p2pkh_address_version: u8,
    /// Base58 version byte prefixing legacy P2SH address strings.
    pub p2sh_address_version: u8,
    /// Base58 version byte prefixing WIF private-key strings.
    pub wif_version: u8,
    /// BIP 32 version for extended public keys (xpub/tpub).
    pub extended_public_key_version: [u8; 4],
    /// BIP 32 version for extended private keys (xprv/tprv).
    pub extended_private_key_version: [u8; 4],
    /// Bech32 human-readable part for SegWit address strings.
    pub bech32_hrp: &'static str,
    /// Default Bitcoin Core JSON-RPC port.
    pub default_rpc_port: u16,
}

impl ChainProfile {
    /// Network identity parameters for this profile.
    ///
    /// All values are fixed, source-cited constants:
    /// - Magic bytes and base58 versions: Bitcoin Core `src/chainparams.cpp`
    ///   (`pchMessageStart`, `base58Prefixes`), identical to the engine's
    ///   `p2p::Magic` constants and address/key encodings.
    /// - BIP 32 versions: the BIP 32 serialization table; bitcoin 0.32 encodes
    ///   mainnet 0x0488B21E / 0x0488ADE4 and one shared testnet set
    ///   0x043587CF / 0x04358394 for testnet3, testnet4, signet, regtest.
    /// - HRP: BIP 173 and BIP 350 ("bc" / "tb" / "bcrt"); Bitcoin Core uses
    ///   "tb" for testnet3, testnet4, and signet alike.
    /// - RPC ports: Bitcoin Core `src/chainparamsbase.cpp`.
    pub const fn params(self) -> Params {
        match self {
            ChainProfile::Mainnet => Params {
                network_magic: Magic::BITCOIN,
                p2pkh_address_version: 0x00,
                p2sh_address_version: 0x05,
                wif_version: 0x80,
                extended_public_key_version: [0x04, 0x88, 0xB2, 0x1E],
                extended_private_key_version: [0x04, 0x88, 0xAD, 0xE4],
                bech32_hrp: "bc",
                default_rpc_port: 8332,
            },
            ChainProfile::Testnet3 => Params {
                network_magic: Magic::TESTNET3,
                p2pkh_address_version: 0x6F,
                p2sh_address_version: 0xC4,
                wif_version: 0xEF,
                extended_public_key_version: [0x04, 0x35, 0x87, 0xCF],
                extended_private_key_version: [0x04, 0x35, 0x83, 0x94],
                bech32_hrp: "tb",
                default_rpc_port: 18332,
            },
            ChainProfile::Testnet4 => Params {
                network_magic: Magic::TESTNET4,
                p2pkh_address_version: 0x6F,
                p2sh_address_version: 0xC4,
                wif_version: 0xEF,
                extended_public_key_version: [0x04, 0x35, 0x87, 0xCF],
                extended_private_key_version: [0x04, 0x35, 0x83, 0x94],
                bech32_hrp: "tb",
                default_rpc_port: 48332,
            },
            ChainProfile::Signet => Params {
                network_magic: Magic::SIGNET,
                p2pkh_address_version: 0x6F,
                p2sh_address_version: 0xC4,
                wif_version: 0xEF,
                extended_public_key_version: [0x04, 0x35, 0x87, 0xCF],
                extended_private_key_version: [0x04, 0x35, 0x83, 0x94],
                bech32_hrp: "tb",
                default_rpc_port: 38332,
            },
            ChainProfile::Regtest => Params {
                network_magic: Magic::REGTEST,
                p2pkh_address_version: 0x6F,
                p2sh_address_version: 0xC4,
                wif_version: 0xEF,
                extended_public_key_version: [0x04, 0x35, 0x87, 0xCF],
                extended_private_key_version: [0x04, 0x35, 0x83, 0x94],
                bech32_hrp: "bcrt",
                default_rpc_port: 18443,
            },
        }
    }
}

#[cfg(test)]
mod tests;
