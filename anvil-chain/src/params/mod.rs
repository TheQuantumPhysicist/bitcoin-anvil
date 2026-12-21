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
    /// - XBT: the fork keeps Bitcoin mainnet's identity bytes unchanged
    ///   (paulscode/btcd-blake2b `chaincfg/params.go`: same magic, base58
    ///   versions, and HRP), and the reference node is Bitcoin Knots at tag
    ///   `v29.4.1.knots20260508`, a Bitcoin-chainparams build, so the same
    ///   mainnet port applies.
    ///
    /// The version bytes come from the profile's table (`versions` module),
    /// the single home of those constants; only magic, HRP, and port are
    /// spelled here.
    pub const fn params(self) -> Params {
        let versions = self.version_bytes();
        match self {
            ChainProfile::Mainnet => Params {
                network_magic: Magic::BITCOIN,
                p2pkh_address_version: versions.pub_key_hash,
                p2sh_address_version: versions.script_hash,
                wif_version: versions.wif,
                extended_public_key_version: versions.extended_public_key,
                extended_private_key_version: versions.extended_private_key,
                bech32_hrp: "bc",
                default_rpc_port: 8332,
            },
            ChainProfile::Testnet3 => Params {
                network_magic: Magic::TESTNET3,
                p2pkh_address_version: versions.pub_key_hash,
                p2sh_address_version: versions.script_hash,
                wif_version: versions.wif,
                extended_public_key_version: versions.extended_public_key,
                extended_private_key_version: versions.extended_private_key,
                bech32_hrp: "tb",
                default_rpc_port: 18332,
            },
            ChainProfile::Testnet4 => Params {
                network_magic: Magic::TESTNET4,
                p2pkh_address_version: versions.pub_key_hash,
                p2sh_address_version: versions.script_hash,
                wif_version: versions.wif,
                extended_public_key_version: versions.extended_public_key,
                extended_private_key_version: versions.extended_private_key,
                bech32_hrp: "tb",
                default_rpc_port: 48332,
            },
            ChainProfile::Signet => Params {
                network_magic: Magic::SIGNET,
                p2pkh_address_version: versions.pub_key_hash,
                p2sh_address_version: versions.script_hash,
                wif_version: versions.wif,
                extended_public_key_version: versions.extended_public_key,
                extended_private_key_version: versions.extended_private_key,
                bech32_hrp: "tb",
                default_rpc_port: 38332,
            },
            ChainProfile::Regtest => Params {
                network_magic: Magic::REGTEST,
                p2pkh_address_version: versions.pub_key_hash,
                p2sh_address_version: versions.script_hash,
                wif_version: versions.wif,
                extended_public_key_version: versions.extended_public_key,
                extended_private_key_version: versions.extended_private_key,
                bech32_hrp: "bcrt",
                default_rpc_port: 18443,
            },
            // The fork's chaincfg keeps BITCOIN's magic and HRP unchanged
            // (paulscode/btcd-blake2b `chaincfg/params.go`), so XBT is
            // wire-identical to the Mainnet arm above.
            ChainProfile::Xbt => Params {
                network_magic: Magic::BITCOIN,
                p2pkh_address_version: versions.pub_key_hash,
                p2sh_address_version: versions.script_hash,
                wif_version: versions.wif,
                extended_public_key_version: versions.extended_public_key,
                extended_private_key_version: versions.extended_private_key,
                bech32_hrp: "bc",
                default_rpc_port: 8332,
            },
        }
    }
}

#[cfg(test)]
mod tests;
