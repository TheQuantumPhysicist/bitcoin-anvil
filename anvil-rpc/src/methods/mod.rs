//! The typed method surface: the RPC calls the workbench needs, each with a
//! strict response struct.
//!
//! - Money fields bind through the exact decimal-token parser; Core's
//!   decimal numbers never become floats on this path.
//! - Result structs deliberately do NOT deny unknown fields: Core adds
//!   fields in minor releases, and a client that refuses tomorrow's field
//!   breaks the workbench for no safety gain. The strictness lives in the
//!   envelope (fixed shape) and in every consumed field's type.
//! - Free functions take `&Client`; the client carries no per-method state.

use crate::amount::{exact_btc_sats, exact_btc_sats_option};
use crate::client::Client;
use crate::error::{ParseError, RpcError};
use bitcoin::Txid;

/// Verbosity level for `getrawtransaction`: 1 = full JSON object.
const VERBOSE_JSON: u8 = 1;

/// Core's conservative estimate mode: it biases toward fee rates that do
/// not stall; a stalled spend is the failure mode this workbench avoids.
const ESTIMATE_MODE_CONSERVATIVE: &str = "CONSERVATIVE";

/// `getblockchaininfo`: the node's chain identity and tip facts.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct BlockchainInfo {
    /// The node's chain name ("main", "test", "testnet4", "signet",
    /// "regtest"); the profile-vs-node sanity anchor.
    pub chain: String,
    /// The tip height.
    pub blocks: u64,
    /// The header-chain height.
    pub headers: u64,
    /// The tip block hash, hex.
    pub bestblockhash: String,
    /// Whether the node is still in initial block download.
    #[serde(rename = "initialblockdownload")]
    pub initial_block_download: bool,
}

/// `getrawtransaction` with verbosity 1: the raw hex plus confirmation
/// facts. The vin/vout members are deliberately NOT bound: their amount
/// fields are decimal BTC numbers, and money enters typed structs only
/// through the exact token path; the raw hex is the exact source for any
/// local decode.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct RawTransactionVerbose {
    /// The transaction id, parsed as a typed txid (hex, display order).
    pub txid: Txid,
    /// The raw transaction hex, byte-faithful.
    pub hex: String,
    /// Confirmations; absent for an unconfirmed (mempool) transaction.
    pub confirmations: Option<u64>,
    /// The block hash; absent for an unconfirmed transaction.
    pub blockhash: Option<Txid>,
}

/// The scriptPubKey member of a `gettxout` reply.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct ScriptPubKeyInfo {
    /// The script bytes, hex.
    pub hex: String,
}

/// `gettxout`: one unspent output's facts. A `None` from the method means
/// the node answered null: the outpoint is spent or unknown to the node.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct TxOutInfo {
    /// The output value in integer satoshis, parsed exactly from the
    /// node's decimal token.
    #[serde(rename = "value", deserialize_with = "exact_btc_sats")]
    pub value_sats: u64,
    /// Confirmations (0 for a mempool UTXO).
    pub confirmations: u64,
    /// The output's script.
    #[serde(rename = "scriptPubKey")]
    pub script_pubkey: ScriptPubKeyInfo,
}

/// The fees member of a `getmempoolentry` reply.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct MempoolFees {
    /// The entry's base fee in integer satoshis, parsed exactly.
    #[serde(rename = "base", deserialize_with = "exact_btc_sats")]
    pub base_sats: u64,
}

/// BIP 125 replaceability of a mempool entry. Core prints `true`, `false`,
/// or the string "unknown" (the entry's signaling is indeterminate). The
/// Deserialize impl is manual: the shape is a bool-or-string union, not a
/// plain derive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replaceable {
    /// The entry signals replaceability.
    Replaceable,
    /// The entry is final (not replaceable).
    Final,
    /// The node cannot determine replaceability.
    Unknown,
}

impl<'de> serde::Deserialize<'de> for Replaceable {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
        D::Error: serde::de::Error,
    {
        struct ReplaceableVisitor;
        impl serde::de::Visitor<'_> for ReplaceableVisitor {
            type Value = Replaceable;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("true, false, or \"unknown\"")
            }

            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(match v {
                    true => Replaceable::Replaceable,
                    false => Replaceable::Final,
                })
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match v {
                    "unknown" => Ok(Replaceable::Unknown),
                    other => Err(serde::de::Error::unknown_variant(
                        other,
                        &["true", "false", "unknown"],
                    )),
                }
            }
        }
        deserializer.deserialize_any(ReplaceableVisitor)
    }
}

/// `getmempoolentry`: one mempool transaction's workbench facts.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct MempoolEntry {
    /// Virtual size in vbytes.
    pub vsize: u64,
    /// Fee facts, parsed exactly.
    pub fees: MempoolFees,
    /// BIP 125 replaceability, when the node reports it. Core 32 removed
    /// `bip125-replaceable` from `getmempoolentry` replies (the pinned
    /// Core 32.1.0 regtest artifacts carry the reply without the field);
    /// older nodes still send it. Absence is analyzed, never guessed:
    /// this product's RBF signaling comes from the transaction's own
    /// sequence values (the decoded input's `rbf` flag), and the entry's
    /// bool has no consumer downstream.
    #[serde(rename = "bip125-replaceable")]
    pub bip125_replaceable: Option<Replaceable>,
}

/// The fee-rate view of one `estimatesmartfee` reply, decided once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeeView {
    /// The node supplied a feerate.
    Rate {
        /// The feerate in integer satoshis per kilovbyte, parsed exactly.
        sat_per_kvbyte: u64,
        /// The horizon the estimate targets.
        blocks: u64,
    },
    /// The node said it has insufficient data (its error list is quoted).
    Insufficient {
        /// The horizon the estimate targeted.
        blocks: u64,
        /// The node's errors, verbatim.
        errors: Vec<String>,
    },
    /// The node sent neither feerate nor errors: a shape Core never
    /// prints; surfaced, never guessed.
    Shapeless {
        /// The horizon the estimate targeted.
        blocks: u64,
    },
}

/// `estimatesmartfee`: the fee estimate for a confirmation target.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct SmartFeeEstimate {
    /// The feerate in satoshis per kilovbyte, parsed exactly; absent when
    /// the node reports insufficient data.
    #[serde(
        rename = "feerate",
        default,
        deserialize_with = "exact_btc_sats_option"
    )]
    pub feerate_sat_per_kvbyte: Option<u64>,
    /// The horizon the estimate targets.
    pub blocks: u64,
    /// The node's insufficiency errors, when it has no data.
    #[serde(default)]
    pub errors: Vec<String>,
}

impl SmartFeeEstimate {
    /// Decides the fee view once; callers match exhaustively.
    pub fn view(self) -> FeeView {
        match (self.feerate_sat_per_kvbyte, self.errors.is_empty()) {
            (Some(sat_per_kvbyte), _) => FeeView::Rate {
                sat_per_kvbyte,
                blocks: self.blocks,
            },
            (None, true) => FeeView::Shapeless {
                blocks: self.blocks,
            },
            (None, false) => FeeView::Insufficient {
                blocks: self.blocks,
                errors: self.errors,
            },
        }
    }
}

/// A required result: a null-with-success answer is a shape violation for
/// every method that promises a value.
fn require_value<T>(value: Option<T>) -> Result<T, RpcError> {
    Ok(value.ok_or(ParseError::UnexpectedNullResult)?)
}

/// `getblockchaininfo`.
pub fn get_blockchain_info(client: &Client) -> Result<BlockchainInfo, RpcError> {
    require_value(client.call("getblockchaininfo", [(); 0])?)
}

/// `getrawtransaction` with verbosity 1.
pub fn get_raw_transaction_verbose(
    client: &Client,
    txid: &str,
) -> Result<RawTransactionVerbose, RpcError> {
    require_value(client.call("getrawtransaction", (txid, VERBOSE_JSON))?)
}

/// `gettxout` for one outpoint, mempool included: a mempool UTXO is a real
/// UTXO for spending purposes. `None` = spent or unknown to the node.
pub fn get_tx_out(client: &Client, txid: &str, vout: u32) -> Result<Option<TxOutInfo>, RpcError> {
    client.call("gettxout", (txid, vout, true))
}

/// `getmempoolentry` for one transaction id.
pub fn get_mempool_entry(client: &Client, txid: &str) -> Result<MempoolEntry, RpcError> {
    require_value(client.call("getmempoolentry", (txid,))?)
}

/// `estimatesmartfee` for one confirmation target.
pub fn estimate_smart_fee(client: &Client, conf_target: u32) -> Result<SmartFeeEstimate, RpcError> {
    require_value(client.call(
        "estimatesmartfee",
        (conf_target, ESTIMATE_MODE_CONSERVATIVE),
    )?)
}

/// `sendrawtransaction`: the ONE broadcasting path in the whole product,
/// reachable only from the `--yes`-gated CLI command. Core's reply is the
/// accepted transaction's txid as a JSON string. Parsing it as a `Txid`
/// validates exactly the txid shape: 64 hex characters, which is the
/// complete definition of a txid (a 256-bit hash printed in hex); nothing
/// more can be checked at parse time, and whether the echoed id matches
/// the locally computed one is the caller's semantic decision, not a
/// shape one. A null success result is refused: the method promises a
/// value.
pub fn send_raw_transaction(client: &Client, raw_tx_hex: &str) -> Result<Txid, RpcError> {
    require_value(client.call::<_, Txid>("sendrawtransaction", (raw_tx_hex,))?)
}

#[cfg(test)]
mod tests;
