//! The explorer fetch: one of the wasm layer's user-initiated
//! network calls (DESIGN.md D-1-3). A click on the Create/Edit Transaction
//! page's fetch control asks the user-named endpoint for the raw
//! transactions that paid the builder's inputs: `GET {base}/tx/{txid}/hex`,
//! the reply read as text -- raw hex, never parsed as JSON. Nothing
//! else is sent: no key material, no amounts, no signatures; only the
//! transaction ids being spent, disclosed in the section's honesty
//! copy. Nothing is fetched in the background: one click fetches the
//! missing parents, every failure is named (D-2-6) and classified so
//! its line never quotes the request URL.

/// One fetched parent transaction: the requested txid and its raw hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedParent {
    pub txid: String,
    pub tx_hex: String,
}

/// One failed fetch: the txid and the classified cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchFailure {
    pub txid: String,
    pub cause: FailureCause,
}

/// Why one fetch failed, in the classes the user-facing lines name
/// (D-2-6): 404 is "not found by this explorer", a network or CORS
/// failure is "the endpoint could not be reached", other statuses
/// are named. The request URL never rides along: the txid names the
/// request, and the endpoint is the field the user typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureCause {
    /// The id is not 64 hexadecimal characters: no request was sent.
    BadTxidForm,
    RefusedDestination,
    /// HTTP 404: this explorer does not have the transaction.
    NotFound,
    /// A different HTTP status, answered by the endpoint.
    Http(u16),
    /// Fetch hides the distinction between network, CORS and redirect failures.
    Unreachable,
    /// The reply was text, but not a raw transaction in hex.
    NotHexReply,
    /// The reply's body could not be read as text.
    Unreadable,
}

impl FailureCause {
    /// The one user-facing line naming this cause (D-2-6): plain
    /// words, the HTTP status named, never the request URL, never a
    /// raw error dump. The line composes under an input's index
    /// ("Input 1: ...") or a failure's own name.
    pub fn line(&self) -> String {
        match self {
            Self::RefusedDestination => "No request was sent. Enter an HTTP or HTTPS explorer address without credentials, a query, or a fragment. The page cannot verify that URL parameters are free of secrets.".into(),
            Self::BadTxidForm => "Parent transaction not fetched: its transaction id is not 64 hexadecimal characters, so no request was sent".to_string(),
            Self::NotFound => {
                "Parent transaction not found by this explorer (HTTP 404)".to_string()
            }
            Self::Http(status) => {
                format!("Parent transaction not fetched: the explorer answered HTTP {status}")
            }
            Self::Unreachable => "Parent transaction not fetched: no usable response (network failure, cross-origin refusal or blocked redirect)".to_string(),
            Self::NotHexReply => "Parent transaction not fetched: the reply is not a raw transaction in hex; the endpoint may not be an explorer API".to_string(),
            Self::Unreadable => {
                "Parent transaction not fetched: the reply could not be read".to_string()
            }
        }
    }
}

/// The outcome of one fetch round: what came back and what did not.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExplorerFetch {
    pub fetched: Vec<FetchedParent>,
    pub failed: Vec<FetchFailure>,
}

/// Whether the string is a fetchable transaction id: exactly 64
/// hexadecimal characters (a txid's only legitimate form). The door
/// runs this before every request, so an id that cannot name a
/// transaction is refused without touching the network; the UI calls
/// the same check to name the offending row before the round starts
/// (one rule, one home).
pub fn txid_is_fetchable(txid: &str) -> bool {
    txid.len() == 64 && txid.chars().all(|c| c.is_ascii_hexdigit())
}

/// Fetches each txid's raw transaction hex from the user-named
/// explorer base, in order. A txid that is not 64 hexadecimal
/// characters is refused before any request; a reply that is not raw
/// hex is a failure, not door food: the fill door's parse refusal
/// would name "parent N" where the truth is the endpoint's reply. A
/// failure never stops the round: what succeeded fills, what failed
/// is named in the verdict.
pub async fn tx_prevout_fetch_parents_typed(base_url: &str, txids: &[String]) -> ExplorerFetch {
    let mut outcome = ExplorerFetch::default();
    let base = crate::network::parse_destination_url(base_url).map(|url| url.trim_end_matches('/'));
    for txid in txids {
        let txid = txid.trim();
        if !txid_is_fetchable(txid) {
            outcome.failed.push(FetchFailure {
                txid: txid.to_string(),
                cause: FailureCause::BadTxidForm,
            });
            continue;
        }
        let Ok(base) = base else {
            outcome.failed.push(FetchFailure {
                txid: txid.to_string(),
                cause: FailureCause::RefusedDestination,
            });
            continue;
        };
        let url = format!("{base}/tx/{txid}/hex");
        match fetch_text(&url).await {
            Ok(text) => {
                let text = text.trim().to_string();
                if text.is_empty() || !text.chars().all(|c| c.is_ascii_hexdigit()) {
                    outcome.failed.push(FetchFailure {
                        txid: txid.to_string(),
                        cause: FailureCause::NotHexReply,
                    });
                } else {
                    outcome.fetched.push(FetchedParent {
                        txid: txid.to_string(),
                        tx_hex: text,
                    });
                }
            }
            Err(cause) => outcome.failed.push(FetchFailure {
                txid: txid.to_string(),
                cause,
            }),
        }
    }
    outcome
}

/// One GET as text: the browser's fetch, awaited through its promise.
/// A failure classifies itself for the user-facing line (D-2-6); the
/// raw JsValue error is intentionally dropped -- its only content is
/// the browser's opaque dump, and the cause is the classification.
/// CORS is the endpoint's own concern and surfaces as Unreachable.
async fn fetch_text(url: &str) -> Result<String, FailureCause> {
    let window = web_sys::window().ok_or(FailureCause::Unreachable)?;
    let init = web_sys::RequestInit::new();
    init.set_redirect(web_sys::RequestRedirect::Error);
    let request = web_sys::Request::new_with_str_and_init(url, &init)
        .map_err(|_| FailureCause::Unreachable)?;
    let response_value = wasm_bindgen_futures::JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|_| FailureCause::Unreachable)?;
    let response: web_sys::Response = response_value.into();
    match response.status() {
        200 => (),
        404 => return Err(FailureCause::NotFound),
        status => return Err(FailureCause::Http(status)),
    }
    let text_promise = response.text().map_err(|_| FailureCause::Unreadable)?;
    let text_value = wasm_bindgen_futures::JsFuture::from(text_promise)
        .await
        .map_err(|_| FailureCause::Unreadable)?;
    text_value.as_string().ok_or(FailureCause::Unreadable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// A well-formed txid's shape: 64 hexadecimal characters, letters
    /// among them (a public fixture hash, no wallet key).
    const HEX_64: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /// The txid form decides fetchability: exactly 64 hexadecimal
    /// characters pass; short, long, empty, whitespace, and non-hex
    /// ids cannot name a transaction and are refused.
    #[rstest]
    #[case(HEX_64, true)]
    #[case(
        "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF",
        true
    )]
    #[case("", false)]
    #[case("zz", false)]
    #[case(
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeef",
        false
    )]
    #[case(
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0",
        false
    )]
    #[case(
        "00112233445566778899aabbccddeeff 0112233445566778899aabbccddeeff",
        false
    )]
    fn txid_form_decides_fetchability(#[case] txid: &str, #[case] fetchable: bool) {
        assert_eq!(txid_is_fetchable(txid), fetchable, "txid: {txid:?}");
    }

    #[test]
    fn a_query_is_refused_before_fetch() {
        let outcome = drive_to_completion(tx_prevout_fetch_parents_typed(
            "https://example.test/api?x=1",
            &[HEX_64.to_string()],
        ));
        assert_eq!(
            outcome.failed.first().unwrap().cause,
            FailureCause::RefusedDestination
        );
    }

    /// The door refuses a mistyped txid as a named failure WITHOUT a
    /// request: it lands in `failed` classified as a bad form, and
    /// nothing reaches `fetched`. (Only ill-formed ids run here, so
    /// the round never touches the browser's fetch.)
    #[test]
    fn a_mistyped_txid_is_refused_without_a_request() {
        let bad = ["zz".to_string(), format!("{HEX_64}0"), String::new()];
        let outcome =
            drive_to_completion(tx_prevout_fetch_parents_typed("https://example.test", &bad));
        assert!(outcome.fetched.is_empty());
        assert_eq!(outcome.failed.len(), bad.len());
        for (failure, txid) in outcome.failed.iter().zip(&bad) {
            assert_eq!(failure.txid, *txid);
            assert_eq!(failure.cause, FailureCause::BadTxidForm);
            let line = failure.cause.line();
            assert!(
                line.contains("not 64 hexadecimal characters"),
                "the line names the form problem: {line}"
            );
            assert!(line.contains("no request was sent"));
        }
    }

    /// The failure classes' user-facing lines (the round-11 finding):
    /// 404 reads as "not found by this explorer", a network or CORS
    /// failure as "could not be reached", other statuses are named --
    /// and no shape carries the request URL or repeats the txid.
    #[rstest]
    #[case(
        FailureCause::NotFound,
        "Parent transaction not found by this explorer (HTTP 404)"
    )]
    #[case(
        FailureCause::Http(503),
        "Parent transaction not fetched: the explorer answered HTTP 503"
    )]
    #[case(
        FailureCause::Unreachable,
        "Parent transaction not fetched: no usable response (network failure, cross-origin refusal or blocked redirect)"
    )]
    fn failure_lines_name_the_class_without_the_url(
        #[case] cause: FailureCause,
        #[case] expected: &str,
    ) {
        let line = cause.line();
        assert_eq!(line, expected);
        assert!(!line.contains("http://"), "line: {line}");
        assert!(!line.contains(HEX_64), "line: {line}");
    }

    /// A minimal block-on for the one async door test: the refused
    /// round never awaits a browser call, so a plain poll loop drives
    /// it to completion without a runtime.
    fn drive_to_completion<F: std::future::Future>(future: F) -> F::Output {
        use std::task::{Context, Poll, Waker};
        let mut future = std::pin::pin!(future);
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(output) => return output,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }
}
