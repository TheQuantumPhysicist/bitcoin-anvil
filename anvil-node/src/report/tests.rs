//! Report display tests: services decoding and terminal-safe rendering of
//! peer-controlled strings.

use crate::report::PeerInfo;

fn peer_with(services: u64, user_agent: &str) -> PeerInfo {
    PeerInfo {
        protocol_version: 70016,
        services,
        user_agent: user_agent.to_owned(),
        start_height: 0,
        relay: false,
    }
}

/// Named services decode in Core's bit order; unknown bits survive as hex.
#[test]
fn services_decode_to_named_flags() {
    assert_eq!(peer_with(0, "/x/").services_named(), "NONE");
    assert_eq!(peer_with(1, "/x/").services_named(), "NETWORK");
    assert_eq!(peer_with(1 | 8, "/x/").services_named(), "NETWORK|WITNESS");
    assert_eq!(
        peer_with(1 | 8 | 1024, "/x/").services_named(),
        "NETWORK|WITNESS|NETWORK_LIMITED"
    );
    assert_eq!(
        // 1<<11 (P2P_V2) plus an unknown high bit.
        peer_with(2048 | (1 << 63), "/x/").services_named(),
        "P2P_V2|UNKNOWN-0x8000000000000000"
    );
}

/// Control characters from a hostile peer are escaped, not rendered.
#[test]
fn user_agent_display_escapes_control_characters() {
    let hostile = peer_with(0, "/evil:\u{1b}[31mred\u{1b}[0m/");
    let display = hostile.user_agent_display();
    assert!(
        !display.contains('\u{1b}'),
        "escape character must not survive: {display}"
    );
    assert!(display.contains("\\u{1b}"));
    // A benign agent passes through unchanged.
    assert_eq!(
        peer_with(0, "/Satoshi:27.99.0/").user_agent_display(),
        "/Satoshi:27.99.0/"
    );
}
