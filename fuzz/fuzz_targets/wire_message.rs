//! Post-handshake peer messages: any frame a connected peer can send.
//! No panics; an accepted message has exactly one encoding.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mozaga_p2p::wire::Message;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = Message::decode(data) {
        let bytes = m.encode();
        assert_eq!(bytes, data, "accepted a non-canonical encoding");
        assert_eq!(Message::decode(&bytes).ok(), Some(m));
    }
});
