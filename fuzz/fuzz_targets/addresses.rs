//! Addresses from peers, config files and forwarding headers.

#![no_main]

use std::net::IpAddr;

use libfuzzer_sys::fuzz_target;
use mozaga_p2p::PeerAddr;
use mozaga_primitives::Reader;
use mozaga_rpc::net::{Cidr, ForwardedHeader, client_ip, parse_ip_with_port};

fuzz_target!(|input: &[u8]| {
    let Some((&kind, data)) = input.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(data);
    match kind % 4 {
        0 => {
            let mut r = Reader::new(data);
            if let Ok(a) = PeerAddr::decode_from(&mut r) {
                let mut out = Vec::new();
                a.encode_into(&mut out);
                assert_eq!(out, data[..r.position()]);
                let _ = (a.group(), a.is_routable());
            }
        }
        1 => {
            if let Some(a) = PeerAddr::parse(&text) {
                assert_eq!(PeerAddr::parse(&a.to_string()), Some(a));
            }
        }
        2 => {
            if let Some(c) = Cidr::parse(&text) {
                let _ = c.contains(IpAddr::from([10, 0, 0, 1]));
            }
            let _ = parse_ip_with_port(&text);
        }
        _ => {
            let proxies = [Cidr::parse("10.0.0.0/8"), Cidr::parse("::1/128")];
            let proxies: Vec<Cidr> = proxies.into_iter().flatten().collect();
            let values: Vec<&str> = text.split('\n').collect();
            let remote = IpAddr::from([10, 1, 2, 3]);
            for header in [ForwardedHeader::XForwardedFor, ForwardedHeader::Forwarded] {
                let _ = client_ip(remote, header, &values, &proxies);
            }
        }
    }
});
