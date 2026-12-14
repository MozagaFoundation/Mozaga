//! Writes the spend AIR's constraint export to `crates/mozaga-zk/formal/`
//! (see `mozaga_zk::soundness::export`).
//!
//! `cargo run -p mozaga-zk --release --features soundness --example export_constraints`

#![allow(clippy::expect_used)]

use std::path::Path;

use mozaga_zk::soundness::export;

fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(export::DIR);
    std::fs::create_dir_all(&dir).expect("create formal/");
    for (name, contents) in export::generate() {
        std::fs::write(dir.join(&name), &contents).expect("write export");
        println!("{name}: {} bytes", contents.len());
    }
}
