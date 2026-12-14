//! Consensus encodings. These are hashed into ids and roots, so an accepted
//! value must re-encode to the exact input, or one tx or block gets two ids.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mozaga_primitives::{
    Block, Coinbase, CompactBlock, Header, InvalidBlockEvidence, Reader, Transaction,
};

fn coinbase(bytes: &[u8]) -> Option<Coinbase> {
    let mut r = Reader::new(bytes);
    let c = Coinbase::decode_from(&mut r).ok()?;
    r.finish().ok()?;
    Some(c)
}

fn canonical(kind: &str, encoded: Option<Vec<u8>>, data: &[u8]) {
    if let Some(e) = encoded {
        assert_eq!(e, data, "{kind} accepted a non-canonical encoding");
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((&kind, data)) = input.split_first() else {
        return;
    };
    match kind % 6 {
        0 => {
            let tx = Transaction::decode(data).ok();
            if let Some(t) = &tx {
                let _ = t.check_shape();
                let _ = (t.txid(), t.weight(), t.statement(1));
            }
            canonical("transaction", tx.map(|t| t.encode()), data);
        }
        1 => {
            let block = Block::decode(data).ok();
            if let Some(b) = &block {
                let _ = b.coinbase.check_shape();
                b.txs.iter().for_each(|t| {
                    let _ = t.check_shape();
                });
            }
            canonical("block", block.map(|b| b.encode()), data);
        }
        2 => canonical(
            "header",
            Header::decode(data).ok().map(|h| h.encode()),
            data,
        ),
        3 => canonical(
            "compact block",
            CompactBlock::decode(data).ok().map(|c| c.encode()),
            data,
        ),
        4 => canonical(
            "evidence",
            InvalidBlockEvidence::decode(data).ok().map(|e| e.encode()),
            data,
        ),
        _ => {
            let c = coinbase(data);
            if let Some(c) = &c {
                let _ = (c.check_shape(), c.txid());
            }
            canonical("coinbase", c.map(|c| c.encode()), data);
        }
    }
});
