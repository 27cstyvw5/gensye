use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn push_len(buf: &mut Vec<u8>, n: usize) {
    buf.extend_from_slice(&u32::try_from(n).unwrap().to_le_bytes());
}
fn digest(buf: &[u8]) -> String {
    Sha256::digest(buf)
        .iter()
        .map(|v| format!("{v:02x}"))
        .collect()
}

pub fn utxo_commitment(
    view: &BTreeMap<gensye_chain::OutPoint, (u64, Vec<u8>, bool, u64)>,
) -> String {
    let mut b = b"GENSYE-R2-UTXO-V1\0".to_vec();
    push_len(&mut b, view.len());
    for (o, (v, recipient, coinbase, height)) in view {
        b.extend_from_slice(o.txid.as_bytes());
        b.extend_from_slice(&o.output_index.to_le_bytes());
        b.extend_from_slice(&v.to_le_bytes());
        push_len(&mut b, recipient.len());
        b.extend_from_slice(recipient);
        b.push(u8::from(*coinbase));
        b.extend_from_slice(&height.to_le_bytes());
    }
    digest(&b)
}
