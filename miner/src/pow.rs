//! Prepared SHA-256d for the unchanged 124-byte consensus header.
//! The first 64 bytes never contain the nonce; their compression is reused.
use sha2::block_api::compress256;

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[derive(Clone)]
pub struct PreparedHeader {
    prefix: [u32; 8],
    tail: [[u8; 64]; 2],
    second: [u8; 64],
}

impl PreparedHeader {
    pub fn new(header: &[u8; 124]) -> Self {
        let mut prefix = IV;
        let first: [u8; 64] = header[..64].try_into().expect("fixed header prefix");
        compress256(&mut prefix, &[first]);
        let mut tail = [[0; 64]; 2];
        tail[0][..60].copy_from_slice(&header[64..]);
        tail[0][60] = 0x80;
        tail[1][56..].copy_from_slice(&(124_u64 * 8).to_be_bytes());
        let mut second = [0; 64];
        second[32] = 0x80;
        second[56..].copy_from_slice(&256_u64.to_be_bytes());
        Self {
            prefix,
            tail,
            second,
        }
    }

    pub fn hash(&mut self, nonce: u64) -> [u8; 32] {
        self.tail[0][52..60].copy_from_slice(&nonce.to_le_bytes());
        let mut state = self.prefix;
        compress256(&mut state, &self.tail);
        for (i, word) in state.iter().enumerate() {
            self.second[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        state = IV;
        compress256(&mut state, &[self.second]);
        let mut result = [0; 32];
        for (i, word) in state.iter().enumerate() {
            result[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        result
    }
}

/// Each process chooses a different index under the SAME count. Different
/// thread counts across processes are safe: every nonce retains its process
/// residue modulo count. No central coordinator is needed.
pub fn nonce_lane(process: u64, count: u64, worker: u64, workers: u64) -> Option<(u64, u64)> {
    if count == 0 || process >= count || workers == 0 || worker >= workers {
        return None;
    }
    Some((
        count.checked_mul(worker)?.checked_add(process)?,
        count.checked_mul(workers)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prepared_matches_canonical_at_nonce_boundaries_and_varied_headers() {
        for seed in 0..32_u8 {
            let mut header = std::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(seed));
            let mut prepared = PreparedHeader::new(&header);
            for nonce in [0, 1, 255, 256, u32::MAX as u64, 1_u64 << 63, u64::MAX] {
                header[116..].copy_from_slice(&nonce.to_le_bytes());
                assert_eq!(prepared.hash(nonce), crate::protocol::sha256d(&header));
            }
        }
    }
    #[test]
    fn independent_processes_with_different_workers_do_not_overlap() {
        let mut all = std::collections::BTreeSet::new();
        for (process, workers) in [2, 5, 3].into_iter().enumerate() {
            for worker in 0..workers {
                let (start, step) = nonce_lane(process as u64, 3, worker, workers).unwrap();
                for n in 0..100 {
                    assert!(all.insert(start + n * step));
                }
            }
        }
        assert!(nonce_lane(3, 3, 0, 1).is_none());
        assert!(nonce_lane(0, u64::MAX, 1, 2).is_none());
    }
    #[test]
    #[ignore = "explicit one-thread host benchmark; run release with --ignored --nocapture"]
    fn benchmark_prepared_against_baseline() {
        use std::{hint::black_box, time::Instant};
        let mut header = [37_u8; 124];
        let mut prepared = PreparedHeader::new(&header);
        const N: u64 = 500_000;
        // Alternation reduces bias from the concurrently running production miner.
        for trial in 0..6 {
            for fast in if trial % 2 == 0 {
                [false, true]
            } else {
                [true, false]
            } {
                let start = Instant::now();
                for nonce in 0..N {
                    let hash = if fast {
                        prepared.hash(black_box(nonce))
                    } else {
                        header[116..].copy_from_slice(&black_box(nonce).to_le_bytes());
                        crate::protocol::sha256d(black_box(&header))
                    };
                    black_box(hash);
                }
                let seconds = start.elapsed().as_secs_f64();
                eprintln!(
                    "aegis_bench trial={trial} prepared={fast} hashes={N} seconds={seconds:.6} hps={:.0}",
                    N as f64 / seconds
                );
            }
        }
    }
}
