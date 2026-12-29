//! RFC 6962-style Merkle tree over ledger entry hashes ("Twin Merkle v1").
//!
//! - leaf hash  = SHA-256(0x00 || entry_hash_bytes)
//! - node hash  = SHA-256(0x01 || left || right)
//! - empty tree = SHA-256("")
//! - MTH(D[n])  = H(0x01 || MTH(D[0:k]) || MTH(D[k:n])), k = largest power of two < n
//!
//! Inclusion proofs follow RFC 6962 `PATH(m, D[n])` and are verified with the
//! RFC 6962 audit-path algorithm.

use crate::crypto::sha256;

/// Leaf hash of a 32-byte entry hash.
pub fn leaf_hash(entry_hash: &[u8; 32]) -> [u8; 32] {
    let mut data = [0u8; 33];
    data[0] = 0x00;
    data[1..].copy_from_slice(entry_hash);
    sha256(&data)
}

/// Internal node hash.
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut data = [0u8; 65];
    data[0] = 0x01;
    data[1..33].copy_from_slice(left);
    data[33..].copy_from_slice(right);
    sha256(&data)
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n > 1);
    let mut k = 1;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

/// Merkle tree hash over entry hashes.
pub fn merkle_root(entry_hashes: &[[u8; 32]]) -> [u8; 32] {
    match entry_hashes.len() {
        0 => sha256(b""),
        1 => leaf_hash(&entry_hashes[0]),
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = merkle_root(&entry_hashes[..k]);
            let right = merkle_root(&entry_hashes[k..]);
            node_hash(&left, &right)
        }
    }
}

/// Inclusion proof (bottom-up audit path) for the leaf at `index`.
pub fn inclusion_proof(entry_hashes: &[[u8; 32]], index: usize) -> Result<Vec<[u8; 32]>, String> {
    let n = entry_hashes.len();
    if n == 0 {
        return Err("empty tree has no inclusion proof".to_string());
    }
    if index >= n {
        return Err(format!("index {index} is outside tree of size {n}"));
    }
    Ok(path(index, entry_hashes))
}

fn path(m: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if n == 1 {
        return Vec::new();
    }
    let k = largest_power_of_two_less_than(n);
    let mut proof = if m < k {
        path(m, &leaves[..k])
    } else {
        path(m - k, &leaves[k..])
    };
    if m < k {
        proof.push(merkle_root(&leaves[k..]));
    } else {
        proof.push(merkle_root(&leaves[..k]));
    }
    proof
}

/// Verify an inclusion proof (RFC 6962 audit-path algorithm).
pub fn verify_inclusion(
    entry_hash: &[u8; 32],
    index: usize,
    tree_size: usize,
    proof: &[[u8; 32]],
    root: &[u8; 32],
) -> bool {
    if tree_size == 0 || index >= tree_size {
        return false;
    }
    let mut fn_ = index;
    let mut sn = tree_size - 1;
    let mut r = leaf_hash(entry_hash);
    for p in proof {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && r == *root
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sha256_hex;

    fn leaves(n: usize) -> Vec<[u8; 32]> {
        (0..n)
            .map(|i| sha256(format!("leaf-{i}").as_bytes()))
            .collect()
    }

    #[test]
    fn empty_and_single() {
        assert_eq!(hex::encode(merkle_root(&[])), sha256_hex(b""));
        let one = leaves(1);
        assert_eq!(merkle_root(&one), leaf_hash(&one[0]));
        let mut expected_input = vec![0x00u8];
        expected_input.extend_from_slice(&one[0]);
        assert_eq!(hex::encode(merkle_root(&one)), sha256_hex(&expected_input));
    }

    #[test]
    fn two_leaves_is_node_of_leaf_hashes() {
        let l = leaves(2);
        let expected = node_hash(&leaf_hash(&l[0]), &leaf_hash(&l[1]));
        assert_eq!(merkle_root(&l), expected);
    }

    #[test]
    fn three_leaves_splits_2_1() {
        let l = leaves(3);
        let left = node_hash(&leaf_hash(&l[0]), &leaf_hash(&l[1]));
        let right = leaf_hash(&l[2]);
        assert_eq!(merkle_root(&l), node_hash(&left, &right));
    }

    #[test]
    fn inclusion_proofs_verify_for_all_small_trees() {
        for n in 1..=9usize {
            let l = leaves(n);
            let root = merkle_root(&l);
            for i in 0..n {
                let proof = inclusion_proof(&l, i).unwrap();
                assert!(
                    verify_inclusion(&l[i], i, n, &proof, &root),
                    "proof failed for n={n} i={i}"
                );
                // Wrong index must fail.
                assert!(!verify_inclusion(&l[i], (i + 1) % n, n, &proof, &root) || n == 1);
                // Tampered leaf must fail.
                let mut bad = l[i];
                bad[0] ^= 0xff;
                assert!(!verify_inclusion(&bad, i, n, &proof, &root));
            }
            assert!(inclusion_proof(&l, n).is_err());
        }
    }

    #[test]
    fn tampered_proof_node_fails() {
        let l = leaves(5);
        let root = merkle_root(&l);
        let mut proof = inclusion_proof(&l, 2).unwrap();
        proof[0][0] ^= 0x01;
        assert!(!verify_inclusion(&l[2], 2, 5, &proof, &root));
    }
}
