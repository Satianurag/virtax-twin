//! Cross-language Merkle vectors: expected roots were computed independently
//! with Python hashlib (`SHA-256(0x00 || leaf)` / `SHA-256(0x01 || l || r)`,
//! RFC 6962 split at the largest power of two below n), not with this crate.

use virtax_twin::crypto::sha256;
use virtax_twin::merkle::{inclusion_proof, merkle_root, verify_inclusion};

fn leaves(n: usize) -> Vec<[u8; 32]> {
    (0..n)
        .map(|i| sha256(format!("leaf-{i}").as_bytes()))
        .collect()
}

#[test]
fn roots_match_independent_python_vectors() {
    let expected = [
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "3f16c0c2cd28088814f15c300b46158e83203cde690169a74602ca926fa2a8bc",
        "d3b4dcb90fabca433a71833cdc3f15c8827a424cf3f138675bccd1fca5b5bc76",
        "17b728310cebcc8bacd012024a708aa1a537ee01a4ce8881d2a803ebb3156d05",
        "3c83971924586eff51ef0248eb89b444439bad1cf54802638da4b099b91a8f6f",
        "2547bc21863a7989f484cf2be15bf376a8a726f31381ebece03a8431603f5a5d",
    ];
    for (n, want) in expected.iter().enumerate() {
        let got = hex::encode(merkle_root(&leaves(n)));
        assert_eq!(&got, want, "root mismatch for n={n}");
    }
}

#[test]
fn inclusion_proofs_match_independent_root() {
    let l = leaves(5);
    let root = merkle_root(&l);
    assert_eq!(
        hex::encode(root),
        "2547bc21863a7989f484cf2be15bf376a8a726f31381ebece03a8431603f5a5d"
    );
    for i in 0..5 {
        let proof = inclusion_proof(&l, i).unwrap();
        assert!(verify_inclusion(&l[i], i, 5, &proof, &root));
    }
}
