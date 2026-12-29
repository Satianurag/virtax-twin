//! SHA-256 and Ed25519 helpers with strict lowercase-hex encoding.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};

/// SHA-256 of a byte slice.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Lowercase hex SHA-256 of a byte slice.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

/// True when `s` is exactly `len` lowercase hex characters.
pub fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Decode 64 lowercase hex characters into 32 bytes.
pub fn hex_decode_32(s: &str) -> Result<[u8; 32], String> {
    if !is_lower_hex(s, 64) {
        return Err(format!("expected 64 lowercase hex characters, got {:?}", s));
    }
    let bytes = hex::decode(s).map_err(|e| e.to_string())?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Decode 128 lowercase hex characters into 64 bytes.
pub fn hex_decode_64(s: &str) -> Result<[u8; 64], String> {
    if !is_lower_hex(s, 128) {
        return Err(format!(
            "expected 128 lowercase hex characters, got {} chars",
            s.len()
        ));
    }
    let bytes = hex::decode(s).map_err(|e| e.to_string())?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Out-of-band key fingerprint: first 16 hex chars of
/// `SHA-256("virtax-twin:key:v1\n" || pubkey_bytes)`.
pub fn key_fingerprint(pubkey_bytes: &[u8; 32]) -> String {
    let mut data = Vec::with_capacity(19 + 32);
    data.extend_from_slice(b"virtax-twin:key:v1\n");
    data.extend_from_slice(pubkey_bytes);
    sha256_hex(&data)[..16].to_string()
}

/// Ed25519 signing key for one case ledger.
#[derive(Clone)]
pub struct KeyPair {
    signing: SigningKey,
}

impl KeyPair {
    /// Generate a fresh key from the operating system CSPRNG.
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        Self { signing }
    }

    /// Rebuild a key from its 64-char lowercase hex seed.
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, String> {
        let seed = hex_decode_32(seed_hex.trim())?;
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
        })
    }

    /// The 32-byte seed as 64 lowercase hex characters.
    pub fn seed_hex(&self) -> String {
        hex::encode(self.signing.to_bytes())
    }

    /// The 32-byte public key.
    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// The public key as 64 lowercase hex characters.
    pub fn public_hex(&self) -> String {
        hex::encode(self.public_bytes())
    }

    /// Fingerprint of the public key.
    pub fn fingerprint(&self) -> String {
        key_fingerprint(&self.public_bytes())
    }

    /// Ed25519-sign a message, returning the 64-byte signature.
    pub fn sign_message(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }

    /// Ed25519-sign a message, returning 128 lowercase hex characters.
    pub fn sign_hex(&self, message: &[u8]) -> String {
        hex::encode(self.sign_message(message))
    }
}

/// A pinned Ed25519 public key (out-of-band trust root for `twin verify`).
#[derive(Clone)]
pub struct PublicKey {
    verifying: VerifyingKey,
    hex: String,
    fingerprint: String,
}

impl PublicKey {
    /// Parse a 64-char lowercase hex public key. Rejects invalid points.
    pub fn from_hex(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        let bytes = hex_decode_32(trimmed)?;
        let verifying = VerifyingKey::from_bytes(&bytes)
            .map_err(|e| format!("invalid Ed25519 public key: {e}"))?;
        let hex = hex::encode(bytes);
        let fingerprint = key_fingerprint(&bytes);
        Ok(Self {
            verifying,
            hex,
            fingerprint,
        })
    }

    /// The public key as 64 lowercase hex characters.
    pub fn hex(&self) -> &str {
        &self.hex
    }

    /// The 16-hex-character key fingerprint.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Strict Ed25519 verification (rejects malleable / small-order cases).
    pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> bool {
        let sig = Signature::from_bytes(signature);
        self.verifying.verify_strict(message, &sig).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let key = KeyPair::generate();
        let pubkey = PublicKey::from_hex(&key.public_hex()).unwrap();
        let msg = b"virtax-twin test message";
        let sig = key.sign_message(msg);
        assert!(pubkey.verify(msg, &sig));
        assert!(!pubkey.verify(b"another message", &sig));
        let mut tampered = sig;
        tampered[0] ^= 0x01;
        assert!(!pubkey.verify(msg, &tampered));
    }

    #[test]
    fn seed_roundtrip_is_deterministic() {
        let key = KeyPair::generate();
        let seed = key.seed_hex();
        let again = KeyPair::from_seed_hex(&seed).unwrap();
        assert_eq!(key.public_hex(), again.public_hex());
        assert_eq!(key.fingerprint(), again.fingerprint());
        assert_eq!(key.fingerprint().len(), 16);
    }

    #[test]
    fn rejects_uppercase_and_short_hex() {
        let key = KeyPair::generate();
        let upper = key.public_hex().to_uppercase();
        assert!(PublicKey::from_hex(&upper).is_err());
        assert!(PublicKey::from_hex("abcd").is_err());
        assert!(hex_decode_64(&"0".repeat(127)).is_err());
    }

    #[test]
    fn rfc8032_test_vector_1() {
        // RFC 8032 §7.1 TEST 1: empty message.
        let seed =
            hex_decode_32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap();
        let key = KeyPair::from_seed_hex(&hex::encode(seed)).unwrap();
        assert_eq!(
            key.public_hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        assert_eq!(
            key.sign_hex(b""),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
    }
}
