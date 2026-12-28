//! Small internal helpers for randomness, hex and secret comparison.

use std::fs::File;
use std::io::Read as _;

use sha2::{Digest as _, Sha256};

/// Read cryptographically secure random bytes from the operating system.
pub fn random_bytes(length: usize) -> std::io::Result<Vec<u8>> {
    let mut buffer = vec![0_u8; length];
    let mut file = File::open("/dev/urandom")?;
    file.read_exact(&mut buffer)?;
    Ok(buffer)
}

/// Lowercase hexadecimal encoding (avoids an external `hex` dependency).
pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// SHA-256 of a service client secret, hex-encoded.
pub fn hash_secret(secret: &str) -> String {
    let digest = Sha256::digest(secret.as_bytes());
    hex_encode(&digest)
}

/// Constant-time equality for equal-length byte slices.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

/// Verify a presented secret against a stored SHA-256 hash.
pub fn verify_secret_hash(stored_hash: &str, presented: &str) -> bool {
    let computed = hash_secret(presented);
    constant_time_eq(stored_hash.as_bytes(), computed.as_bytes())
}

/// Generate a URL-safe random bearer-style secret.
pub fn generate_secret() -> Result<String, std::io::Error> {
    use base64::Engine as _;
    let bytes = random_bytes(32)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes))
}

/// Current Unix time in seconds.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
