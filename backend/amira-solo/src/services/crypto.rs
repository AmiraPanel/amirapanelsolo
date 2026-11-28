//! AES-256-GCM encryption utilities for reversible password storage.
//!
//! Used for secrets the panel must read back (Cloudflare API tokens and the
//! like), keyed by `backups.encryption_key`.

use crate::error::AppError;
use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    AeadCore, Aes256Gcm,
};

/// Encrypt a plaintext password with AES-256-GCM.
///
/// Returns base64-encoded `nonce (12 bytes) || ciphertext || tag (16 bytes)`.
pub fn encrypt_password(plaintext: &str, key: &[u8; 32]) -> Result<String, AppError> {
    use base64::Engine;
    let cipher = Aes256Gcm::new(key.into());
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext.as_bytes())
        .map_err(|e| AppError::Internal(format!("AES encrypt failed: {e}")))?;
    // nonce (12) + ciphertext + tag (16, appended by aes-gcm)
    let mut combined = Vec::with_capacity(12 + ciphertext.len());
    combined.extend_from_slice(&nonce);
    combined.extend_from_slice(&ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(&combined))
}

/// Decrypt a base64-encoded AES-256-GCM ciphertext back to plaintext.
pub fn decrypt_password(encrypted: &str, key: &[u8; 32]) -> Result<String, AppError> {
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encrypted)
        .map_err(|e| AppError::Internal(format!("base64 decode failed: {e}")))?;
    if decoded.len() < 12 + 16 {
        return Err(AppError::Internal("encrypted data too short".to_owned()));
    }
    let (nonce_bytes, ciphertext) = decoded.split_at(12);
    let nonce = aes_gcm::Nonce::from_slice(nonce_bytes);
    let cipher = Aes256Gcm::new(key.into());
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| AppError::Internal(format!("AES decrypt failed: {e}")))?;
    String::from_utf8(plaintext)
        .map_err(|e| AppError::Internal(format!("decrypted data is not UTF-8: {e}")))
}

/// Parse a hex-encoded 32-byte encryption key.
pub fn parse_encryption_key(hex_key: &str) -> Result<[u8; 32], AppError> {
    let bytes = hex::decode(hex_key)
        .map_err(|e| AppError::Internal(format!("invalid hex encryption key: {e}")))?;
    if bytes.len() != 32 {
        return Err(AppError::Internal(format!(
            "encryption key must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}
