//! Each signer's own backup key: SLH-DSA-SHA2-128s (FIPS 205).
//!
//! It is stateless, so a restored copy is safe to use, and it rests on SHA-256 alone. Every signer
//! makes their own, so there is no dealer and no moment where one person could rescue on their own.

use alloy_primitives::B256;
use anyhow::{anyhow, Result};
use rand::{rngs::OsRng, RngCore};
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};

pub const SIGNATURE_LEN: usize = 7856;

pub struct BackupKey(SigningKey<Sha2_128s>);

impl BackupKey {
    pub fn generate() -> Self {
        let mut seed = [0u8; 48];
        OsRng.fill_bytes(&mut seed);
        // FIPS 205 Algorithm 21 draws exactly these three 16-byte values.
        Self(SigningKey::slh_keygen_internal(&seed[..16], &seed[16..32], &seed[32..]))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        SigningKey::try_from(bytes).map(Self).map_err(|e| anyhow!("bad backup key: {e}"))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    pub fn public(&self) -> B256 {
        B256::from_slice(&slh_dsa::signature::Keypair::verifying_key(&self.0).to_vec())
    }

    /// Pure SLH-DSA, empty context, hedged with fresh randomness.
    pub fn sign(&self, digest: B256) -> Result<Vec<u8>> {
        let mut fresh = [0u8; 16];
        OsRng.fill_bytes(&mut fresh);
        let signature = self
            .0
            .try_sign_with_context(digest.as_slice(), &[], Some(&fresh))
            .map_err(|e| anyhow!("signing failed: {e}"))?;
        Ok(signature.to_vec())
    }
}

pub fn verify(key: B256, digest: B256, signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::<Sha2_128s>::try_from(key.as_slice()) else { return false };
    let Ok(signature) = Signature::<Sha2_128s>::try_from(signature) else { return false };
    key.try_verify_with_context(digest.as_slice(), &[], &signature).is_ok()
}
