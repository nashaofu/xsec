use sha2::{Digest, Sha256};

use crate::{XSecProtectorError, XSecProtectorResult};

pub(super) const KIND: &str = "system";
const MAX_IDENTITY_SIZE: usize = 4096;

pub(super) fn hash_identity(identity: &str) -> XSecProtectorResult<[u8; 32]> {
    if identity.len() > MAX_IDENTITY_SIZE {
        return Err(XSecProtectorError::InvalidData);
    }
    let mut hash = Sha256::new();
    hash.update(b"xsec:system-protector");
    hash.update((identity.len() as u32).to_be_bytes());
    hash.update(identity.as_bytes());
    Ok(hash.finalize().into())
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(super) fn key_name(identity: &str) -> String {
    let digest = Sha256::digest(identity.as_bytes());
    format!("xsec:system-protector-{}", hex::encode(digest))
}
