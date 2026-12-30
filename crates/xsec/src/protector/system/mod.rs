use sha2::{Digest, Sha256};

use crate::{XSecProtectorError, XSecProtectorResult, XSecRevocation, XSecRevoker};

const KIND: &str = "system";
const MAX_IDENTITY_SIZE: usize = 4096;

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "windows")]
pub use windows::XSecSystemProtector;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::XSecSystemProtector;

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
pub use macos::XSecSystemProtector;

impl XSecRevoker for XSecSystemProtector {
    fn protector_kind(&self) -> &'static str {
        KIND
    }

    fn prepare_revocation(&self, _payload: &[u8]) -> XSecProtectorResult<Option<XSecRevocation>> {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            Ok(self.revocation_target(_payload)?.map(|target| {
                let target = std::sync::Arc::new(target);
                XSecRevocation::new(move || {
                    let target = target.clone();
                    async move { target.delete().await }
                })
            }))
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        Ok(None)
    }
}

fn hash_identity(identity: &str) -> XSecProtectorResult<[u8; 32]> {
    if identity.len() > MAX_IDENTITY_SIZE {
        return Err(XSecProtectorError::InvalidData);
    }
    let mut hash = Sha256::new();
    hash.update(b"xsec:system-protector");
    hash.update((identity.len() as u32).to_be_bytes());
    hash.update(identity.as_bytes());
    Ok(hash.finalize().into())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub struct XSecSystemProtector {
    _identity: [u8; 32],
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
impl XSecSystemProtector {
    pub fn new(identity: impl Into<String>) -> XSecProtectorResult<Self> {
        Ok(Self {
            _identity: hash_identity(&identity.into())?,
        })
    }

    pub async fn check_availability(&self) -> XSecProtectorResult<()> {
        let _ = self;
        Err(XSecProtectorError::Unavailable)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
impl crate::XSecProtector for XSecSystemProtector {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn wrap_key<'a>(
        &'a self,
        _key: &'a secrecy::SecretBox<[u8; 32]>,
    ) -> XSecProtectorResult<Vec<u8>> {
        Err(XSecProtectorError::Unavailable)
    }

    async fn unwrap_key<'a>(
        &'a self,
        _payload: &'a [u8],
    ) -> XSecProtectorResult<secrecy::SecretBox<[u8; 32]>> {
        Err(XSecProtectorError::Unavailable)
    }
}
