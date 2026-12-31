mod identity;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
use crate::{XSecProtectorError, XSecProtectorResult};

#[cfg(any(target_os = "macos", target_os = "windows"))]
use identity::key_name;
use identity::{KIND, hash_identity};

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
