use std::{fmt, future::Future, pin::Pin};

use secrecy::SecretBox;
use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum XSecProtectorError {
    #[error("key protector is unsupported")]
    Unsupported,
    #[error("key protector is unavailable")]
    Unavailable,
    #[error("key protector is not configured")]
    NotConfigured,
    #[error("key protector is incompatible")]
    Incompatible,
    #[error("key protector access was denied")]
    AccessDenied,
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("authentication was cancelled")]
    AuthenticationCancelled,
    #[error("user verification is required")]
    UserVerificationRequired,
    #[error("protector key was not found")]
    KeyNotFound,
    #[error("protector key was invalidated")]
    KeyInvalidated,
    #[error("key protector data is invalid")]
    InvalidData,
    #[error("key protector failed")]
    Internal,
}

pub type XSecProtectorResult<T> = Result<T, XSecProtectorError>;

pub trait XSecProtector: Send + Sync {
    /// Stable identifier in persisted metadata. Custom implementations must
    /// use a distinct kind to avoid collisions with built-in record formats.
    fn kind(&self) -> &'static str;
    fn wrap_key<'a>(
        &'a self,
        key: &'a SecretBox<[u8; 32]>,
    ) -> impl Future<Output = XSecProtectorResult<Vec<u8>>> + Send + 'a;
    fn unwrap_key<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> impl Future<Output = XSecProtectorResult<SecretBox<[u8; 32]>>> + Send + 'a;
}

/// Optional support for revoking the resource used by a particular enrollment.
pub trait XSecRevoker: Send + Sync {
    fn protector_kind(&self) -> &'static str;

    /// Resolve a resource from a freshly wrapped or authenticated payload.
    /// This must only prepare the operation. Return `None` for records whose
    /// resources cannot be independently revoked, such as shared keys.
    fn prepare_revocation(&self, payload: &[u8]) -> XSecProtectorResult<Option<XSecRevocation>>;
}

type RevocationFuture = Pin<Box<dyn Future<Output = XSecProtectorResult<()>> + Send>>;

/// An owned, retryable operation that revokes one enrolled resource.
/// Dropping this value does not revoke the resource.
#[must_use = "the caller is responsible for revoking the resource"]
pub struct XSecRevocation(Box<dyn Fn() -> RevocationFuture + Send + Sync>);

impl XSecRevocation {
    /// The operation must be safe to retry after an error or cancellation and
    /// succeed if its resource was already revoked.
    pub fn new<F, Fut>(revoke: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = XSecProtectorResult<()>> + Send + 'static,
    {
        Self(Box::new(move || Box::pin(revoke())))
    }

    pub async fn revoke(&self) -> XSecProtectorResult<()> {
        (self.0)().await
    }
}

impl fmt::Debug for XSecRevocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XSecRevocation").finish_non_exhaustive()
    }
}

#[cfg(feature = "password-protector")]
mod password;

#[cfg(feature = "password-protector")]
pub use password::XSecPasswordProtector;

#[cfg(feature = "system-protector")]
mod system;

#[cfg(feature = "system-protector")]
pub use system::XSecSystemProtector;
