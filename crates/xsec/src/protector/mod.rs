use std::{future::Future, pin::Pin};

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
    #[error("a system key already exists for this identity")]
    AlreadyExists,
    #[error("protector key was not found")]
    KeyNotFound,
    #[error("protector key was invalidated")]
    KeyInvalidated,
    #[error("key protector data is invalid")]
    InvalidData,
    #[error("system key enrollment failed ({enrollment}) and rollback failed ({rollback})")]
    EnrollmentRollbackFailed {
        enrollment: Box<XSecProtectorError>,
        #[source]
        rollback: Box<XSecProtectorError>,
    },
    #[error("key protector failed")]
    Internal,
}

pub type XSecProtectorResult<T> = Result<T, XSecProtectorError>;

/// Cleanup for a resource created while preparing a protector record.
/// Dropping a pending resource must attempt rollback unless it was committed.
pub trait XSecEnrollmentResource: Send {
    fn commit(&mut self);
    fn rollback(&mut self) -> Pin<Box<dyn Future<Output = XSecProtectorResult<()>> + Send + '_>>;
}

/// A protector record and any external resource it provisionally owns.
pub struct XSecEnrollment<'a> {
    payload: Vec<u8>,
    resource: Option<Box<dyn XSecEnrollmentResource + 'a>>,
    preserve_on_drop: bool,
}

impl<'a> XSecEnrollment<'a> {
    pub fn new(payload: Vec<u8>) -> Self {
        Self {
            payload,
            resource: None,
            preserve_on_drop: false,
        }
    }

    pub fn with_resource(payload: Vec<u8>, resource: impl XSecEnrollmentResource + 'a) -> Self {
        Self {
            payload,
            resource: Some(Box::new(resource)),
            preserve_on_drop: false,
        }
    }

    pub(crate) fn take_payload(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.payload)
    }

    pub(crate) fn preserve_on_drop(&mut self, preserve: bool) {
        self.preserve_on_drop = preserve;
    }

    pub(crate) async fn rollback(mut self) -> XSecProtectorResult<()> {
        self.preserve_on_drop = false;
        match &mut self.resource {
            Some(resource) => resource.rollback().await,
            None => Ok(()),
        }
    }

    /// Keep the resource and return the wrapped key. Use this when implementing
    /// standalone wrapping outside the metadata enrollment flow.
    pub fn into_committed_payload(mut self) -> Vec<u8> {
        self.preserve_on_drop(true);
        self.take_payload()
    }
}

impl Drop for XSecEnrollment<'_> {
    fn drop(&mut self) {
        if self.preserve_on_drop {
            if let Some(resource) = &mut self.resource {
                resource.commit();
            }
        }
    }
}

pub trait XSecProtector: Send + Sync {
    /// Stable identifier in persisted metadata. Custom implementations must
    /// use a distinct kind to avoid collisions with built-in record formats.
    fn kind(&self) -> &'static str;
    fn wrap_key<'a>(
        &'a self,
        key: &'a SecretBox<[u8; 32]>,
    ) -> impl Future<Output = XSecProtectorResult<Vec<u8>>> + Send + 'a;
    /// Prepare a record for persistence. Protectors that provision external
    /// resources should return a resource guard so XSec can roll back failed writes.
    fn prepare_enrollment<'a>(
        &'a self,
        key: &'a SecretBox<[u8; 32]>,
    ) -> impl Future<Output = XSecProtectorResult<XSecEnrollment<'a>>> + Send + 'a {
        async move { self.wrap_key(key).await.map(XSecEnrollment::new) }
    }

    fn unwrap_key<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> impl Future<Output = XSecProtectorResult<SecretBox<[u8; 32]>>> + Send + 'a;
}

#[cfg(feature = "password-protector")]
mod password;

#[cfg(feature = "password-protector")]
pub use password::XSecPasswordProtector;

#[cfg(feature = "system-protector")]
mod system;

#[cfg(feature = "system-protector")]
pub use system::XSecSystemProtector;
