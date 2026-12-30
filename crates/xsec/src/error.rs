use thiserror::Error;

use crate::{
    protector::{XSecProtectorError, XSecRevocation},
    storage::XSecStorageError,
};

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum XSecError {
    #[error("XSec metadata was not found")]
    NotFound,
    #[error("XSec metadata already exists")]
    AlreadyExists,
    #[error("XSec storage has not been loaded")]
    StorageNotLoaded,
    #[error("XSec storage has already been loaded")]
    AlreadyLoaded,
    #[error("XSec is not initialized")]
    NotInitialized,
    #[error("XSec is locked")]
    Locked,
    #[error("XSec has been destroyed")]
    Destroyed,
    #[error("XSec is already unlocked")]
    AlreadyUnlocked,
    #[error("XSec metadata is corrupted")]
    Corrupted,
    #[error("ciphertext is invalid")]
    InvalidCiphertext,
    #[error("format version is unsupported")]
    UnsupportedVersion,
    #[error("algorithm is unsupported")]
    UnsupportedAlgorithm,
    #[error("key protector was not found")]
    ProtectorNotFound,
    #[error("key protector already exists")]
    ProtectorAlreadyExists,
    #[error("the last key protector cannot be removed")]
    LastProtector,
    #[error("changing this key protector requires data-key rotation and ciphertext migration")]
    ProtectorChangeRequiresKeyRotation,
    #[error("the revoker does not match the protector being enrolled")]
    RevokerMismatch,
    #[error("enrollment was not saved and the new resource needs revocation")]
    EnrollmentRollback {
        #[source]
        source: Box<XSecError>,
        revocation: XSecRevocation,
    },
    #[error("enrollment may have been saved; reload storage before retrying")]
    EnrollmentCommitUncertain(#[source] XSecStorageError),
    #[error(transparent)]
    Storage(#[from] XSecStorageError),
    #[error(transparent)]
    Protector(#[from] XSecProtectorError),
    #[error("cryptographic operation failed")]
    Crypto,
}

pub type XSecResult<T> = Result<T, XSecError>;
