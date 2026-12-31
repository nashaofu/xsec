use std::{
    future::{Future, ready},
    pin::Pin,
    sync::{Mutex, MutexGuard},
};

use crate::protector::{XSecEnrollment, XSecEnrollmentResource};

use secrecy::{ExposeSecret, SecretBox};
use secure_types::SecureArray;

use super::{KIND, hash_identity};
use crate::{XSecProtector, XSecProtectorError, XSecProtectorResult};

const MAGIC: &[u8; 6] = b"XSecLP";
const WINDOWS_MAGIC: &[u8; 6] = b"XSecSP";
const MACOS_MAGIC: &[u8; 6] = b"XSecMP";
const PAYLOAD_VERSION: u16 = 1;
const KEY_SIZE: usize = 32;
const IDENTITY_SIZE: usize = 32;
const KEY_ID_SIZE: usize = 16;
const PAYLOAD_SIZE: usize = MAGIC.len() + 2 + IDENTITY_SIZE + KEY_ID_SIZE;

struct StoredKey {
    id: [u8; KEY_ID_SIZE],
    key: SecureArray<u8, KEY_SIZE>,
}

pub struct XSecSystemProtector {
    identity: [u8; IDENTITY_SIZE],
    key: Mutex<Option<StoredKey>>,
}

impl XSecSystemProtector {
    pub fn new(identity: impl Into<String>) -> XSecProtectorResult<Self> {
        Ok(Self::from_identity(hash_identity(&identity.into())?))
    }

    fn from_identity(identity: [u8; IDENTITY_SIZE]) -> Self {
        Self {
            identity,
            key: Mutex::new(None),
        }
    }

    pub async fn check_availability(&self) -> XSecProtectorResult<()> {
        let mut probe = [0; KEY_SIZE];
        SecureArray::from_slice_mut(&mut probe).map_err(map_secure_memory_error)?;
        Ok(())
    }

    fn key(&self) -> XSecProtectorResult<MutexGuard<'_, Option<StoredKey>>> {
        self.key.lock().map_err(|_| XSecProtectorError::Internal)
    }

    fn copy_key(
        &self,
        expected_id: &[u8; KEY_ID_SIZE],
    ) -> XSecProtectorResult<SecretBox<[u8; KEY_SIZE]>> {
        let key = self.key()?;
        let stored = key.as_ref().ok_or(XSecProtectorError::KeyNotFound)?;
        if stored.id != *expected_id {
            return Err(XSecProtectorError::KeyInvalidated);
        }
        Ok(stored.key.unlock(|bytes| {
            let mut result = Box::new([0; KEY_SIZE]);
            result.copy_from_slice(bytes);
            SecretBox::new(result)
        }))
    }
}

struct PendingKey<'a> {
    protector: &'a XSecSystemProtector,
    key_id: [u8; KEY_ID_SIZE],
    pending: bool,
}

impl PendingKey<'_> {
    fn clear(&mut self) -> XSecProtectorResult<()> {
        if self.pending {
            let mut slot = self.protector.key()?;
            if slot.as_ref().is_some_and(|key| key.id == self.key_id) {
                *slot = None;
            }
            self.pending = false;
        }
        Ok(())
    }
}

impl XSecEnrollmentResource for PendingKey<'_> {
    fn commit(&mut self) {
        self.pending = false;
    }

    fn rollback(&mut self) -> Pin<Box<dyn Future<Output = XSecProtectorResult<()>> + Send + '_>> {
        Box::pin(ready(self.clear()))
    }
}

impl Drop for PendingKey<'_> {
    fn drop(&mut self) {
        let _ = self.clear();
    }
}

impl XSecProtector for XSecSystemProtector {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn wrap_key<'a>(
        &'a self,
        key: &'a SecretBox<[u8; KEY_SIZE]>,
    ) -> XSecProtectorResult<Vec<u8>> {
        Ok(self.prepare_enrollment(key).await?.into_committed_payload())
    }

    async fn prepare_enrollment<'a>(
        &'a self,
        key: &'a SecretBox<[u8; KEY_SIZE]>,
    ) -> XSecProtectorResult<XSecEnrollment<'a>> {
        let mut key_id = [0; KEY_ID_SIZE];
        getrandom::fill(&mut key_id).map_err(|_| XSecProtectorError::Internal)?;
        let mut bytes = *key.expose_secret();
        let secure_key =
            SecureArray::from_slice_mut(&mut bytes).map_err(map_secure_memory_error)?;
        let mut slot = self.key()?;
        if slot.is_some() {
            return Err(XSecProtectorError::Incompatible);
        }
        slot.replace(StoredKey {
            id: key_id,
            key: secure_key,
        });

        let mut payload = Vec::with_capacity(PAYLOAD_SIZE);
        payload.extend_from_slice(MAGIC);
        payload.extend_from_slice(&PAYLOAD_VERSION.to_be_bytes());
        payload.extend_from_slice(&self.identity);
        payload.extend_from_slice(&key_id);
        Ok(XSecEnrollment::with_resource(
            payload,
            PendingKey {
                protector: self,
                key_id,
                pending: true,
            },
        ))
    }

    async fn unwrap_key<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> XSecProtectorResult<SecretBox<[u8; KEY_SIZE]>> {
        let key_id = parse_payload(payload, &self.identity)?;
        self.copy_key(key_id)
    }
}

fn parse_payload<'a>(
    payload: &'a [u8],
    expected_identity: &[u8; IDENTITY_SIZE],
) -> XSecProtectorResult<&'a [u8; KEY_ID_SIZE]> {
    let (identity, key_id) = parse_stored_payload(payload)?;
    if identity != expected_identity {
        return Err(XSecProtectorError::KeyInvalidated);
    }
    Ok(key_id)
}

fn parse_stored_payload(
    payload: &[u8],
) -> XSecProtectorResult<(&[u8; IDENTITY_SIZE], &[u8; KEY_ID_SIZE])> {
    if matches!(
        payload.get(..MAGIC.len()),
        Some(value) if value == WINDOWS_MAGIC || value == MACOS_MAGIC
    ) {
        return Err(XSecProtectorError::Incompatible);
    }
    if payload.len() != PAYLOAD_SIZE || payload.get(..MAGIC.len()) != Some(MAGIC) {
        return Err(XSecProtectorError::InvalidData);
    }
    if u16::from_be_bytes(
        payload[MAGIC.len()..MAGIC.len() + 2]
            .try_into()
            .map_err(|_| XSecProtectorError::InvalidData)?,
    ) != PAYLOAD_VERSION
    {
        return Err(XSecProtectorError::Unsupported);
    }
    let identity_end = MAGIC.len() + 2 + IDENTITY_SIZE;
    let identity = payload[MAGIC.len() + 2..identity_end]
        .try_into()
        .map_err(|_| XSecProtectorError::InvalidData)?;
    let key_id = payload[identity_end..]
        .try_into()
        .map_err(|_| XSecProtectorError::InvalidData)?;
    Ok((identity, key_id))
}

fn map_secure_memory_error(_error: secure_types::Error) -> XSecProtectorError {
    XSecProtectorError::Internal
}
