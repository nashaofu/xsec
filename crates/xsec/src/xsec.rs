use crate::{
    XSecError, XSecProtector, XSecResult, XSecRevocation, XSecRevoker, XSecStorage,
    ciphertext::{Ciphertext, CiphertextHeader},
    metadata::{Metadata, ProtectorRecord, validate_kind},
};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use getrandom::fill;
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

enum State<S> {
    Empty,
    Uninitialized(S),
    Locked(S, Metadata),
    Unlocked(S, Metadata, SecretBox<[u8; 32]>),
    Destroyed(S),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XSecStatus {
    Empty,
    Uninitialized,
    Locked,
    Unlocked,
    Destroyed,
}

pub struct XSec<S> {
    state: State<S>,
}

impl<S: XSecStorage> XSec<S> {
    pub fn new() -> Self {
        Self {
            state: State::Empty,
        }
    }
    pub async fn load(&mut self, storage: S) -> XSecResult<()> {
        if !matches!(self.state, State::Empty) {
            return Err(XSecError::AlreadyLoaded);
        }
        match storage.load().await? {
            Some(b) => self.state = State::Locked(storage, Metadata::parse(&b)?),
            None => self.state = State::Uninitialized(storage),
        };
        Ok(())
    }
    /// Enroll a protector. The caller manages any external resources created
    /// by this method. Use `create_with_revoker` for a rollback handle on failure.
    pub async fn create<P: XSecProtector>(&mut self, p: &P) -> XSecResult<()> {
        self.create_inner(p, None).await
    }

    /// Enroll a protector with explicit support for rolling back its resource.
    pub async fn create_with_revoker<P: XSecProtector + XSecRevoker>(
        &mut self,
        p: &P,
    ) -> XSecResult<()> {
        self.create_inner(p, Some(p)).await
    }

    async fn create_inner<P: XSecProtector>(
        &mut self,
        p: &P,
        revoker: Option<&dyn XSecRevoker>,
    ) -> XSecResult<()> {
        let (metadata, key) = {
            let storage = match &self.state {
                State::Uninitialized(storage) => storage,
                State::Empty => return Err(XSecError::StorageNotLoaded),
                _ => return Err(XSecError::AlreadyExists),
            };
            let mut raw = Zeroizing::new([0; 32]);
            fill(raw.as_mut()).map_err(|_| XSecError::Crypto)?;
            let key = SecretBox::new(Box::new(*raw));
            let metadata = Self::enroll(storage, None, &key, p, revoker).await?;
            (metadata, key)
        };
        let State::Uninitialized(storage) = std::mem::replace(&mut self.state, State::Empty) else {
            unreachable!();
        };
        self.state = State::Unlocked(storage, metadata, key);
        Ok(())
    }
    pub fn is_loaded(&self) -> bool {
        !matches!(self.state, State::Empty)
    }
    pub fn is_initialized(&self) -> bool {
        matches!(self.state, State::Locked(..) | State::Unlocked(..))
    }
    pub fn is_locked(&self) -> bool {
        !matches!(self.state, State::Unlocked(..))
    }
    pub fn is_destroyed(&self) -> bool {
        matches!(self.state, State::Destroyed(..))
    }
    pub fn status(&self) -> XSecStatus {
        match self.state {
            State::Empty => XSecStatus::Empty,
            State::Uninitialized(_) => XSecStatus::Uninitialized,
            State::Locked(..) => XSecStatus::Locked,
            State::Unlocked(..) => XSecStatus::Unlocked,
            State::Destroyed(_) => XSecStatus::Destroyed,
        }
    }
    pub async fn unlock<P: XSecProtector>(&mut self, p: &P) -> XSecResult<()> {
        let key = {
            let metadata = match &self.state {
                State::Locked(_, metadata) => metadata,
                State::Empty => return Err(XSecError::StorageNotLoaded),
                State::Uninitialized(_) => return Err(XSecError::NotInitialized),
                State::Unlocked(..) => return Err(XSecError::AlreadyUnlocked),
                State::Destroyed(_) => return Err(XSecError::Destroyed),
            };
            let record = metadata
                .protectors
                .iter()
                .find(|record| record.kind == p.kind())
                .ok_or(XSecError::ProtectorNotFound)?;
            let key = p.unwrap_key(&record.payload).await?;
            metadata.verify(&key)?;
            key
        };
        let State::Locked(storage, metadata) = std::mem::replace(&mut self.state, State::Empty)
        else {
            unreachable!();
        };
        self.state = State::Unlocked(storage, metadata, key);
        Ok(())
    }

    pub fn lock(&mut self) -> XSecResult<()> {
        match std::mem::replace(&mut self.state, State::Empty) {
            State::Unlocked(s, m, _) => {
                self.state = State::Locked(s, m);
                Ok(())
            }
            State::Empty => {
                self.state = State::Empty;
                Err(XSecError::StorageNotLoaded)
            }
            x => {
                self.state = x;
                Ok(())
            }
        }
    }
    pub fn encrypt(&self, p: &[u8]) -> XSecResult<Vec<u8>> {
        self.encrypt_with_aad(p, &[])
    }
    pub fn decrypt(&self, c: &[u8]) -> XSecResult<Zeroizing<Vec<u8>>> {
        self.decrypt_with_aad(c, &[])
    }
    pub fn encrypt_with_aad(&self, p: &[u8], a: &[u8]) -> XSecResult<Vec<u8>> {
        let k = self.key()?;
        let h = CiphertextHeader::new()?;
        let aa = h.combined_aad(a)?;
        let c = Aes256Gcm::new_from_slice(k.expose_secret()).map_err(|_| XSecError::Crypto)?;
        let n = Nonce::try_from(h.nonce().as_slice()).map_err(|_| XSecError::Crypto)?;
        Ok(Ciphertext::new(
            h,
            c.encrypt(&n, Payload { msg: p, aad: &aa })
                .map_err(|_| XSecError::Crypto)?,
        )?
        .encode())
    }
    pub fn decrypt_with_aad(&self, b: &[u8], a: &[u8]) -> XSecResult<Zeroizing<Vec<u8>>> {
        let k = self.key()?;
        let x = Ciphertext::parse(b)?;
        let aa = x.header().combined_aad(a)?;
        let c = Aes256Gcm::new_from_slice(k.expose_secret()).map_err(|_| XSecError::Crypto)?;
        let n = Nonce::try_from(x.header().nonce().as_slice())
            .map_err(|_| XSecError::InvalidCiphertext)?;
        c.decrypt(
            &n,
            Payload {
                msg: x.encrypted_payload(),
                aad: &aa,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| XSecError::InvalidCiphertext)
    }
    pub fn key_protector_kinds(&self) -> impl Iterator<Item = &str> {
        match &self.state {
            State::Locked(_, m) | State::Unlocked(_, m, _) => m
                .protectors
                .iter()
                .map(|r| r.kind.as_str())
                .collect::<Vec<_>>()
                .into_iter(),
            _ => Vec::new().into_iter(),
        }
    }
    /// Add an enrollment whose external resources are managed by the caller.
    pub async fn add_key_protector<P: XSecProtector>(&mut self, p: &P) -> XSecResult<()> {
        self.add_key_protector_inner(p, None).await
    }

    /// Add an enrollment with explicit support for rolling back its resource.
    pub async fn add_key_protector_with_revoker<P: XSecProtector + XSecRevoker>(
        &mut self,
        p: &P,
    ) -> XSecResult<()> {
        self.add_key_protector_inner(p, Some(p)).await
    }

    async fn add_key_protector_inner<P: XSecProtector>(
        &mut self,
        p: &P,
        revoker: Option<&dyn XSecRevoker>,
    ) -> XSecResult<()> {
        let State::Unlocked(storage, metadata, key) = &mut self.state else {
            return Err(XSecError::Locked);
        };
        *metadata = Self::enroll(storage, Some(metadata), key, p, revoker).await?;
        Ok(())
    }

    async fn enroll<P: XSecProtector>(
        storage: &S,
        previous: Option<&Metadata>,
        key: &SecretBox<[u8; 32]>,
        protector: &P,
        revoker: Option<&dyn XSecRevoker>,
    ) -> XSecResult<Metadata> {
        let kind = protector.kind();
        let mut next = previous.cloned().unwrap_or_default();
        let index = next.index_for_new_protector(kind)?;
        if revoker.is_some_and(|revoker| revoker.protector_kind() != kind) {
            return Err(XSecError::RevokerMismatch);
        }
        let payload = protector.wrap_key(key).await?;
        let rollback = match revoker {
            Some(revoker) => revoker.prepare_revocation(&payload)?,
            None => None,
        };
        next.protectors.insert(
            index,
            ProtectorRecord {
                kind: kind.into(),
                payload,
            },
        );

        let error = match next.encode(key) {
            Err(error) => error,
            Ok(bytes) => {
                let Err(error) = storage.save(&bytes).await else {
                    return Ok(next);
                };
                if rollback.is_none() {
                    return Err(error.into());
                }

                // A directory sync can fail after rename. Roll back only
                // if the exact pre-save state is still present.
                let original_state_present = match (storage.load().await, previous) {
                    (Ok(None), None) => true,
                    (Ok(Some(bytes)), Some(metadata)) => metadata.matches_encoded(&bytes),
                    _ => false,
                };
                if !original_state_present {
                    return Err(XSecError::EnrollmentCommitUncertain(error));
                }
                error.into()
            }
        };
        Err(match rollback {
            Some(revocation) => XSecError::EnrollmentRollback {
                source: Box::new(error),
                revocation,
            },
            None => error,
        })
    }

    pub async fn replace_key_protector<P: XSecProtector>(
        &mut self,
        kind: &str,
        p: &P,
    ) -> XSecResult<()> {
        let metadata = match &self.state {
            State::Unlocked(_, metadata, _) => metadata,
            _ => return Err(XSecError::Locked),
        };
        if !metadata.protectors.iter().any(|record| record.kind == kind) {
            return Err(XSecError::ProtectorNotFound);
        }
        validate_kind(p.kind())?;
        Err(XSecError::ProtectorChangeRequiresKeyRotation)
    }
    /// Commit removal of the revoker's record and return the operation that
    /// revokes its resource. The caller must execute or retain that operation.
    pub async fn remove_key_protector(
        &mut self,
        revoker: &dyn XSecRevoker,
    ) -> XSecResult<XSecRevocation> {
        let State::Unlocked(storage, metadata, key) = &mut self.state else {
            return Err(XSecError::Locked);
        };
        let index = metadata
            .protectors
            .iter()
            .position(|record| record.kind == revoker.protector_kind())
            .ok_or(XSecError::ProtectorNotFound)?;
        if metadata.protectors.len() == 1 {
            return Err(XSecError::LastProtector);
        }
        let revocation = revoker
            .prepare_revocation(&metadata.protectors[index].payload)?
            .ok_or(XSecError::ProtectorChangeRequiresKeyRotation)?;
        let mut next = metadata.clone();
        next.protectors.remove(index);
        let bytes = next.encode(key)?;
        storage.save(&bytes).await?;
        *metadata = next;
        Ok(revocation)
    }

    /// Delete metadata and drop the in-memory DEK. This operation does not
    /// revoke external resources that other copies of the metadata may use.
    pub async fn destroy_metadata(&mut self) -> XSecResult<()> {
        let storage = match &self.state {
            State::Empty => return Err(XSecError::StorageNotLoaded),
            State::Destroyed(_) => return Ok(()),
            State::Locked(..) => return Err(XSecError::Locked),
            State::Uninitialized(storage) | State::Unlocked(storage, ..) => storage,
        };
        storage.delete().await?;
        let storage = match std::mem::replace(&mut self.state, State::Empty) {
            State::Uninitialized(storage) | State::Unlocked(storage, ..) => storage,
            _ => unreachable!(),
        };
        self.state = State::Destroyed(storage);
        Ok(())
    }

    /// Delete metadata and return the operations for the explicitly supplied
    /// revokers. Resources without a supplied revoker are left in place.
    pub async fn destroy_with_revokers(
        &mut self,
        revokers: &[&dyn XSecRevoker],
    ) -> XSecResult<Vec<XSecRevocation>> {
        let mut operations = Vec::with_capacity(revokers.len());
        if !revokers.is_empty() {
            let State::Unlocked(_, metadata, _) = &self.state else {
                return Err(XSecError::Locked);
            };
            for (i, revoker) in revokers.iter().enumerate() {
                let kind = revoker.protector_kind();
                if revokers[..i].iter().any(|r| r.protector_kind() == kind) {
                    return Err(XSecError::ProtectorAlreadyExists);
                }
                let record = metadata
                    .protectors
                    .iter()
                    .find(|record| record.kind == kind)
                    .ok_or(XSecError::ProtectorNotFound)?;
                let operation = revoker
                    .prepare_revocation(&record.payload)?
                    .ok_or(XSecError::ProtectorChangeRequiresKeyRotation)?;
                operations.push(operation);
            }
        }
        self.destroy_metadata().await?;
        Ok(operations)
    }
    pub fn into_storage(self) -> Option<S> {
        match self.state {
            State::Empty => None,
            State::Uninitialized(s)
            | State::Locked(s, _)
            | State::Unlocked(s, _, _)
            | State::Destroyed(s) => Some(s),
        }
    }
    fn key(&self) -> XSecResult<&SecretBox<[u8; 32]>> {
        match &self.state {
            State::Unlocked(_, _, k) => Ok(k),
            State::Empty => Err(XSecError::StorageNotLoaded),
            State::Uninitialized(_) => Err(XSecError::NotInitialized),
            State::Locked(..) => Err(XSecError::Locked),
            State::Destroyed(_) => Err(XSecError::Destroyed),
        }
    }
}
impl<S: XSecStorage> Default for XSec<S> {
    fn default() -> Self {
        Self::new()
    }
}
