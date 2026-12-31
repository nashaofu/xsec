use crate::{
    XSecError, XSecProtector, XSecResult, XSecStorage,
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
    reload_required: bool,
}

impl<S: XSecStorage> XSec<S> {
    pub fn new() -> Self {
        Self {
            state: State::Empty,
            reload_required: false,
        }
    }

    pub async fn load(&mut self, storage: S) -> XSecResult<()> {
        if !matches!(self.state, State::Empty) {
            return Err(XSecError::AlreadyLoaded);
        }
        self.state = match storage.load().await? {
            Some(bytes) => State::Locked(storage, Metadata::parse(&bytes)?),
            None => State::Uninitialized(storage),
        };
        Ok(())
    }

    pub async fn create<P: XSecProtector>(&mut self, protector: &P) -> XSecResult<()> {
        self.require_current_metadata()?;
        let (metadata, key) = {
            let storage = match &self.state {
                State::Uninitialized(storage) => storage,
                State::Empty => return Err(XSecError::StorageNotLoaded),
                _ => return Err(XSecError::AlreadyExists),
            };
            let mut key_bytes = Zeroizing::new([0; 32]);
            fill(key_bytes.as_mut()).map_err(|_| XSecError::Crypto)?;
            let key = SecretBox::new(Box::new(*key_bytes));
            let metadata =
                Self::enroll(storage, None, &key, protector, &mut self.reload_required).await?;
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
        self.reload_required || !matches!(self.state, State::Unlocked(..))
    }

    pub fn is_destroyed(&self) -> bool {
        matches!(self.state, State::Destroyed(..))
    }

    /// Whether the last metadata mutation could have committed without updating
    /// this instance. Recover by loading the storage into a new XSec instance.
    pub fn requires_reload(&self) -> bool {
        self.reload_required
    }

    /// An instance that requires a reload reports Locked until it is replaced.
    pub fn status(&self) -> XSecStatus {
        if self.reload_required {
            return XSecStatus::Locked;
        }
        match self.state {
            State::Empty => XSecStatus::Empty,
            State::Uninitialized(_) => XSecStatus::Uninitialized,
            State::Locked(..) => XSecStatus::Locked,
            State::Unlocked(..) => XSecStatus::Unlocked,
            State::Destroyed(..) => XSecStatus::Destroyed,
        }
    }

    pub async fn unlock<P: XSecProtector>(&mut self, protector: &P) -> XSecResult<()> {
        self.require_current_metadata()?;
        let key = {
            let metadata = match &self.state {
                State::Locked(_, metadata) => metadata,
                State::Empty => return Err(XSecError::StorageNotLoaded),
                State::Uninitialized(_) => return Err(XSecError::NotInitialized),
                State::Unlocked(..) => return Err(XSecError::AlreadyUnlocked),
                State::Destroyed(..) => return Err(XSecError::Destroyed),
            };
            let record = metadata
                .protectors
                .iter()
                .find(|record| record.kind == protector.kind())
                .ok_or(XSecError::ProtectorNotFound)?;
            let key = protector.unwrap_key(&record.payload).await?;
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
            State::Unlocked(storage, metadata, _) => {
                self.state = State::Locked(storage, metadata);
                Ok(())
            }
            State::Empty => Err(XSecError::StorageNotLoaded),
            state => {
                self.state = state;
                Ok(())
            }
        }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> XSecResult<Vec<u8>> {
        self.encrypt_with_aad(plaintext, &[])
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> XSecResult<Zeroizing<Vec<u8>>> {
        self.decrypt_with_aad(ciphertext, &[])
    }

    pub fn encrypt_with_aad(&self, plaintext: &[u8], aad: &[u8]) -> XSecResult<Vec<u8>> {
        let data_key = self.data_key()?;
        let header = CiphertextHeader::new()?;
        let combined_aad = header.combined_aad(aad)?;
        let cipher =
            Aes256Gcm::new_from_slice(data_key.expose_secret()).map_err(|_| XSecError::Crypto)?;
        let nonce = Nonce::try_from(header.nonce().as_slice()).map_err(|_| XSecError::Crypto)?;
        let encrypted_payload = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &combined_aad,
                },
            )
            .map_err(|_| XSecError::Crypto)?;

        Ok(Ciphertext::new(header, encrypted_payload)?.encode())
    }

    pub fn decrypt_with_aad(
        &self,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> XSecResult<Zeroizing<Vec<u8>>> {
        let data_key = self.data_key()?;
        let ciphertext = Ciphertext::parse(ciphertext)?;
        let header = ciphertext.header();
        let combined_aad = header.combined_aad(aad)?;
        let cipher =
            Aes256Gcm::new_from_slice(data_key.expose_secret()).map_err(|_| XSecError::Crypto)?;
        let nonce =
            Nonce::try_from(header.nonce().as_slice()).map_err(|_| XSecError::InvalidCiphertext)?;
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext.encrypted_payload(),
                    aad: &combined_aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| XSecError::InvalidCiphertext)
    }

    pub fn key_protector_kinds(&self) -> impl Iterator<Item = &str> {
        if self.reload_required {
            return Vec::new().into_iter();
        }
        match &self.state {
            State::Locked(_, metadata) | State::Unlocked(_, metadata, _) => metadata
                .protectors
                .iter()
                .map(|record| record.kind.as_str())
                .collect::<Vec<_>>()
                .into_iter(),
            _ => Vec::new().into_iter(),
        }
    }

    pub async fn add_key_protector<P: XSecProtector>(&mut self, protector: &P) -> XSecResult<()> {
        self.require_current_metadata()?;
        let State::Unlocked(storage, metadata, key) = &mut self.state else {
            return Err(XSecError::Locked);
        };
        *metadata = Self::enroll(
            storage,
            Some(metadata),
            key,
            protector,
            &mut self.reload_required,
        )
        .await?;
        Ok(())
    }

    async fn enroll<P: XSecProtector>(
        storage: &S,
        previous: Option<&Metadata>,
        key: &SecretBox<[u8; 32]>,
        protector: &P,
        reload_required: &mut bool,
    ) -> XSecResult<Metadata> {
        let kind = protector.kind();
        let mut next = previous.cloned().unwrap_or_default();
        let index = next.index_for_new_protector(kind)?;
        let mut enrollment = protector.prepare_enrollment(key).await?;
        next.protectors.insert(
            index,
            ProtectorRecord {
                kind: kind.into(),
                payload: enrollment.take_payload(),
            },
        );

        let error = match next.encode(key) {
            Err(error) => error,
            Ok(bytes) => {
                let cancel_safe = storage.mutations_cancel_safely();
                *reload_required = !cancel_safe;
                enrollment.preserve_on_drop(!cancel_safe);
                match storage.save(&bytes).await {
                    Ok(()) => {
                        *reload_required = false;
                        enrollment.preserve_on_drop(true);
                        return Ok(next);
                    }
                    Err(error) => {
                        // The save may have taken effect. Preserve the key until
                        // readback confirms the previous metadata is still current.
                        *reload_required = true;
                        enrollment.preserve_on_drop(true);
                        if !Self::previous_metadata_present(storage, previous).await {
                            return Err(XSecError::EnrollmentCommitUncertain(error));
                        }
                        *reload_required = false;
                        error.into()
                    }
                }
            }
        };

        match enrollment.rollback().await {
            Ok(()) => Err(error),
            Err(rollback) => Err(XSecError::EnrollmentRollbackFailed {
                enrollment: Box::new(error),
                rollback,
            }),
        }
    }

    async fn previous_metadata_present(storage: &S, previous: Option<&Metadata>) -> bool {
        match (storage.load().await, previous) {
            (Ok(None), None) => true,
            (Ok(Some(bytes)), Some(metadata)) => metadata.matches_encoded(&bytes),
            _ => false,
        }
    }

    pub async fn replace_key_protector<P: XSecProtector>(
        &mut self,
        kind: &str,
        protector: &P,
    ) -> XSecResult<()> {
        self.require_current_metadata()?;
        let metadata = match &self.state {
            State::Unlocked(_, metadata, _) => metadata,
            _ => return Err(XSecError::Locked),
        };
        if !metadata.protectors.iter().any(|record| record.kind == kind) {
            return Err(XSecError::ProtectorNotFound);
        }
        validate_kind(protector.kind())?;
        Err(XSecError::ProtectorChangeRequiresKeyRotation)
    }

    /// Verify the record with the supplied protector and commit its removal. Only after
    /// success should the caller clean up the corresponding external resource.
    /// Named system deletion does not target legacy random IDs.
    pub async fn remove_key_protector<P: XSecProtector>(
        &mut self,
        protector: &P,
    ) -> XSecResult<()> {
        self.require_current_metadata()?;
        let State::Unlocked(storage, metadata, key) = &mut self.state else {
            return Err(XSecError::Locked);
        };
        let index = metadata
            .protectors
            .iter()
            .position(|record| record.kind == protector.kind())
            .ok_or(XSecError::ProtectorNotFound)?;
        if metadata.protectors.len() == 1 {
            return Err(XSecError::LastProtector);
        }
        let payload = &metadata.protectors[index].payload;
        metadata.verify(&protector.unwrap_key(payload).await?)?;
        let mut next = metadata.clone();
        next.protectors.remove(index);
        let bytes = next.encode(key)?;
        self.reload_required = !storage.mutations_cancel_safely();
        if let Err(error) = storage.save(&bytes).await {
            self.reload_required = true;
            if !Self::previous_metadata_present(storage, Some(metadata)).await {
                return Err(XSecError::MetadataCommitUncertain(error));
            }
            self.reload_required = false;
            return Err(error.into());
        }
        self.reload_required = false;
        *metadata = next;
        Ok(())
    }

    /// Delete stored metadata and release the DEK. The caller separately
    /// deletes any external keys according to the platform naming rules.
    pub async fn destroy(&mut self) -> XSecResult<()> {
        self.require_current_metadata()?;
        let (storage, previous) = match &self.state {
            State::Empty => return Err(XSecError::StorageNotLoaded),
            State::Destroyed(..) => return Ok(()),
            State::Locked(..) => return Err(XSecError::Locked),
            State::Uninitialized(storage) => (storage, None),
            State::Unlocked(storage, metadata, _) => (storage, Some(metadata)),
        };
        self.reload_required = !storage.mutations_cancel_safely();
        if let Err(error) = storage.delete().await {
            self.reload_required = true;
            if !Self::previous_metadata_present(storage, previous).await {
                return Err(XSecError::MetadataCommitUncertain(error));
            }
            self.reload_required = false;
            return Err(error.into());
        }
        self.reload_required = false;
        self.state = match std::mem::replace(&mut self.state, State::Empty) {
            State::Uninitialized(storage) | State::Unlocked(storage, ..) => {
                State::Destroyed(storage)
            }
            _ => unreachable!(),
        };
        Ok(())
    }

    pub fn into_storage(self) -> Option<S> {
        match self.state {
            State::Empty => None,
            State::Uninitialized(storage)
            | State::Locked(storage, _)
            | State::Unlocked(storage, _, _)
            | State::Destroyed(storage) => Some(storage),
        }
    }

    fn require_current_metadata(&self) -> XSecResult<()> {
        if self.reload_required {
            return Err(XSecError::ReloadRequired);
        }
        Ok(())
    }

    fn data_key(&self) -> XSecResult<&SecretBox<[u8; 32]>> {
        self.require_current_metadata()?;
        match &self.state {
            State::Unlocked(_, _, data_key) => Ok(data_key),
            State::Empty => Err(XSecError::StorageNotLoaded),
            State::Uninitialized(_) => Err(XSecError::NotInitialized),
            State::Locked(..) => Err(XSecError::Locked),
            State::Destroyed(..) => Err(XSecError::Destroyed),
        }
    }
}

impl<S: XSecStorage> Default for XSec<S> {
    fn default() -> Self {
        Self::new()
    }
}
