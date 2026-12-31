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
    pub async fn create<P: XSecProtector>(&mut self, p: &P) -> XSecResult<()> {
        let (metadata, key) = {
            let storage = match &self.state {
                State::Uninitialized(storage) => storage,
                State::Empty => return Err(XSecError::StorageNotLoaded),
                _ => return Err(XSecError::AlreadyExists),
            };
            let mut raw = Zeroizing::new([0; 32]);
            fill(raw.as_mut()).map_err(|_| XSecError::Crypto)?;
            let key = SecretBox::new(Box::new(*raw));
            let metadata = Self::enroll(storage, None, &key, p).await?;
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
            State::Destroyed(..) => XSecStatus::Destroyed,
        }
    }
    pub async fn unlock<P: XSecProtector>(&mut self, p: &P) -> XSecResult<()> {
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
    pub async fn add_key_protector<P: XSecProtector>(&mut self, p: &P) -> XSecResult<()> {
        let State::Unlocked(storage, metadata, key) = &mut self.state else {
            return Err(XSecError::Locked);
        };
        *metadata = Self::enroll(storage, Some(metadata), key, p).await?;
        Ok(())
    }

    async fn enroll<P: XSecProtector>(
        storage: &S,
        previous: Option<&Metadata>,
        key: &SecretBox<[u8; 32]>,
        protector: &P,
    ) -> XSecResult<Metadata> {
        let kind = protector.kind();
        let mut next = previous.cloned().unwrap_or_default();
        let index = next.index_for_new_protector(kind)?;
        let payload = protector.wrap_key(key).await?;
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
                // A directory sync can fail after rename. Report uncertainty
                // unless the exact pre-save state is still present.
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
        Err(error)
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
    /// Verify the record with the supplied protector and commit its removal. Only after
    /// success should the caller clean up the corresponding external resource.
    /// Named system deletion does not target legacy random IDs.
    pub async fn remove_key_protector<P: XSecProtector>(
        &mut self,
        protector: &P,
    ) -> XSecResult<()> {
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
        storage.save(&bytes).await?;
        *metadata = next;
        Ok(())
    }

    /// Delete stored metadata and release the DEK. The caller separately
    /// deletes any external keys according to the platform naming rules.
    pub async fn destroy(&mut self) -> XSecResult<()> {
        let storage = match &self.state {
            State::Empty => return Err(XSecError::StorageNotLoaded),
            State::Destroyed(..) => return Ok(()),
            State::Locked(..) => return Err(XSecError::Locked),
            State::Uninitialized(storage) | State::Unlocked(storage, ..) => storage,
        };
        storage.delete().await?;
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
            State::Destroyed(..) => Err(XSecError::Destroyed),
        }
    }
}
impl<S: XSecStorage> Default for XSec<S> {
    fn default() -> Self {
        Self::new()
    }
}
