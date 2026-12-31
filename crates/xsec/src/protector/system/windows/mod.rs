mod crypto;

use self::crypto::{Challenge, Identity, SystemEnvelope, WindowsHelloPrf};
use super::{KIND, hash_identity, key_name};
use crate::{XSecProtector, XSecProtectorError, XSecProtectorResult};
use secrecy::SecretBox;
use windows::{
    Security::{
        Credentials::{
            KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
        },
        Cryptography::CryptographicBuffer,
    },
    core::{Array, HSTRING},
};
use zeroize::Zeroize;

const MAX_SIGNATURE_SIZE: usize = 16 * 1024;

pub struct XSecSystemProtector {
    identity: Identity,
    key_name: String,
}

impl XSecSystemProtector {
    pub fn new(identity: impl Into<String>) -> XSecProtectorResult<Self> {
        let identity = identity.into();
        let identity_hash = hash_identity(&identity)?;
        Ok(Self {
            identity: identity_hash,
            key_name: key_name(&identity),
        })
    }

    pub async fn check_availability(&self) -> XSecProtectorResult<()> {
        if hello_supported().await? {
            Ok(())
        } else {
            Err(XSecProtectorError::Unsupported)
        }
    }

    /// Delete the current credential named by this identity, even after restart.
    /// Serialize changes to this name, including across processes.
    pub async fn delete(&self) -> XSecProtectorResult<()> {
        let operation =
            match KeyCredentialManager::DeleteAsync(&HSTRING::from(self.key_name.as_str())) {
                Ok(operation) => operation,
                Err(error) if is_not_found(&error) => return Ok(()),
                Err(error) => return Err(map_error(error)),
            };
        match operation.await {
            Ok(()) => Ok(()),
            Err(error) if is_not_found(&error) => Ok(()),
            Err(error) => Err(map_error(error)),
        }
    }

    async fn create_credential(&self) -> XSecProtectorResult<KeyCredential> {
        require_hello().await?;
        let result = KeyCredentialManager::RequestCreateAsync(
            &HSTRING::from(self.key_name.as_str()),
            KeyCredentialCreationOption::FailIfExists,
        )
        .map_err(map_error)?
        .await
        .map_err(map_error)?;
        match result.Status().map_err(map_error)? {
            KeyCredentialStatus::Success => result.Credential().map_err(map_error),
            status => Err(map_credential_status(status)),
        }
    }

    async fn open_credential(&self) -> XSecProtectorResult<KeyCredential> {
        let result = KeyCredentialManager::OpenAsync(&HSTRING::from(self.key_name.as_str()))
            .map_err(map_error)?
            .await
            .map_err(map_error)?;
        match result.Status().map_err(map_error)? {
            KeyCredentialStatus::Success => result.Credential().map_err(map_error),
            KeyCredentialStatus::NotFound => Err(XSecProtectorError::KeyNotFound),
            status => Err(map_credential_status(status)),
        }
    }

    /// Perform the only unlock operation used by this backend.
    ///
    /// The credential is opened and the challenge is signed for every call.
    /// There is deliberately no in-process key cache or separate yes/no
    /// authorization path: the returned signature is the input to KEK
    /// derivation, so the Windows Hello operation directly gates decryption.
    async fn authorize(&self, challenge: &[u8]) -> XSecProtectorResult<WindowsHelloPrf> {
        require_hello().await?;
        let credential = self.open_credential().await?;
        Self::sign(&credential, challenge).await
    }

    async fn sign(
        credential: &KeyCredential,
        challenge: &[u8],
    ) -> XSecProtectorResult<WindowsHelloPrf> {
        let operation = {
            let input = CryptographicBuffer::CreateFromByteArray(challenge).map_err(map_error)?;
            credential.RequestSignAsync(&input).map_err(map_error)?
        };
        let response = operation.await.map_err(map_error)?;
        match response.Status().map_err(map_error)? {
            KeyCredentialStatus::Success => {}
            status => return Err(map_credential_status(status)),
        }
        let buffer = response.Result().map_err(map_error)?;
        let length = buffer.Length().map_err(map_error)? as usize;
        if length == 0 || length > MAX_SIGNATURE_SIZE {
            return Err(XSecProtectorError::AuthenticationFailed);
        }
        let mut bytes = Array::<u8>::with_len(length);
        if let Err(error) = CryptographicBuffer::CopyToByteArray(&buffer, &mut bytes) {
            bytes.zeroize();
            return Err(map_error(error));
        }
        let prf = WindowsHelloPrf::from_signature(&bytes);
        bytes.zeroize();
        Ok(prf)
    }
}

impl XSecProtector for XSecSystemProtector {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn wrap_key<'a>(&'a self, key: &'a SecretBox<[u8; 32]>) -> XSecProtectorResult<Vec<u8>> {
        let challenge = Challenge::random()?;
        let credential = self.create_credential().await?;
        let result = async {
            let prf = Self::sign(&credential, challenge.as_bytes()).await?;
            crypto::seal_key(key, &self.identity, &challenge, &prf)
        }
        .await;
        if result.is_err() {
            self.delete().await?;
        }
        result
    }

    async fn unwrap_key<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> XSecProtectorResult<SecretBox<[u8; 32]>> {
        let envelope = SystemEnvelope::parse(payload, &self.identity)?;
        let prf = self.authorize(envelope.challenge()).await?;
        envelope.open(&prf)
    }
}

async fn hello_supported() -> XSecProtectorResult<bool> {
    KeyCredentialManager::IsSupportedAsync()
        .map_err(map_error)?
        .await
        .map_err(map_error)
}

async fn require_hello() -> XSecProtectorResult<()> {
    if hello_supported().await? {
        Ok(())
    } else {
        Err(XSecProtectorError::Unsupported)
    }
}

fn map_credential_status(status: KeyCredentialStatus) -> XSecProtectorError {
    match status {
        KeyCredentialStatus::UserCanceled => XSecProtectorError::AuthenticationCancelled,
        KeyCredentialStatus::UserPrefersPassword => XSecProtectorError::UserVerificationRequired,
        KeyCredentialStatus::SecurityDeviceLocked => XSecProtectorError::AuthenticationFailed,
        KeyCredentialStatus::CredentialAlreadyExists => XSecProtectorError::AlreadyExists,
        KeyCredentialStatus::NotFound => XSecProtectorError::KeyNotFound,
        KeyCredentialStatus::UnknownError => XSecProtectorError::NotConfigured,
        _ => XSecProtectorError::Internal,
    }
}

fn map_error(_error: windows::core::Error) -> XSecProtectorError {
    XSecProtectorError::Internal
}

fn is_not_found(error: &windows::core::Error) -> bool {
    matches!(error.code().0 as u32, 0x8009000D | 0x80090016 | 0x80070490)
}
