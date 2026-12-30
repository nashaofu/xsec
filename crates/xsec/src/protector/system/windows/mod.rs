mod crypto;

use self::crypto::{Challenge, Identity, ResourceId, SystemEnvelope, WindowsHelloPrf};
use super::{KIND, hash_identity};
use crate::{XSecProtector, XSecProtectorError, XSecProtectorResult};
use secrecy::SecretBox;
use std::sync::atomic::{AtomicBool, Ordering};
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

const CREDENTIAL_PREFIX: &str = "xsec-system-";
const MAX_SIGNATURE_SIZE: usize = 16 * 1024;

pub struct XSecSystemProtector {
    identity: [u8; 32],
    resource_id: ResourceId,
    credential_name: String,
    enrolled: AtomicBool,
}

impl XSecSystemProtector {
    pub fn new(identity: impl Into<String>) -> XSecProtectorResult<Self> {
        let identity = hash_identity(&identity.into())?;
        let mut resource_id = [0; 16];
        getrandom::fill(&mut resource_id).map_err(|_| XSecProtectorError::Internal)?;
        Ok(Self::from_parts(identity, resource_id))
    }

    fn from_parts(identity: Identity, resource_id: ResourceId) -> Self {
        Self {
            enrolled: AtomicBool::new(false),
            credential_name: format!("{CREDENTIAL_PREFIX}{}", hex(&resource_id)),
            identity,
            resource_id,
        }
    }

    pub async fn check_availability(&self) -> XSecProtectorResult<()> {
        if hello_supported().await? {
            Ok(())
        } else {
            Err(XSecProtectorError::Unsupported)
        }
    }

    /// Delete the key enrolled by this instance.
    pub async fn delete(&self) -> XSecProtectorResult<()> {
        if !self.enrolled.load(Ordering::Acquire) {
            return Err(XSecProtectorError::KeyNotFound);
        }
        self.delete_credential().await
    }

    // Registration can fail after credential creation but before enrollment.
    async fn delete_credential(&self) -> XSecProtectorResult<()> {
        let name = HSTRING::from(&self.credential_name);
        match KeyCredentialManager::DeleteAsync(&name)
            .map_err(map_error)?
            .await
        {
            Ok(()) => Ok(()),
            Err(error) if is_not_found(&error) => Ok(()),
            Err(error) => Err(map_error(error)),
        }
    }

    async fn create_credential(&self) -> XSecProtectorResult<KeyCredential> {
        require_hello().await?;
        let result = KeyCredentialManager::RequestCreateAsync(
            &HSTRING::from(&self.credential_name),
            KeyCredentialCreationOption::FailIfExists,
        )
        .map_err(map_error)?
        .await
        .map_err(map_error)?;
        match result.Status().map_err(map_error)? {
            KeyCredentialStatus::Success => result.Credential().map_err(map_error),
            KeyCredentialStatus::CredentialAlreadyExists => Err(XSecProtectorError::Incompatible),
            status => Err(map_credential_status(status)),
        }
    }

    async fn open_credential(&self) -> XSecProtectorResult<KeyCredential> {
        let result = KeyCredentialManager::OpenAsync(&HSTRING::from(&self.credential_name))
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
        if self.enrolled.load(Ordering::Acquire) {
            return Err(XSecProtectorError::Incompatible);
        }
        let challenge = Challenge::random()?;
        let credential = self.create_credential().await?;
        let result = async {
            let prf = Self::sign(&credential, challenge.as_bytes()).await?;
            crypto::seal_key(key, &self.identity, &self.resource_id, &challenge, &prf)
        }
        .await;
        if result.is_ok() {
            self.enrolled.store(true, Ordering::Release);
        } else {
            self.delete_credential().await?;
        }
        result
    }

    async fn unwrap_key<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> XSecProtectorResult<SecretBox<[u8; 32]>> {
        let envelope = SystemEnvelope::parse(payload, &self.identity)?;
        let recipient = Self::from_parts(self.identity, *envelope.resource_id());
        let prf = recipient.authorize(envelope.challenge()).await?;
        envelope.open(&prf)
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(DIGITS[(byte >> 4) as usize] as char);
        result.push(DIGITS[(byte & 15) as usize] as char);
    }
    result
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
        KeyCredentialStatus::CredentialAlreadyExists => XSecProtectorError::NotConfigured,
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

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::{ExposeSecret, SecretBox};

    #[test]
    fn identity_is_not_exposed_in_credential_name() {
        let protector = XSecSystemProtector::new("account/secret-name").unwrap();
        assert!(protector.credential_name.starts_with(CREDENTIAL_PREFIX));
        assert!(!protector.credential_name.contains("account"));
    }

    /// Manual Windows security/runtime test. It intentionally produces two
    /// Windows Hello prompts and is ignored in normal CI.
    #[tokio::test]
    #[ignore = "requires an interactive Windows Hello configuration"]
    async fn windows_hello_signature_is_stable_for_persistent_challenge() {
        let protector = XSecSystemProtector::new("xsec-manual-signature-stability-test").unwrap();
        let credential = protector.create_credential().await.unwrap();
        let challenge = [11u8; 16];
        let first = XSecSystemProtector::sign(&credential, &challenge)
            .await
            .unwrap();
        let second = XSecSystemProtector::sign(&credential, &challenge)
            .await
            .unwrap();
        let stable = first == second;
        protector.delete_credential().await.unwrap();
        assert!(stable, "Windows Hello signatures were not deterministic");
    }

    /// Manual Windows security/runtime test. It exercises the complete
    /// enrollment and unlock path, including the user-verification prompt.
    #[tokio::test]
    #[ignore = "requires an interactive Windows Hello configuration"]
    async fn windows_hello_wrap_and_unwrap_round_trip() {
        let protector = XSecSystemProtector::new("xsec-manual-round-trip-test").unwrap();

        let expected = SecretBox::new(Box::new([0x5a; 32]));
        let payload = protector.wrap_key(&expected).await.unwrap();
        let restored = protector.unwrap_key(&payload).await.unwrap();

        assert_eq!(restored.expose_secret(), expected.expose_secret());
        protector.delete().await.unwrap();
    }

    /// Manual Windows security/runtime test. Deleting the credential must
    /// invalidate the persisted envelope; the backend must not recreate a
    /// credential or use a cached key during unlock.
    #[tokio::test]
    #[ignore = "requires an interactive Windows Hello configuration"]
    async fn windows_hello_credential_reset_invalidates_payload() {
        let protector = XSecSystemProtector::new("xsec-manual-reset-test").unwrap();

        let key = SecretBox::new(Box::new([0xa5; 32]));
        let payload = protector.wrap_key(&key).await.unwrap();
        protector.delete().await.unwrap();

        assert!(matches!(
            protector.unwrap_key(&payload).await,
            Err(XSecProtectorError::KeyNotFound)
        ));
    }

    /// Manual Windows security/runtime test. A signature from an unrelated
    /// input cannot replace the Windows Hello operation that gates unwrap.
    #[tokio::test]
    #[ignore = "requires an interactive Windows Hello configuration"]
    async fn windows_hello_direct_bypass_cannot_unwrap_payload() {
        let protector = XSecSystemProtector::new("xsec-manual-bypass-test").unwrap();

        let key = SecretBox::new(Box::new([0x3c; 32]));
        let payload = protector.wrap_key(&key).await.unwrap();
        let envelope = crypto::SystemEnvelope::parse(&payload, &protector.identity).unwrap();
        let attacker_prf = WindowsHelloPrf::from_signature(b"unrelated-signature");

        assert!(matches!(
            envelope.open(&attacker_prf),
            Err(XSecProtectorError::AuthenticationFailed)
        ));
        protector.delete().await.unwrap();
    }
}
