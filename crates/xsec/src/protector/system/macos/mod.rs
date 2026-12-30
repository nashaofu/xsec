mod crypto;

use std::{ffi::c_void, ptr, sync::Mutex, thread};

use core_foundation::{
    base::{CFTypeRef, TCFType, ToVoid},
    boolean::CFBoolean,
    data::CFData,
    dictionary::CFMutableDictionary,
    error::{CFError, CFErrorRef},
    number::CFNumber,
    string::CFStringRef,
};
use futures_channel::oneshot;
use objc2::{ClassType, msg_send, rc::Retained};
use objc2_foundation::NSString;
use objc2_local_authentication::{LAContext, LAPolicy};
use secrecy::{ExposeSecret, SecretBox};
use security_framework::{
    access_control::{ProtectionMode, SecAccessControl},
    key::SecKey,
};
use security_framework_sys::{
    access_control::{kSecAccessControlBiometryCurrentSet, kSecAccessControlPrivateKeyUsage},
    base::{
        SecKeyRef, errSecAuthFailed as ERR_SEC_AUTH_FAILED,
        errSecItemNotFound as ERR_SEC_ITEM_NOT_FOUND, errSecSuccess as ERR_SEC_SUCCESS,
    },
    item::{
        kSecAttrAccessControl, kSecAttrIsPermanent, kSecAttrKeyClass, kSecAttrKeyClassPrivate,
        kSecAttrKeyClassPublic, kSecAttrKeySizeInBits, kSecAttrKeyType,
        kSecAttrKeyTypeECSECPrimeRandom, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave, kSecClass,
        kSecClassKey, kSecMatchLimit, kSecPrivateKeyAttrs, kSecReturnRef,
        kSecUseAuthenticationContext, kSecUseDataProtectionKeychain,
    },
    key::{
        Algorithm, SecKeyCopyKeyExchangeResult, SecKeyCreateWithData, SecKeyIsAlgorithmSupported,
        kSecKeyOperationTypeKeyExchange,
    },
    keychain_item::{SecItemCopyMatching, SecItemDelete},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use self::crypto::{Identity, MacosEnvelope, PublicKey, ResourceId, SharedSecret};
use super::{KIND, hash_identity};
use crate::{XSecProtector, XSecProtectorError, XSecProtectorResult};

const KEY_PREFIX: &str = "xsec-system-";
const AUTHENTICATION_REASON: &str = "Unlock encrypted data";
const KEY_SIZE: usize = 32;
const PUBLIC_KEY_SIZE: usize = 65;
const ERR_SEC_PARAM: i32 = -50;
const ERR_SEC_USER_CANCELED: i32 = -128;
const ERR_SEC_NOT_AVAILABLE: i32 = -25291;
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;
const LA_ERROR_DOMAIN: &str = "com.apple.LocalAuthentication";
const LA_ERROR_AUTHENTICATION_FAILED: i32 = -1;
const LA_ERROR_USER_CANCEL: i32 = -2;
const LA_ERROR_USER_FALLBACK: i32 = -3;
const LA_ERROR_SYSTEM_CANCEL: i32 = -4;
const LA_ERROR_PASSCODE_NOT_SET: i32 = -5;
const LA_ERROR_BIOMETRY_NOT_AVAILABLE: i32 = -6;
const LA_ERROR_BIOMETRY_NOT_ENROLLED: i32 = -7;
const LA_ERROR_BIOMETRY_LOCKOUT: i32 = -8;
const LA_ERROR_APP_CANCEL: i32 = -9;
const LA_ERROR_BIOMETRY_NOT_PAIRED: i32 = -12;
const LA_ERROR_BIOMETRY_DISCONNECTED: i32 = -13;
const LA_ERROR_NOT_INTERACTIVE: i32 = -1004;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecAttrApplicationTag: CFStringRef;
    static kSecMatchLimitOne: CFStringRef;
}

// Only a single, known enrollment may be deleted through the handle.
// XSec always reconstructs its cleanup handle from verified metadata.
#[derive(Clone, Copy)]
enum Binding {
    Unbound,
    Owned(ResourceId),
    Multiple,
}

fn key_tag(identity: &Identity, resource: Option<&ResourceId>) -> Vec<u8> {
    match resource {
        Some(id) => format!("{KEY_PREFIX}macos-v2-{}", hex(id)),
        None => format!("{KEY_PREFIX}{}", hex(identity)),
    }
    .into_bytes()
}

fn new_resource_id() -> XSecProtectorResult<ResourceId> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| XSecProtectorError::Internal)?;
    Ok(id)
}

// If wrapping fails or the receiver disappears, release only this new key.
struct PendingKey(Option<Vec<u8>>);
impl Drop for PendingKey {
    fn drop(&mut self) {
        if let Some(tag) = self.0.take() {
            let _ = delete_keys(&tag);
        }
    }
}

pub struct XSecSystemProtector {
    identity: Identity,
    binding: Mutex<Binding>,
}

impl XSecSystemProtector {
    pub fn new(identity: impl Into<String>) -> XSecProtectorResult<Self> {
        Ok(Self {
            identity: hash_identity(&identity.into())?,
            binding: Mutex::new(Binding::Unbound),
        })
    }

    pub(super) fn revocation_target(&self, payload: &[u8]) -> XSecProtectorResult<Option<Self>> {
        let envelope = MacosEnvelope::parse(payload, &self.identity)?;
        // Legacy keys can belong to multiple stores sharing an identity.
        Ok(envelope.resource_id().map(|id| Self {
            identity: *envelope.identity(),
            binding: Mutex::new(Binding::Owned(*id)),
        }))
    }

    pub async fn check_availability(&self) -> XSecProtectorResult<()> {
        let _ = self;
        run_blocking(|| {
            let context = authentication_context();
            unsafe {
                context.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
            }
            .map_err(|error| map_la_error(error.code() as i32))?;

            let key = create_private_key(None)?;
            if unsafe {
                SecKeyIsAlgorithmSupported(
                    key.as_concrete_TypeRef(),
                    kSecKeyOperationTypeKeyExchange,
                    Algorithm::ECDHKeyExchangeStandard.into(),
                ) == 0
            } {
                return Err(XSecProtectorError::Unsupported);
            }
            Ok(())
        })
        .await
    }

    /// Delete the single resource enrolled by this instance. A fresh instance
    /// owns nothing. For multiple enrollments use the authenticated XSec APIs.
    pub async fn delete(&self) -> XSecProtectorResult<()> {
        let binding = *self
            .binding
            .lock()
            .map_err(|_| XSecProtectorError::Internal)?;
        let id = match binding {
            Binding::Owned(id) => id,
            Binding::Unbound => return Ok(()),
            Binding::Multiple => return Err(XSecProtectorError::Unsupported),
        };
        let tag = key_tag(&self.identity, Some(&id));
        #[cfg(test)]
        if let Some(result) = tests::record_deletion(&tag) {
            return result;
        }
        run_blocking(move || delete_keys(&tag)).await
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
        let identity = self.identity;
        let id = new_resource_id()?;
        let tag = key_tag(&identity, Some(&id));
        let key = SecretBox::new(Box::new(*key.expose_secret()));

        let (payload, mut pending) = run_blocking(move || {
            let created = create_private_key(Some(&tag))?;
            let pending = PendingKey(Some(tag.clone()));
            drop(created);
            let recipient_private_key = open_private_key(&tag)?;
            let recipient_public_key = recipient_private_key
                .public_key()
                .ok_or(XSecProtectorError::Internal)?;
            let recipient_public_bytes = export_public_key(&recipient_public_key)?;
            let recipient_key_hash: [u8; 32] = Sha256::digest(recipient_public_bytes).into();

            let ephemeral_private_key = create_software_private_key()?;
            let ephemeral_public_key = ephemeral_private_key
                .public_key()
                .ok_or(XSecProtectorError::Internal)?;
            let ephemeral_public_bytes = export_public_key(&ephemeral_public_key)?;
            let shared_secret = raw_ecdh(&recipient_private_key, &ephemeral_public_key)?;

            let payload = crypto::seal_key(
                &key,
                &identity,
                &id,
                &recipient_key_hash,
                &ephemeral_public_bytes,
                &shared_secret,
            )?;
            Ok((payload, pending))
        })
        .await?;
        let mut binding = self
            .binding
            .lock()
            .map_err(|_| XSecProtectorError::Internal)?;
        *binding = match *binding {
            Binding::Unbound => Binding::Owned(id),
            _ => Binding::Multiple,
        };
        pending.0 = None;
        Ok(payload)
    }

    async fn unwrap_key<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> XSecProtectorResult<SecretBox<[u8; KEY_SIZE]>> {
        let envelope = MacosEnvelope::parse(payload, &self.identity)?;
        let key_tag = key_tag(&self.identity, envelope.resource_id());
        let recipient_key_hash = *envelope.recipient_key_hash();
        let ephemeral_public_key = *envelope.ephemeral_public_key();
        let payload = payload.to_vec();
        let identity = self.identity;

        run_blocking(move || {
            let private_key = match open_private_key(&key_tag) {
                Err(XSecProtectorError::KeyNotFound) => {
                    return Err(XSecProtectorError::KeyInvalidated);
                }
                result => result?,
            };
            let public_key = private_key
                .public_key()
                .ok_or(XSecProtectorError::Internal)?;
            let actual_key_hash: [u8; 32] = Sha256::digest(export_public_key(&public_key)?).into();
            if actual_key_hash != recipient_key_hash {
                return Err(XSecProtectorError::KeyInvalidated);
            }

            let ephemeral_public_key = import_public_key(&ephemeral_public_key)?;
            let shared_secret = raw_ecdh(&private_key, &ephemeral_public_key)?;
            MacosEnvelope::parse(&payload, &identity)?.open(&shared_secret)
        })
        .await
    }
}

fn create_private_key(key_tag: Option<&[u8]>) -> XSecProtectorResult<SecKey> {
    let access_control = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
        kSecAccessControlPrivateKeyUsage | kSecAccessControlBiometryCurrentSet,
    )
    .map_err(map_security_error)?;
    let permanent = CFBoolean::from(key_tag.is_some());
    let mut private_attributes = CFMutableDictionary::from_CFType_pairs(&[
        (
            unsafe { kSecAttrIsPermanent }.to_void(),
            permanent.to_void(),
        ),
        (
            unsafe { kSecAttrAccessControl }.to_void(),
            access_control.to_void(),
        ),
    ]);
    let tag = key_tag.map(CFData::from_buffer);
    if let Some(tag) = &tag {
        private_attributes.add(&unsafe { kSecAttrApplicationTag }.to_void(), &tag.to_void());
    }

    let key_size = CFNumber::from(256);
    let attributes = CFMutableDictionary::from_CFType_pairs(&[
        (
            unsafe { kSecAttrKeyType }.to_void(),
            unsafe { kSecAttrKeyTypeECSECPrimeRandom }.to_void(),
        ),
        (
            unsafe { kSecAttrKeySizeInBits }.to_void(),
            key_size.to_void(),
        ),
        (
            unsafe { kSecAttrTokenID }.to_void(),
            unsafe { kSecAttrTokenIDSecureEnclave }.to_void(),
        ),
        (
            unsafe { kSecUseDataProtectionKeychain }.to_void(),
            CFBoolean::true_value().to_void(),
        ),
        (
            unsafe { kSecPrivateKeyAttrs }.to_void(),
            private_attributes.to_void(),
        ),
    ]);

    #[allow(deprecated)]
    SecKey::generate(attributes.to_immutable()).map_err(map_cf_error)
}

fn create_software_private_key() -> XSecProtectorResult<SecKey> {
    let key_size = CFNumber::from(256);
    let attributes = CFMutableDictionary::from_CFType_pairs(&[
        (
            unsafe { kSecAttrKeyType }.to_void(),
            unsafe { kSecAttrKeyTypeECSECPrimeRandom }.to_void(),
        ),
        (
            unsafe { kSecAttrKeySizeInBits }.to_void(),
            key_size.to_void(),
        ),
    ]);

    #[allow(deprecated)]
    SecKey::generate(attributes.to_immutable()).map_err(map_cf_error)
}

fn open_private_key(key_tag: &[u8]) -> XSecProtectorResult<SecKey> {
    let tag = CFData::from_buffer(key_tag);
    let key_size = CFNumber::from(256);
    let mut query = CFMutableDictionary::from_CFType_pairs(&[
        (
            unsafe { kSecClass }.to_void(),
            unsafe { kSecClassKey }.to_void(),
        ),
        (
            unsafe { kSecAttrKeyClass }.to_void(),
            unsafe { kSecAttrKeyClassPrivate }.to_void(),
        ),
        (
            unsafe { kSecAttrKeyType }.to_void(),
            unsafe { kSecAttrKeyTypeECSECPrimeRandom }.to_void(),
        ),
        (
            unsafe { kSecAttrKeySizeInBits }.to_void(),
            key_size.to_void(),
        ),
        (
            unsafe { kSecAttrTokenID }.to_void(),
            unsafe { kSecAttrTokenIDSecureEnclave }.to_void(),
        ),
        (unsafe { kSecAttrApplicationTag }.to_void(), tag.to_void()),
        (
            unsafe { kSecUseDataProtectionKeychain }.to_void(),
            CFBoolean::true_value().to_void(),
        ),
        (
            unsafe { kSecReturnRef }.to_void(),
            CFBoolean::true_value().to_void(),
        ),
        (
            unsafe { kSecMatchLimit }.to_void(),
            unsafe { kSecMatchLimitOne }.to_void(),
        ),
    ]);
    let context = authentication_context();
    let reason = NSString::from_str(AUTHENTICATION_REASON);
    unsafe {
        context.setLocalizedReason(&reason);
    }
    let context = Retained::as_ptr(&context).cast::<c_void>();
    query.add(&unsafe { kSecUseAuthenticationContext }.to_void(), &context);

    let mut result: CFTypeRef = ptr::null();
    let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
    if status != ERR_SEC_SUCCESS {
        return Err(map_status(status));
    }
    if result.is_null() {
        return Err(XSecProtectorError::KeyNotFound);
    }
    Ok(unsafe { SecKey::wrap_under_create_rule(result as SecKeyRef) })
}

fn authentication_context() -> Retained<LAContext> {
    unsafe { msg_send![LAContext::class(), new] }
}

fn delete_keys(key_tag: &[u8]) -> XSecProtectorResult<()> {
    let tag = CFData::from_buffer(key_tag);
    let key_size = CFNumber::from(256);
    let query = CFMutableDictionary::from_CFType_pairs(&[
        (
            unsafe { kSecClass }.to_void(),
            unsafe { kSecClassKey }.to_void(),
        ),
        (
            unsafe { kSecAttrKeyClass }.to_void(),
            unsafe { kSecAttrKeyClassPrivate }.to_void(),
        ),
        (
            unsafe { kSecAttrKeyType }.to_void(),
            unsafe { kSecAttrKeyTypeECSECPrimeRandom }.to_void(),
        ),
        (
            unsafe { kSecAttrKeySizeInBits }.to_void(),
            key_size.to_void(),
        ),
        (
            unsafe { kSecAttrTokenID }.to_void(),
            unsafe { kSecAttrTokenIDSecureEnclave }.to_void(),
        ),
        (unsafe { kSecAttrApplicationTag }.to_void(), tag.to_void()),
        (
            unsafe { kSecUseDataProtectionKeychain }.to_void(),
            CFBoolean::true_value().to_void(),
        ),
    ]);
    match unsafe { SecItemDelete(query.as_concrete_TypeRef()) } {
        ERR_SEC_SUCCESS | ERR_SEC_ITEM_NOT_FOUND => Ok(()),
        status => Err(map_status(status)),
    }
}

fn export_public_key(key: &SecKey) -> XSecProtectorResult<PublicKey> {
    let bytes = key
        .external_representation()
        .ok_or(XSecProtectorError::Internal)?;
    let bytes = bytes.bytes();
    if bytes.len() != PUBLIC_KEY_SIZE || bytes[0] != 4 {
        return Err(XSecProtectorError::Internal);
    }
    bytes.try_into().map_err(|_| XSecProtectorError::Internal)
}

fn import_public_key(bytes: &PublicKey) -> XSecProtectorResult<SecKey> {
    if bytes[0] != 4 {
        return Err(XSecProtectorError::InvalidData);
    }
    let data = CFData::from_buffer(bytes);
    let key_size = CFNumber::from(256);
    let attributes = CFMutableDictionary::from_CFType_pairs(&[
        (
            unsafe { kSecAttrKeyType }.to_void(),
            unsafe { kSecAttrKeyTypeECSECPrimeRandom }.to_void(),
        ),
        (
            unsafe { kSecAttrKeyClass }.to_void(),
            unsafe { kSecAttrKeyClassPublic }.to_void(),
        ),
        (
            unsafe { kSecAttrKeySizeInBits }.to_void(),
            key_size.to_void(),
        ),
    ]);
    let mut error: CFErrorRef = ptr::null_mut();
    let key = unsafe {
        SecKeyCreateWithData(
            data.as_concrete_TypeRef(),
            attributes.as_concrete_TypeRef(),
            &mut error,
        )
    };
    if key.is_null() {
        return Err(take_cf_error(error));
    }
    if !error.is_null() {
        drop(unsafe { CFError::wrap_under_create_rule(error) });
    }
    Ok(unsafe { SecKey::wrap_under_create_rule(key) })
}

fn raw_ecdh(private_key: &SecKey, public_key: &SecKey) -> XSecProtectorResult<SharedSecret> {
    let algorithm = Algorithm::ECDHKeyExchangeStandard.into();
    if unsafe {
        SecKeyIsAlgorithmSupported(
            private_key.as_concrete_TypeRef(),
            kSecKeyOperationTypeKeyExchange,
            algorithm,
        ) == 0
    } {
        return Err(XSecProtectorError::Unsupported);
    }

    let parameters = CFMutableDictionary::<*const c_void, *const c_void>::new();
    let mut error: CFErrorRef = ptr::null_mut();
    let result = unsafe {
        SecKeyCopyKeyExchangeResult(
            private_key.as_concrete_TypeRef(),
            algorithm,
            public_key.as_concrete_TypeRef(),
            parameters.as_concrete_TypeRef(),
            &mut error,
        )
    };
    if result.is_null() {
        return Err(take_cf_error(error));
    }
    if !error.is_null() {
        drop(unsafe { CFError::wrap_under_create_rule(error) });
    }

    let data = unsafe { CFData::wrap_under_create_rule(result) };
    let bytes = Zeroizing::new(data.to_vec());
    if bytes.len() != KEY_SIZE {
        return Err(XSecProtectorError::Internal);
    }
    let mut shared_secret = Zeroizing::new([0; KEY_SIZE]);
    shared_secret.copy_from_slice(&bytes);
    Ok(shared_secret)
}

async fn run_blocking<T, F>(operation: F) -> XSecProtectorResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> XSecProtectorResult<T> + Send + 'static,
{
    let (sender, receiver) = oneshot::channel();
    thread::Builder::new()
        .name("xsec-macos-system-protector".to_owned())
        .spawn(move || {
            let _ = sender.send(operation());
        })
        .map_err(map_protector_error)?;
    receiver.await.map_err(|_| XSecProtectorError::Internal)?
}

fn take_cf_error(error: CFErrorRef) -> XSecProtectorError {
    if error.is_null() {
        XSecProtectorError::Internal
    } else {
        map_cf_error(unsafe { CFError::wrap_under_create_rule(error) })
    }
}

fn map_cf_error(error: CFError) -> XSecProtectorError {
    let code = error.code() as i32;
    if error.domain() == LA_ERROR_DOMAIN {
        return map_la_error(code);
    }
    map_status(code)
}

fn map_la_error(code: i32) -> XSecProtectorError {
    match code {
        LA_ERROR_USER_CANCEL
        | LA_ERROR_USER_FALLBACK
        | LA_ERROR_SYSTEM_CANCEL
        | LA_ERROR_APP_CANCEL => XSecProtectorError::AuthenticationCancelled,
        LA_ERROR_BIOMETRY_NOT_PAIRED
        | LA_ERROR_PASSCODE_NOT_SET
        | LA_ERROR_BIOMETRY_NOT_AVAILABLE
        | LA_ERROR_BIOMETRY_NOT_ENROLLED => XSecProtectorError::NotConfigured,
        LA_ERROR_BIOMETRY_DISCONNECTED => XSecProtectorError::Unavailable,
        LA_ERROR_NOT_INTERACTIVE => XSecProtectorError::UserVerificationRequired,
        LA_ERROR_AUTHENTICATION_FAILED | LA_ERROR_BIOMETRY_LOCKOUT => {
            XSecProtectorError::AuthenticationFailed
        }
        _ => XSecProtectorError::Internal,
    }
}

fn map_security_error(error: security_framework::base::Error) -> XSecProtectorError {
    map_status(error.code())
}

fn map_status(status: i32) -> XSecProtectorError {
    match status {
        ERR_SEC_USER_CANCELED => XSecProtectorError::AuthenticationCancelled,
        ERR_SEC_AUTH_FAILED => XSecProtectorError::AuthenticationFailed,
        ERR_SEC_ITEM_NOT_FOUND => XSecProtectorError::KeyNotFound,
        ERR_SEC_INTERACTION_NOT_ALLOWED => XSecProtectorError::UserVerificationRequired,
        ERR_SEC_MISSING_ENTITLEMENT => XSecProtectorError::AccessDenied,
        ERR_SEC_NOT_AVAILABLE | ERR_SEC_PARAM => XSecProtectorError::Unavailable,
        _ => XSecProtectorError::Internal,
    }
}

fn map_protector_error(
    _error: impl std::error::Error + Send + Sync + 'static,
) -> XSecProtectorError {
    XSecProtectorError::Internal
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

#[cfg(test)]
mod tests;
