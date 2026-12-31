mod crypto;

use std::{ffi::c_void, future::Future, pin::Pin, ptr, sync::Mutex};

use crate::protector::{XSecEnrollment, XSecEnrollmentResource};

use core_foundation::{
    base::{CFTypeRef, TCFType, ToVoid},
    boolean::CFBoolean,
    data::CFData,
    dictionary::CFMutableDictionary,
    error::{CFError, CFErrorRef},
    number::CFNumber,
    string::CFStringRef,
};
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
        errSecDuplicateItem as ERR_SEC_DUPLICATE, errSecItemNotFound as ERR_SEC_ITEM_NOT_FOUND,
        errSecSuccess as ERR_SEC_SUCCESS,
    },
    item::{
        kSecAttrAccessControl, kSecAttrIsPermanent, kSecAttrKeyClass, kSecAttrKeyClassPrivate,
        kSecAttrKeyClassPublic, kSecAttrKeySizeInBits, kSecAttrKeyType,
        kSecAttrKeyTypeECSECPrimeRandom, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave, kSecClass,
        kSecClassKey, kSecMatchLimit, kSecPrivateKeyAttrs, kSecReturnRef,
        kSecUseAuthenticationContext, kSecUseDataProtectionKeychain, kSecValueRef,
    },
    key::{
        Algorithm, SecKeyCopyKeyExchangeResult, SecKeyCreateWithData, SecKeyIsAlgorithmSupported,
        kSecKeyOperationTypeKeyExchange,
    },
    keychain_item::{SecItemCopyMatching, SecItemDelete},
};
use sha2::{Digest, Sha256};
use tokio::task::spawn_blocking;
use zeroize::Zeroizing;

use self::crypto::{Identity, MacosEnvelope, PublicKey, SharedSecret};
use super::{KIND, hash_identity, key_name};
use crate::{XSecProtector, XSecProtectorError, XSecProtectorResult};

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

// Keychain tags are search attributes, not unique constraints. Serialize
// check/create and deletion here. Other processes must coordinate by identity.
static KEY_CHANGES: Mutex<()> = Mutex::new(());

// If wrapping fails or the receiver disappears, release only this new key.
struct PendingKey(Option<SecKey>);
impl PendingKey {
    fn rollback(&mut self) -> XSecProtectorResult<()> {
        let Some(key) = self.0.take() else {
            return Ok(());
        };
        let query = CFMutableDictionary::from_CFType_pairs(&[
            (unsafe { kSecValueRef }.to_void(), key.to_void()),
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
}

impl XSecEnrollmentResource for PendingKey {
    fn commit(&mut self) {
        self.0 = None;
    }

    fn rollback(&mut self) -> Pin<Box<dyn Future<Output = XSecProtectorResult<()>> + Send + '_>> {
        let mut pending = PendingKey(self.0.take());
        Box::pin(async move {
            spawn_blocking(move || pending.rollback())
                .await
                .map_err(|_| XSecProtectorError::Internal)?
        })
    }
}

impl Drop for PendingKey {
    fn drop(&mut self) {
        // A dropped future has no receiver for cleanup errors.
        let _ = self.rollback();
    }
}

/// Run asynchronous operations inside a Tokio runtime. Keychain and Secure
/// Enclave calls execute on its blocking thread pool.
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
        spawn_blocking(|| {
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
        .map_err(|_| XSecProtectorError::Internal)?
    }

    /// Delete the current key named by this identity, even after restart.
    /// Serialize changes to this name, including across processes.
    pub async fn delete(&self) -> XSecProtectorResult<()> {
        let key_name = self.key_name.clone();
        spawn_blocking(move || {
            let _guard = KEY_CHANGES
                .lock()
                .map_err(|_| XSecProtectorError::Internal)?;
            delete_keys(&key_name)
        })
        .await
        .map_err(|_| XSecProtectorError::Internal)?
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
        let identity = self.identity;
        let key_name = self.key_name.clone();
        let key = SecretBox::new(Box::new(*key.expose_secret()));

        let (payload, pending) = spawn_blocking(move || {
            let guard = KEY_CHANGES
                .lock()
                .map_err(|_| XSecProtectorError::Internal)?;
            match open_private_key(&key_name) {
                Ok(_) => return Err(XSecProtectorError::AlreadyExists),
                Err(XSecProtectorError::KeyNotFound) => (),
                Err(error) => return Err(error),
            }
            let created = create_private_key(Some(&key_name))?;
            let mut pending = PendingKey(Some(created.clone()));
            drop(guard);
            let result = (|| {
                let recipient_private_key = open_private_key(&key_name)?;
                let recipient_public_key = recipient_private_key
                    .public_key()
                    .ok_or(XSecProtectorError::Internal)?;
                let recipient_public_bytes = export_public_key(&recipient_public_key)?;
                let created_public = created.public_key().ok_or(XSecProtectorError::Internal)?;
                if export_public_key(&created_public)? != recipient_public_bytes {
                    return Err(XSecProtectorError::AlreadyExists);
                }
                let recipient_key_hash: [u8; 32] = Sha256::digest(recipient_public_bytes).into();

                let ephemeral_private_key = create_software_private_key()?;
                let ephemeral_public_key = ephemeral_private_key
                    .public_key()
                    .ok_or(XSecProtectorError::Internal)?;
                let ephemeral_public_bytes = export_public_key(&ephemeral_public_key)?;
                let shared_secret = raw_ecdh(&recipient_private_key, &ephemeral_public_key)?;

                crypto::seal_key(
                    &key,
                    &identity,
                    &recipient_key_hash,
                    &ephemeral_public_bytes,
                    &shared_secret,
                )
            })();
            match result {
                Ok(payload) => Ok((payload, pending)),
                Err(enrollment) => match pending.rollback() {
                    Ok(()) => Err(enrollment),
                    Err(rollback) => Err(XSecProtectorError::EnrollmentRollbackFailed {
                        enrollment: Box::new(enrollment),
                        rollback: Box::new(rollback),
                    }),
                },
            }
        })
        .await
        .map_err(|_| XSecProtectorError::Internal)??;
        Ok(XSecEnrollment::with_resource(payload, pending))
    }

    async fn unwrap_key<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> XSecProtectorResult<SecretBox<[u8; KEY_SIZE]>> {
        let envelope = MacosEnvelope::parse(payload, &self.identity)?;
        let key_name = self.key_name.clone();
        let recipient_key_hash = *envelope.recipient_key_hash();
        let ephemeral_public_key = *envelope.ephemeral_public_key();
        let payload = payload.to_vec();
        let identity = self.identity;

        spawn_blocking(move || {
            let private_key = match open_private_key(&key_name) {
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
        .map_err(|_| XSecProtectorError::Internal)?
    }
}

fn create_private_key(key_name: Option<&str>) -> XSecProtectorResult<SecKey> {
    let access_control = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
        kSecAccessControlPrivateKeyUsage | kSecAccessControlBiometryCurrentSet,
    )
    .map_err(map_security_error)?;
    let permanent = CFBoolean::from(key_name.is_some());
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
    if let Some(key_name_data) = key_name.map(|name| CFData::from_buffer(name.as_bytes())) {
        private_attributes.add(
            &unsafe { kSecAttrApplicationTag }.to_void(),
            &key_name_data.to_void(),
        );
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

fn open_private_key(key_name: &str) -> XSecProtectorResult<SecKey> {
    let key_name_data = CFData::from_buffer(key_name.as_bytes());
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
        (
            unsafe { kSecAttrApplicationTag }.to_void(),
            key_name_data.to_void(),
        ),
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

fn delete_keys(key_name: &str) -> XSecProtectorResult<()> {
    let key_name_data = CFData::from_buffer(key_name.as_bytes());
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
        (
            unsafe { kSecAttrApplicationTag }.to_void(),
            key_name_data.to_void(),
        ),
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
        ERR_SEC_DUPLICATE => XSecProtectorError::AlreadyExists,
        ERR_SEC_ITEM_NOT_FOUND => XSecProtectorError::KeyNotFound,
        ERR_SEC_INTERACTION_NOT_ALLOWED => XSecProtectorError::UserVerificationRequired,
        ERR_SEC_MISSING_ENTITLEMENT => XSecProtectorError::AccessDenied,
        ERR_SEC_NOT_AVAILABLE | ERR_SEC_PARAM => XSecProtectorError::Unavailable,
        _ => XSecProtectorError::Internal,
    }
}
