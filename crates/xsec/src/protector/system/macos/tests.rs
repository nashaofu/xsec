use super::*;
use crate::{
    XSec, XSecError, XSecRevocation, XSecRevoker, XSecStorage, XSecStorageError, XSecStorageResult,
    metadata::Metadata,
};
use std::{cell::RefCell, sync::Arc};

#[test]
fn authentication_errors_remain_distinct() {
    use XSecProtectorError::*;
    assert!(matches!(map_la_error(-12), NotConfigured));
    assert!(matches!(map_la_error(-13), Unavailable));
    assert!(matches!(map_la_error(-2), AuthenticationCancelled));
    assert!(matches!(map_la_error(-1004), UserVerificationRequired));
    assert!(matches!(map_status(-34018), AccessDenied));
}

#[test]
fn ephemeral_security_framework_ecdh_round_trip() {
    let recipient = create_software_private_key().unwrap();
    let ephemeral = create_software_private_key().unwrap();
    let peer = ephemeral.public_key().unwrap();
    let public = export_public_key(&peer).unwrap();
    let shared = raw_ecdh(&recipient, &peer).unwrap();
    let id = new_resource_id().unwrap();
    let identity = hash_identity("account").unwrap();
    let key = SecretBox::new(Box::new([7; KEY_SIZE]));
    let payload = crypto::seal_key(&key, &identity, &id, &[0; 32], &public, &shared).unwrap();
    let parsed = MacosEnvelope::parse(&payload, &identity).unwrap();
    let imported = import_public_key(parsed.ephemeral_public_key()).unwrap();
    let derived = raw_ecdh(&recipient, &imported).unwrap();
    assert!(parsed.open(&derived).unwrap().expose_secret() == key.expose_secret());
}

#[derive(Default)]
struct StoreState {
    bytes: Option<Vec<u8>>,
    fail_load: bool,
    fail_save: bool,
    fail_after_save: bool,
    fail_delete: bool,
    fail_cleanup: bool,
    deletions: Vec<Vec<u8>>,
}
#[derive(Default, Clone)]
struct Store(Arc<Mutex<StoreState>>);

impl XSecStorage for Store {
    async fn load(&self) -> XSecStorageResult<Option<Vec<u8>>> {
        let state = self.0.lock().unwrap();
        if state.fail_load {
            return Err(XSecStorageError::Unavailable);
        }
        Ok(state.bytes.clone())
    }
    async fn save(&self, bytes: &[u8]) -> XSecStorageResult<()> {
        let mut state = self.0.lock().unwrap();
        if state.fail_save {
            return Err(XSecStorageError::Unavailable);
        }
        state.bytes = Some(bytes.to_vec());
        if state.fail_after_save {
            return Err(XSecStorageError::Unavailable);
        }
        Ok(())
    }
    async fn delete(&self) -> XSecStorageResult<()> {
        let mut state = self.0.lock().unwrap();
        if state.fail_delete {
            return Err(XSecStorageError::Unavailable);
        }
        state.bytes = None;
        Ok(())
    }
}

// Tests run on separate current-thread runtimes. Never send synthetic tags
// to the keychain. The ignored hardware test leaves this unset.
thread_local! {
    static OBSERVER: RefCell<Option<Store>> = const { RefCell::new(None) };
}
pub(super) fn record_deletion(tag: &[u8]) -> Option<XSecProtectorResult<()>> {
    OBSERVER.with_borrow(|observer| {
        let mut state = observer.as_ref()?.0.lock().unwrap();
        if let Some(bytes) = &state.bytes {
            let metadata = Metadata::parse(bytes).unwrap();
            assert!(!metadata.protectors.iter().any(|r| r.kind == KIND));
        }
        state.deletions.push(tag.to_vec());
        Some(if state.fail_cleanup {
            Err(XSecProtectorError::AccessDenied)
        } else {
            Ok(())
        })
    })
}

struct Fixture(&'static str, ResourceId);
impl XSecProtector for Fixture {
    fn kind(&self) -> &'static str {
        self.0
    }
    async fn wrap_key<'a>(&'a self, key: &'a SecretBox<[u8; 32]>) -> XSecProtectorResult<Vec<u8>> {
        crypto::seal_key(
            key,
            &hash_identity("account")?,
            &self.1,
            &[0; 32],
            &[4; 65],
            &Zeroizing::new([1; 32]),
        )
    }
    async fn unwrap_key<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> XSecProtectorResult<SecretBox<[u8; 32]>> {
        MacosEnvelope::parse_stored(payload)?.open(&Zeroizing::new([1; 32]))
    }
}

impl XSecRevoker for Fixture {
    fn protector_kind(&self) -> &'static str {
        self.0
    }

    fn prepare_revocation(&self, payload: &[u8]) -> XSecProtectorResult<Option<XSecRevocation>> {
        XSecSystemProtector::new("account")?.prepare_revocation(payload)
    }
}

#[tokio::test]
async fn wrong_identity_keeps_storage_locked_before_keychain_access() {
    let mut x = XSec::new();
    x.load(Store::default()).await.unwrap();
    x.create(&Fixture(KIND, new_resource_id().unwrap()))
        .await
        .unwrap();
    x.lock().unwrap();
    let wrong = XSecSystemProtector::new("other-account").unwrap();
    assert!(matches!(
        x.unlock(&wrong).await,
        Err(XSecError::Protector(XSecProtectorError::KeyInvalidated))
    ));
    assert!(x.is_locked());
}

#[tokio::test]
async fn same_identity_isolated_and_failures_are_retryable() {
    let mut x = XSec::new();
    let store = Store::default();
    OBSERVER.set(Some(store.clone()));
    x.load(store.clone()).await.unwrap();
    x.create(&Fixture("password", [0; 16])).await.unwrap();
    let a = new_resource_id().unwrap();
    let b = new_resource_id().unwrap();
    let tag = |id: &ResourceId| key_tag(&hash_identity("account").unwrap(), Some(id));
    assert_ne!(tag(&a), tag(&b));
    assert_ne!(tag(&a), key_tag(&hash_identity("account").unwrap(), None));
    assert!(!String::from_utf8(tag(&a)).unwrap().contains("account"));

    store.0.lock().unwrap().fail_save = true;
    let Err(XSecError::EnrollmentRollback { source, revocation }) =
        x.add_key_protector_with_revoker(&Fixture(KIND, a)).await
    else {
        panic!("expected an enrollment rollback handle");
    };
    assert!(matches!(*source, XSecError::Storage(_)));
    assert!(store.0.lock().unwrap().deletions.is_empty());
    revocation.revoke().await.unwrap();
    assert_eq!(store.0.lock().unwrap().deletions, vec![tag(&a)]);

    store.0.lock().unwrap().fail_save = false;
    x.add_key_protector(&Fixture(KIND, b)).await.unwrap();
    let revoker = XSecSystemProtector::new("account").unwrap();
    let wrong_identity = XSecSystemProtector::new("other-account").unwrap();
    assert!(matches!(
        x.remove_key_protector(&wrong_identity).await,
        Err(XSecError::Protector(XSecProtectorError::KeyInvalidated))
    ));
    store.0.lock().unwrap().fail_save = true;
    assert!(matches!(
        x.remove_key_protector(&revoker).await,
        Err(XSecError::Storage(_))
    ));
    assert!(x.key_protector_kinds().any(|kind| kind == KIND));
    assert_eq!(store.0.lock().unwrap().deletions, vec![tag(&a)]);

    store.0.lock().unwrap().fail_save = false;
    store.0.lock().unwrap().fail_cleanup = true;
    let removal = x.remove_key_protector(&revoker).await.unwrap();
    assert_eq!(
        x.key_protector_kinds().collect::<Vec<_>>(),
        vec!["password"]
    );
    assert_eq!(store.0.lock().unwrap().deletions, vec![tag(&a)]);
    assert!(matches!(
        removal.revoke().await,
        Err(XSecProtectorError::AccessDenied)
    ));
    drop(x);
    store.0.lock().unwrap().fail_cleanup = false;
    removal.revoke().await.unwrap();
    assert_eq!(
        store.0.lock().unwrap().deletions,
        vec![tag(&a), tag(&b), tag(&b)]
    );
}

#[tokio::test]
async fn uncertain_save_does_not_retire_a_possibly_committed_key() {
    let mut x = XSec::new();
    let store = Store::default();
    OBSERVER.set(Some(store.clone()));
    x.load(store.clone()).await.unwrap();
    x.create(&Fixture("recovery", [0; 16])).await.unwrap();
    store.0.lock().unwrap().fail_after_save = true;
    store.0.lock().unwrap().fail_load = true;
    let p = Fixture(KIND, new_resource_id().unwrap());
    assert!(matches!(
        x.add_key_protector_with_revoker(&p).await,
        Err(XSecError::EnrollmentCommitUncertain(_))
    ));
    assert!(store.0.lock().unwrap().deletions.is_empty());
    store.0.lock().unwrap().fail_load = false;
    let mut reloaded = XSec::new();
    reloaded.load(store).await.unwrap();
    reloaded.unlock(&p).await.unwrap();
}

#[tokio::test]
async fn destroy_after_reloading_with_a_different_protector() {
    let store = Store::default();
    OBSERVER.set(Some(store.clone()));
    let recovery = Fixture("recovery", [0; 16]);
    let id = new_resource_id().unwrap();
    let mut original = XSec::new();
    original.load(store.clone()).await.unwrap();
    original.create(&Fixture(KIND, id)).await.unwrap();
    original.add_key_protector(&recovery).await.unwrap();
    drop(original);

    let mut x = XSec::new();
    x.load(store.clone()).await.unwrap();
    let revoker = XSecSystemProtector::new("account").unwrap();
    assert!(matches!(
        x.destroy_with_revokers(&[&revoker]).await,
        Err(XSecError::Locked)
    ));
    x.unlock(&recovery).await.unwrap();
    let pending = x.destroy_with_revokers(&[&revoker]).await.unwrap();
    assert!(x.is_destroyed());
    assert!(store.0.lock().unwrap().deletions.is_empty());
    let [revocation] = pending.as_slice() else {
        panic!("expected one revocation")
    };
    revocation.revoke().await.unwrap();
    let tag = key_tag(&hash_identity("account").unwrap(), Some(&id));
    assert_eq!(store.0.lock().unwrap().deletions, vec![tag]);
}

#[tokio::test]
async fn failed_sync_after_commit_keeps_the_persisted_resource() {
    let mut x = XSec::new();
    let store = Store::default();
    OBSERVER.set(Some(store.clone()));
    x.load(store.clone()).await.unwrap();
    store.0.lock().unwrap().fail_after_save = true;
    let p = Fixture(KIND, new_resource_id().unwrap());
    assert!(matches!(
        x.create_with_revoker(&p).await,
        Err(XSecError::EnrollmentCommitUncertain(_))
    ));
    assert!(store.0.lock().unwrap().deletions.is_empty());
    let mut reloaded = XSec::new();
    reloaded.load(store).await.unwrap();
    reloaded.unlock(&p).await.unwrap();
}

#[tokio::test]
async fn destroy_commits_and_drops_dek_before_cleanup() {
    let mut x = XSec::new();
    let store = Store::default();
    OBSERVER.set(Some(store.clone()));
    x.load(store.clone()).await.unwrap();
    x.create(&Fixture(KIND, new_resource_id().unwrap()))
        .await
        .unwrap();
    let revoker = XSecSystemProtector::new("account").unwrap();
    store.0.lock().unwrap().fail_delete = true;
    assert!(matches!(
        x.destroy_with_revokers(&[&revoker]).await,
        Err(XSecError::Storage(_))
    ));
    assert!(store.0.lock().unwrap().deletions.is_empty());
    store.0.lock().unwrap().fail_delete = false;
    store.0.lock().unwrap().fail_cleanup = true;
    let pending = x.destroy_with_revokers(&[&revoker]).await.unwrap();
    assert!(x.is_destroyed());
    assert!(matches!(x.encrypt(&[]), Err(XSecError::Destroyed)));
    let [revocation] = pending.as_slice() else {
        panic!("expected one revocation")
    };
    assert!(matches!(
        revocation.revoke().await,
        Err(XSecProtectorError::AccessDenied)
    ));
    store.0.lock().unwrap().fail_cleanup = false;
    revocation.revoke().await.unwrap();
    assert_eq!(store.0.lock().unwrap().deletions.len(), 2);
}

#[tokio::test]
#[ignore = "requires configured Touch ID and access to the data protection keychain"]
async fn touch_id_isolates_two_enrollments_and_reopens_storage() {
    let protector = XSecSystemProtector::new("xsec-macos-test").unwrap();
    protector.check_availability().await.unwrap();
    let mut first = XSec::new();
    first.load(Store::default()).await.unwrap();
    first.create(&protector).await.unwrap();
    let mut second = XSec::new();
    second.load(Store::default()).await.unwrap();
    second.create(&protector).await.unwrap();
    let encrypted = second.encrypt(b"test").unwrap();
    for operation in first.destroy_with_revokers(&[&protector]).await.unwrap() {
        operation.revoke().await.unwrap();
    }
    let mut reopened = XSec::new();
    reopened.load(second.into_storage().unwrap()).await.unwrap();
    let restored = XSecSystemProtector::new("xsec-macos-test").unwrap();
    reopened.unlock(&restored).await.unwrap();
    assert!(reopened.decrypt(&encrypted).unwrap().as_slice() == b"test");
    for operation in reopened.destroy_with_revokers(&[&restored]).await.unwrap() {
        operation.revoke().await.unwrap();
    }
}
