use super::*;
use crate::{XSec, XSecError, XSecStorage, XSecStorageError, XSecStorageResult};
use std::sync::{Arc, Mutex};

#[test]
fn names_are_stable_and_scoped_to_identity() {
    let first = XSecSystemProtector::new("account").unwrap();
    let second = XSecSystemProtector::new("account").unwrap();
    let other = XSecSystemProtector::new("other").unwrap();
    assert_eq!(
        first.key_name,
        "xsec:system-protector-9af211329b2fc82e5efe906062c730082819b23fe8394bc435e0b1bf0458eb54"
    );
    assert_eq!(first.key_name, second.key_name);
    assert_ne!(first.key_name, other.key_name);
    assert!(matches!(
        map_status(-25299),
        XSecProtectorError::AlreadyExists
    ));
}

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
    let identity = hash_identity("account").unwrap();
    let key = SecretBox::new(Box::new([7; KEY_SIZE]));
    let payload = crypto::seal_key(&key, &identity, &[0; 32], &public, &shared).unwrap();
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
    deletions: Vec<String>,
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

#[tokio::test]
async fn unlock_verifies_metadata_before_allowing_access() {
    let store = Store::default();
    let mut x = XSec::new();
    x.load(store.clone()).await.unwrap();
    x.create(&Fixture(KIND)).await.unwrap();
    x.lock().unwrap();
    let protector = Fixture(KIND);
    let mut corrupted = store.load().await.unwrap().unwrap();
    *corrupted.last_mut().unwrap() ^= 1;
    let bad = Store::default();
    bad.save(&corrupted).await.unwrap();
    let mut invalid = XSec::new();
    invalid.load(bad).await.unwrap();
    assert!(matches!(
        invalid.unlock(&protector).await,
        Err(XSecError::Corrupted)
    ));
    x.unlock(&protector).await.unwrap();
    assert!(store.0.lock().unwrap().deletions.is_empty());
}

impl Store {
    async fn record_deletion(&self) -> XSecProtectorResult<()> {
        let mut xsec = XSec::new();
        xsec.load(self.clone()).await.unwrap();
        let has_system_record = xsec.key_protector_kinds().any(|kind| kind == KIND);
        let mut state = self.0.lock().unwrap();
        assert!(!has_system_record);
        state
            .deletions
            .push(XSecSystemProtector::new("account")?.key_name);
        if state.fail_cleanup {
            Err(XSecProtectorError::AccessDenied)
        } else {
            Ok(())
        }
    }
}

struct Fixture(&'static str);
impl XSecProtector for Fixture {
    fn kind(&self) -> &'static str {
        self.0
    }
    async fn wrap_key<'a>(&'a self, key: &'a SecretBox<[u8; 32]>) -> XSecProtectorResult<Vec<u8>> {
        crypto::seal_key(
            key,
            &hash_identity("account")?,
            &[0; 32],
            &[4; 65],
            &Zeroizing::new([1; 32]),
        )
    }
    async fn unwrap_key<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> XSecProtectorResult<SecretBox<[u8; 32]>> {
        MacosEnvelope::parse(payload, &hash_identity("account")?)?.open(&Zeroizing::new([1; 32]))
    }
}

#[tokio::test]
async fn wrong_identity_keeps_storage_locked_before_keychain_access() {
    let mut x = XSec::new();
    x.load(Store::default()).await.unwrap();
    x.create(&Fixture(KIND)).await.unwrap();
    x.lock().unwrap();
    let wrong = XSecSystemProtector::new("other-account").unwrap();
    assert!(matches!(
        x.unlock(&wrong).await,
        Err(XSecError::Protector(XSecProtectorError::KeyInvalidated))
    ));
    assert!(x.is_locked());
}

#[tokio::test]
async fn same_identity_reuses_name_and_failures_are_retryable() {
    let mut x = XSec::new();
    let store = Store::default();
    x.load(store.clone()).await.unwrap();
    x.create(&Fixture("password")).await.unwrap();
    let key_name = XSecSystemProtector::new("account").unwrap().key_name;
    assert!(!key_name.contains("account"));

    store.0.lock().unwrap().fail_save = true;
    let failed = Fixture(KIND);
    assert!(matches!(
        x.add_key_protector(&failed).await,
        Err(XSecError::Storage(_))
    ));
    assert!(store.0.lock().unwrap().deletions.is_empty());
    store.record_deletion().await.unwrap();
    assert_eq!(store.0.lock().unwrap().deletions, vec![key_name.clone()]);

    store.0.lock().unwrap().fail_save = false;
    x.add_key_protector(&Fixture(KIND)).await.unwrap();
    let revoker = Fixture(KIND);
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
    assert_eq!(store.0.lock().unwrap().deletions, vec![key_name.clone()]);

    store.0.lock().unwrap().fail_save = false;
    store.0.lock().unwrap().fail_cleanup = true;
    x.remove_key_protector(&revoker).await.unwrap();
    assert_eq!(
        x.key_protector_kinds().collect::<Vec<_>>(),
        vec!["password"]
    );
    assert_eq!(store.0.lock().unwrap().deletions, vec![key_name.clone()]);
    assert!(matches!(
        store.record_deletion().await,
        Err(XSecProtectorError::AccessDenied)
    ));
    drop(x);
    store.0.lock().unwrap().fail_cleanup = false;
    store.record_deletion().await.unwrap();
    assert_eq!(store.0.lock().unwrap().deletions, vec![key_name; 3]);
}

#[tokio::test]
async fn failed_registration_leaves_deletion_to_the_caller() {
    let store = Store::default();
    let mut x = XSec::new();
    x.load(store.clone()).await.unwrap();
    let protector = Fixture(KIND);
    store.0.lock().unwrap().fail_save = true;
    store.0.lock().unwrap().fail_cleanup = true;
    assert!(matches!(
        x.create(&protector).await,
        Err(XSecError::Storage(_))
    ));
    assert!(!x.is_initialized());
    assert!(store.0.lock().unwrap().deletions.is_empty());
    assert!(matches!(
        store.record_deletion().await,
        Err(XSecProtectorError::AccessDenied)
    ));
    store.0.lock().unwrap().fail_cleanup = false;
    store.record_deletion().await.unwrap();
    assert_eq!(store.0.lock().unwrap().deletions.len(), 2);
}

#[tokio::test]
async fn uncertain_save_does_not_retire_a_possibly_committed_key() {
    let mut x = XSec::new();
    let store = Store::default();
    x.load(store.clone()).await.unwrap();
    x.create(&Fixture("recovery")).await.unwrap();
    store.0.lock().unwrap().fail_after_save = true;
    store.0.lock().unwrap().fail_load = true;
    let p = Fixture(KIND);
    assert!(matches!(
        x.add_key_protector(&p).await,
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
    let recovery = Fixture("recovery");
    let mut original = XSec::new();
    original.load(store.clone()).await.unwrap();
    original.create(&Fixture(KIND)).await.unwrap();
    original.add_key_protector(&recovery).await.unwrap();
    drop(original);

    let mut x = XSec::new();
    x.load(store.clone()).await.unwrap();
    let revoker = Fixture(KIND);
    assert!(matches!(
        x.remove_key_protector(&revoker).await,
        Err(XSecError::Locked)
    ));
    x.unlock(&recovery).await.unwrap();
    x.remove_key_protector(&revoker).await.unwrap();
    x.destroy().await.unwrap();
    assert!(x.is_destroyed());
    assert!(store.0.lock().unwrap().deletions.is_empty());
    store.record_deletion().await.unwrap();
    assert_eq!(
        store.0.lock().unwrap().deletions,
        vec![XSecSystemProtector::new("account").unwrap().key_name]
    );
}

#[tokio::test]
async fn failed_sync_after_commit_keeps_the_persisted_resource() {
    let mut x = XSec::new();
    let store = Store::default();
    x.load(store.clone()).await.unwrap();
    store.0.lock().unwrap().fail_after_save = true;
    let p = Fixture(KIND);
    assert!(matches!(
        x.create(&p).await,
        Err(XSecError::EnrollmentCommitUncertain(_))
    ));
    assert!(store.0.lock().unwrap().deletions.is_empty());
    let mut reloaded = XSec::new();
    reloaded.load(store).await.unwrap();
    reloaded.unlock(&p).await.unwrap();
}

#[tokio::test]
async fn destroy_leaves_platform_key_deletion_to_the_caller() {
    let mut x = XSec::new();
    let store = Store::default();
    x.load(store.clone()).await.unwrap();
    x.create(&Fixture(KIND)).await.unwrap();
    let revoker = Fixture(KIND);
    x.lock().unwrap();
    x.unlock(&revoker).await.unwrap();
    store.0.lock().unwrap().fail_delete = true;
    assert!(matches!(x.destroy().await, Err(XSecError::Storage(_))));
    assert!(store.0.lock().unwrap().deletions.is_empty());
    store.0.lock().unwrap().fail_delete = false;
    store.0.lock().unwrap().fail_cleanup = true;
    x.destroy().await.unwrap();
    assert!(x.is_destroyed());
    assert!(matches!(x.encrypt(&[]), Err(XSecError::Destroyed)));
    assert!(store.load().await.unwrap().is_none());
    assert!(store.0.lock().unwrap().deletions.is_empty());
    assert!(matches!(
        store.record_deletion().await,
        Err(XSecProtectorError::AccessDenied)
    ));
    x.destroy().await.unwrap();
    assert_eq!(store.0.lock().unwrap().deletions.len(), 1);
    drop(x);
    store.0.lock().unwrap().fail_cleanup = false;
    store.record_deletion().await.unwrap();
    assert_eq!(store.0.lock().unwrap().deletions.len(), 2);
}

#[tokio::test]
#[ignore = "requires configured Touch ID and access to the data protection keychain"]
async fn touch_id_rejects_duplicate_and_deletes_after_reopen() {
    let mut suffix = [0; 16];
    getrandom::fill(&mut suffix).unwrap();
    let name = format!("xsec-macos-test-{suffix:x?}");
    let protector = XSecSystemProtector::new(&name).unwrap();
    protector.check_availability().await.unwrap();
    let store = Store::default();
    let mut first = XSec::new();
    first.load(store.clone()).await.unwrap();
    first.create(&protector).await.unwrap();
    let encrypted = first.encrypt(b"test").unwrap();
    drop(protector);
    let restored = XSecSystemProtector::new(&name).unwrap();
    let mut second = XSec::new();
    second.load(Store::default()).await.unwrap();
    assert!(matches!(
        second.create(&restored).await,
        Err(XSecError::Protector(XSecProtectorError::AlreadyExists))
    ));
    let mut reopened = XSec::new();
    reopened.load(first.into_storage().unwrap()).await.unwrap();
    reopened.unlock(&restored).await.unwrap();
    assert!(reopened.decrypt(&encrypted).unwrap().as_slice() == b"test");
    let saved = store.load().await.unwrap().unwrap();
    restored.delete().await.unwrap();
    restored.delete().await.unwrap();
    assert_eq!(store.load().await.unwrap().unwrap(), saved);
    reopened.destroy().await.unwrap();
}

#[test]
#[ignore = "requires configured Touch ID and access to the data protection keychain"]
fn enrollment_rollback_deletes_only_the_created_key() {
    let mut suffix = [0; 16];
    getrandom::fill(&mut suffix).unwrap();
    let identity = format!("xsec-macos-rollback-{suffix:x?}");
    let name = key_name(&identity);
    let other_name = key_name(&format!("{identity}-other"));

    // Both guards also clean up on assertion failure.
    let mut pending = PendingKey(Some(create_private_key(Some(&name)).unwrap()));
    let mut other = PendingKey(Some(create_private_key(Some(&other_name)).unwrap()));

    pending.rollback().unwrap();
    assert!(matches!(
        open_private_key(&name),
        Err(XSecProtectorError::KeyNotFound)
    ));
    assert!(open_private_key(&other_name).is_ok());
    other.rollback().unwrap();
}
