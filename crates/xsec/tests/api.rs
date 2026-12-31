use secrecy::{ExposeSecret, SecretBox};
use std::{
    future::{Future, pending, poll_fn},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
};
#[cfg(feature = "file-storage")]
use xsec::XSecFileStorage;
#[cfg(all(
    feature = "system-protector",
    not(any(target_os = "linux", target_os = "macos", target_os = "windows"))
))]
use xsec::XSecSystemProtector;
use xsec::{
    XSec, XSecError, XSecProtector, XSecProtectorError, XSecProtectorResult, XSecStatus,
    XSecStorage, XSecStorageError, XSecStorageResult,
};
#[derive(Clone, Default)]
struct Mem(Arc<Mutex<Option<Vec<u8>>>>);
impl XSecStorage for Mem {
    async fn load(&self) -> XSecStorageResult<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().clone())
    }
    async fn save(&self, b: &[u8]) -> XSecStorageResult<()> {
        *self.0.lock().unwrap() = Some(b.to_vec());
        Ok(())
    }
    async fn delete(&self) -> XSecStorageResult<()> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}
struct P(&'static str, u8);
impl XSecProtector for P {
    fn kind(&self) -> &'static str {
        self.0
    }
    async fn wrap_key<'a>(&'a self, k: &'a SecretBox<[u8; 32]>) -> XSecProtectorResult<Vec<u8>> {
        Ok(k.expose_secret().iter().map(|x| x ^ self.1).collect())
    }
    async fn unwrap_key<'a>(&'a self, b: &'a [u8]) -> XSecProtectorResult<SecretBox<[u8; 32]>> {
        let v: [u8; 32] = b
            .iter()
            .map(|x| x ^ self.1)
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| XSecProtectorError::AuthenticationFailed)?;
        Ok(SecretBox::new(Box::new(v)))
    }
}

struct RevocableProtector(Arc<AtomicUsize>);

impl XSecProtector for RevocableProtector {
    fn kind(&self) -> &'static str {
        "vendor.key"
    }

    async fn wrap_key(&self, key: &SecretBox<[u8; 32]>) -> XSecProtectorResult<Vec<u8>> {
        P(self.kind(), 11).wrap_key(key).await
    }

    async fn unwrap_key(&self, payload: &[u8]) -> XSecProtectorResult<SecretBox<[u8; 32]>> {
        P(self.kind(), 11).unwrap_key(payload).await
    }
}

impl RevocableProtector {
    async fn delete(&self) -> XSecProtectorResult<()> {
        match self.0.fetch_add(1, Ordering::Relaxed) {
            0 => Err(XSecProtectorError::Unavailable),
            _ => Ok(()),
        }
    }
}

#[tokio::test]
async fn custom_revocation_can_be_retried_after_dropping_xsec() {
    let storage = Mem::default();
    let recovery = P("recovery", 7);
    let mut xsec = XSec::new();
    xsec.load(storage.clone()).await.unwrap();
    xsec.create(&recovery).await.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let protector = RevocableProtector(calls.clone());
    xsec.add_key_protector(&protector).await.unwrap();
    xsec.remove_key_protector(&protector).await.unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    drop(xsec);

    let mut reopened = XSec::new();
    reopened.load(storage).await.unwrap();
    reopened.unlock(&recovery).await.unwrap();
    assert!(reopened.key_protector_kinds().eq(["recovery"]));
    assert!(matches!(
        protector.delete().await,
        Err(XSecProtectorError::Unavailable)
    ));
    protector.delete().await.unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

struct FailingProtector;
impl XSecProtector for FailingProtector {
    fn kind(&self) -> &'static str {
        "failing"
    }

    async fn wrap_key<'a>(&'a self, _key: &'a SecretBox<[u8; 32]>) -> XSecProtectorResult<Vec<u8>> {
        Err(XSecProtectorError::Internal)
    }

    async fn unwrap_key<'a>(
        &'a self,
        _payload: &'a [u8],
    ) -> XSecProtectorResult<SecretBox<[u8; 32]>> {
        Err(XSecProtectorError::Internal)
    }
}

struct PendingProtector(&'static str);
impl XSecProtector for PendingProtector {
    fn kind(&self) -> &'static str {
        self.0
    }

    async fn wrap_key<'a>(&'a self, _key: &'a SecretBox<[u8; 32]>) -> XSecProtectorResult<Vec<u8>> {
        pending().await
    }

    async fn unwrap_key<'a>(
        &'a self,
        _payload: &'a [u8],
    ) -> XSecProtectorResult<SecretBox<[u8; 32]>> {
        pending().await
    }
}

#[derive(Clone, Default)]
struct FailingDeleteStorage(Mem);
impl XSecStorage for FailingDeleteStorage {
    async fn load(&self) -> XSecStorageResult<Option<Vec<u8>>> {
        self.0.load().await
    }

    async fn save(&self, bytes: &[u8]) -> XSecStorageResult<()> {
        self.0.save(bytes).await
    }

    async fn delete(&self) -> XSecStorageResult<()> {
        Err(XSecStorageError::Unavailable)
    }
}

async fn poll_pending_once<F: Future>(mut future: Pin<&mut F>) {
    poll_fn(|context| {
        assert!(future.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn lifecycle() {
    let s = Mem::default();
    let p = P("test", 7);
    let mut x = XSec::new();
    x.load(s.clone()).await.unwrap();
    assert!(!x.is_initialized());
    x.create(&p).await.unwrap();
    let c = x.encrypt_with_aad(b"hello", b"id").unwrap();
    assert_eq!(x.decrypt_with_aad(&c, b"id").unwrap().as_slice(), b"hello");
    x.lock().unwrap();
    assert!(matches!(x.decrypt(&c), Err(XSecError::Locked)));
    let mut y = XSec::new();
    y.load(s).await.unwrap();
    y.unlock(&p).await.unwrap();
    assert_eq!(y.decrypt_with_aad(&c, b"id").unwrap().as_slice(), b"hello");
}

#[tokio::test]
async fn add_key_protector_error_preserves_unlocked_state() {
    let mut xsec = XSec::new();
    xsec.load(Mem::default()).await.unwrap();
    xsec.create(&P("test", 7)).await.unwrap();

    assert!(matches!(
        xsec.add_key_protector(&FailingProtector).await,
        Err(XSecError::Protector(XSecProtectorError::Internal))
    ));
    assert_eq!(xsec.status(), XSecStatus::Unlocked);
    assert!(xsec.encrypt(b"still unlocked").is_ok());
}

#[tokio::test]
async fn cancelling_protector_operations_preserves_state() {
    let mut creating = XSec::new();
    creating.load(Mem::default()).await.unwrap();
    let pending = PendingProtector("test");
    let mut operation = Box::pin(creating.create(&pending));
    poll_pending_once(operation.as_mut()).await;
    drop(operation);
    assert_eq!(creating.status(), XSecStatus::Uninitialized);

    let storage = Mem::default();
    let protector = P("test", 7);
    let mut unlocked = XSec::new();
    unlocked.load(storage.clone()).await.unwrap();
    unlocked.create(&protector).await.unwrap();

    let pending_add = PendingProtector("pending");
    let mut add = Box::pin(unlocked.add_key_protector(&pending_add));
    poll_pending_once(add.as_mut()).await;
    drop(add);
    assert_eq!(unlocked.status(), XSecStatus::Unlocked);

    assert!(matches!(
        unlocked
            .replace_key_protector("test", &PendingProtector("test"))
            .await,
        Err(XSecError::ProtectorChangeRequiresKeyRotation)
    ));
    assert_eq!(unlocked.status(), XSecStatus::Unlocked);

    unlocked.lock().unwrap();
    let pending_unlock = PendingProtector("test");
    let mut unlock = Box::pin(unlocked.unlock(&pending_unlock));
    poll_pending_once(unlock.as_mut()).await;
    drop(unlock);
    assert_eq!(unlocked.status(), XSecStatus::Locked);
}

#[tokio::test]
async fn destroy_error_preserves_unlocked_state() {
    let mut xsec = XSec::new();
    xsec.load(FailingDeleteStorage::default()).await.unwrap();
    xsec.create(&P("test", 7)).await.unwrap();

    assert!(matches!(
        xsec.destroy().await,
        Err(XSecError::Storage(XSecStorageError::Unavailable))
    ));
    assert_eq!(xsec.status(), XSecStatus::Unlocked);
    assert!(xsec.encrypt(b"still unlocked").is_ok());
}

#[cfg(feature = "file-storage")]
#[tokio::test]
async fn file_storage_holds_an_exclusive_lock_for_its_lifetime() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("storage");

    let mut first = XSec::new();
    first.load(XSecFileStorage::new(&path)).await.unwrap();
    first.create(&P("test", 7)).await.unwrap();

    let mut second = XSec::new();
    assert!(matches!(
        second.load(XSecFileStorage::new(&path)).await,
        Err(XSecError::Storage(XSecStorageError::Conflict))
    ));

    drop(first);
    second.load(XSecFileStorage::new(&path)).await.unwrap();
}

#[tokio::test]
async fn rejects_protector_replacement_without_data_key_rotation() {
    let storage = Mem::default();
    let old = P("password", 7);
    let new = P("password", 11);
    let mut xsec = XSec::new();
    xsec.load(storage.clone()).await.unwrap();
    xsec.create(&old).await.unwrap();
    let ciphertext = xsec.encrypt(b"secret").unwrap();

    assert!(matches!(
        xsec.replace_key_protector("password", &new).await,
        Err(XSecError::ProtectorChangeRequiresKeyRotation)
    ));

    let mut reloaded = XSec::new();
    reloaded.load(storage).await.unwrap();
    reloaded.unlock(&old).await.unwrap();
    assert_eq!(reloaded.decrypt(&ciphertext).unwrap().as_slice(), b"secret");
}

#[tokio::test]
async fn custom_protectors_survive_reload_without_implicit_revocation() {
    let storage = Mem::default();
    let mut xsec = XSec::new();
    xsec.load(storage.clone()).await.unwrap();
    xsec.create(&P("vendor.z", 1)).await.unwrap();
    xsec.add_key_protector(&P("vendor.a", 2)).await.unwrap();
    assert!(matches!(
        xsec.add_key_protector(&P("vendor.a", 3)).await,
        Err(XSecError::ProtectorAlreadyExists)
    ));
    drop(xsec);

    let mut reloaded = XSec::new();
    reloaded.load(storage.clone()).await.unwrap();
    reloaded.unlock(&P("vendor.a", 2)).await.unwrap();
    assert!(matches!(
        reloaded.remove_key_protector(&P("vendor.z", 3)).await,
        Err(XSecError::Corrupted)
    ));
    assert!(reloaded.key_protector_kinds().eq(["vendor.a", "vendor.z"]));
    reloaded
        .remove_key_protector(&P("vendor.z", 1))
        .await
        .unwrap();
    assert!(reloaded.key_protector_kinds().eq(["vendor.a"]));
    reloaded.destroy().await.unwrap();
    assert!(storage.load().await.unwrap().is_none());
}

#[tokio::test]
async fn removing_password_preserves_recovery_and_does_not_revoke_backups() {
    let storage = Mem::default();
    let mut xsec = XSec::new();
    xsec.load(storage.clone()).await.unwrap();
    let password = P("password", 7);
    let recovery = P("recovery", 11);
    xsec.create(&password).await.unwrap();
    xsec.add_key_protector(&recovery).await.unwrap();
    let backup = Mem::default();
    backup
        .save(&storage.load().await.unwrap().unwrap())
        .await
        .unwrap();
    xsec.remove_key_protector(&password).await.unwrap();
    xsec.lock().unwrap();
    assert!(matches!(
        xsec.unlock(&password).await,
        Err(XSecError::ProtectorNotFound)
    ));
    xsec.unlock(&recovery).await.unwrap();
    let mut old = XSec::new();
    old.load(backup).await.unwrap();
    old.unlock(&password).await.unwrap();
}

#[tokio::test]
async fn replace_key_protector_rejects_an_occupied_kind() {
    let storage = Mem::default();
    let password = P("password", 7);
    let system = P("system", 11);
    let mut xsec = XSec::new();
    xsec.load(storage).await.unwrap();
    xsec.create(&password).await.unwrap();
    xsec.add_key_protector(&system).await.unwrap();

    assert!(matches!(
        xsec.replace_key_protector("password", &P("system", 13))
            .await,
        Err(XSecError::ProtectorChangeRequiresKeyRotation)
    ));
    assert_eq!(xsec.status(), XSecStatus::Unlocked);
    assert_eq!(
        xsec.key_protector_kinds().collect::<Vec<_>>(),
        vec!["password", "system"]
    );
}

#[tokio::test]
async fn generic_unlock_requires_a_configured_protector_kind() {
    let storage = Mem::default();
    let mut initialized = XSec::new();
    initialized.load(storage.clone()).await.unwrap();
    initialized.create(&P("test", 7)).await.unwrap();

    let mut locked = XSec::new();
    locked.load(storage).await.unwrap();

    assert!(matches!(
        locked.unlock(&P("system", 8)).await,
        Err(XSecError::ProtectorNotFound)
    ));
}

#[test]
fn status_reports_empty() {
    let xsec: XSec<Mem> = XSec::new();
    assert_eq!(xsec.status(), XSecStatus::Empty);
}

#[cfg(all(
    feature = "system-protector",
    not(any(target_os = "linux", target_os = "macos", target_os = "windows"))
))]
#[tokio::test]
async fn system_protector_is_explicitly_unavailable_without_a_backend() {
    let protector = XSecSystemProtector::new("stable-storage-id").unwrap();
    assert_eq!(protector.kind(), "system");
    assert!(matches!(
        protector.check_availability().await,
        Err(XSecProtectorError::Unavailable)
    ));
}

#[tokio::test]
async fn locked_destroy_preserves_storage_until_authenticated() {
    let storage = Mem::default();
    let p = P("password", 7);
    let mut xsec = XSec::new();
    xsec.load(storage.clone()).await.unwrap();
    xsec.create(&p).await.unwrap();
    xsec.lock().unwrap();
    assert!(matches!(xsec.destroy().await, Err(XSecError::Locked)));
    assert!(storage.load().await.unwrap().is_some());

    let mut reloaded = XSec::new();
    reloaded.load(storage.clone()).await.unwrap();
    assert!(reloaded.unlock(&P("password", 8)).await.is_err());
    assert!(matches!(reloaded.destroy().await, Err(XSecError::Locked)));
    reloaded.unlock(&p).await.unwrap();
    reloaded.destroy().await.unwrap();
    assert!(storage.load().await.unwrap().is_none());
    assert!(reloaded.is_destroyed());
    reloaded.destroy().await.unwrap();
}

#[cfg(feature = "system-protector")]
#[test]
fn system_identity_limit_is_in_utf8_bytes_and_never_panics() {
    assert!(xsec::XSecSystemProtector::new("é".repeat(2048)).is_ok());
    assert!(matches!(
        xsec::XSecSystemProtector::new("é".repeat(2048) + "a"),
        Err(XSecProtectorError::InvalidData)
    ));
}

#[cfg(feature = "system-protector")]
#[tokio::test]
async fn system_unlock_requires_a_valid_record() {
    let protector = xsec::XSecSystemProtector::new("project-id").unwrap();
    let mut x = XSec::new();
    x.load(Mem::default()).await.unwrap();
    x.create(&P("password", 7)).await.unwrap();
    x.lock().unwrap();
    assert!(matches!(
        x.unlock(&protector).await,
        Err(XSecError::ProtectorNotFound)
    ));
    x.unlock(&P("password", 7)).await.unwrap();
    x.add_key_protector(&P("system", 8)).await.unwrap();
    x.lock().unwrap();
    assert!(x.unlock(&protector).await.is_err());
    assert!(matches!(x.destroy().await, Err(XSecError::Locked)));
    x.unlock(&P("password", 7)).await.unwrap();
}

#[derive(Clone, Default)]
struct CommitFaultStorage {
    metadata: Mem,
    save_fault: Arc<AtomicUsize>,
    cancel_safe: bool,
}

const FAIL_BEFORE_SAVE: usize = 1;
const FAIL_AFTER_SAVE: usize = 2;
const PAUSE_BEFORE_SAVE: usize = 3;
const PAUSE_AFTER_SAVE: usize = 4;

impl XSecStorage for CommitFaultStorage {
    fn mutations_cancel_safely(&self) -> bool {
        self.cancel_safe
    }

    async fn load(&self) -> XSecStorageResult<Option<Vec<u8>>> {
        self.metadata.load().await
    }

    async fn save(&self, bytes: &[u8]) -> XSecStorageResult<()> {
        let fault = self.save_fault.swap(0, Ordering::SeqCst);
        match fault {
            FAIL_BEFORE_SAVE => return Err(XSecStorageError::Unavailable),
            PAUSE_BEFORE_SAVE => pending::<()>().await,
            _ => {}
        }
        self.metadata.save(bytes).await?;
        match fault {
            FAIL_AFTER_SAVE => Err(XSecStorageError::Unavailable),
            PAUSE_AFTER_SAVE => pending().await,
            _ => Ok(()),
        }
    }

    async fn delete(&self) -> XSecStorageResult<()> {
        self.metadata.delete().await
    }
}

#[tokio::test]
async fn uncertain_removal_prevents_saving_the_old_protector_list() {
    let storage = CommitFaultStorage::default();
    let recovery = P("recovery", 1);
    let removed = P("removed", 2);
    let added = P("added", 3);
    let mut xsec = XSec::new();
    xsec.load(storage.clone()).await.unwrap();
    xsec.create(&recovery).await.unwrap();
    xsec.add_key_protector(&removed).await.unwrap();

    storage.save_fault.store(FAIL_AFTER_SAVE, Ordering::SeqCst);
    assert!(matches!(
        xsec.remove_key_protector(&removed).await,
        Err(XSecError::MetadataCommitUncertain(_))
    ));
    assert!(xsec.requires_reload());
    assert!(matches!(
        xsec.add_key_protector(&added).await,
        Err(XSecError::ReloadRequired)
    ));

    let mut reloaded = XSec::new();
    reloaded.load(xsec.into_storage().unwrap()).await.unwrap();
    reloaded.unlock(&recovery).await.unwrap();
    reloaded.add_key_protector(&added).await.unwrap();
    reloaded.lock().unwrap();
    assert!(matches!(
        reloaded.unlock(&removed).await,
        Err(XSecError::ProtectorNotFound)
    ));
}

struct ProvisioningProtector(AtomicUsize);

struct PendingResource<'a>(&'a AtomicUsize);

impl xsec::protector::XSecEnrollmentResource for PendingResource<'_> {
    fn commit(&mut self) {
        self.0.store(2, Ordering::SeqCst);
    }

    fn rollback(&mut self) -> Pin<Box<dyn Future<Output = XSecProtectorResult<()>> + Send + '_>> {
        Box::pin(async move {
            self.0.store(0, Ordering::SeqCst);
            Ok(())
        })
    }
}

impl Drop for PendingResource<'_> {
    fn drop(&mut self) {
        let _ = self
            .0
            .compare_exchange(1, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
}

impl XSecProtector for ProvisioningProtector {
    fn kind(&self) -> &'static str {
        "provisioned"
    }

    async fn wrap_key(&self, key: &SecretBox<[u8; 32]>) -> XSecProtectorResult<Vec<u8>> {
        Ok(self.prepare_enrollment(key).await?.into_committed_payload())
    }

    async fn prepare_enrollment<'a>(
        &'a self,
        key: &'a SecretBox<[u8; 32]>,
    ) -> XSecProtectorResult<xsec::protector::XSecEnrollment<'a>> {
        self.0
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| XSecProtectorError::AlreadyExists)?;
        Ok(xsec::protector::XSecEnrollment::with_resource(
            P(self.kind(), 3).wrap_key(key).await?,
            PendingResource(&self.0),
        ))
    }

    async fn unwrap_key(&self, payload: &[u8]) -> XSecProtectorResult<SecretBox<[u8; 32]>> {
        if self.0.load(Ordering::SeqCst) == 0 {
            return Err(XSecProtectorError::KeyNotFound);
        }
        P(self.kind(), 3).unwrap_key(payload).await
    }
}

#[tokio::test]
async fn failed_or_cancelled_enrollment_before_commit_rolls_back() {
    let storage = CommitFaultStorage {
        cancel_safe: true,
        ..Default::default()
    };
    let protector = ProvisioningProtector(AtomicUsize::new(0));
    let mut xsec = XSec::new();
    xsec.load(storage.clone()).await.unwrap();

    storage.save_fault.store(FAIL_BEFORE_SAVE, Ordering::SeqCst);
    assert!(matches!(
        xsec.create(&protector).await,
        Err(XSecError::Storage(_))
    ));
    assert_eq!(protector.0.load(Ordering::SeqCst), 0);

    storage
        .save_fault
        .store(PAUSE_BEFORE_SAVE, Ordering::SeqCst);
    let mut create = Box::pin(xsec.create(&protector));
    poll_pending_once(create.as_mut()).await;
    assert_eq!(protector.0.load(Ordering::SeqCst), 1);
    drop(create);
    assert_eq!(protector.0.load(Ordering::SeqCst), 0);
    assert!(!xsec.requires_reload());
    assert!(storage.load().await.unwrap().is_none());
    xsec.create(&protector).await.unwrap();
    assert_eq!(protector.0.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn cancelled_enrollment_with_a_possible_commit_preserves_the_key() {
    let storage = CommitFaultStorage::default();
    let protector = ProvisioningProtector(AtomicUsize::new(0));
    let mut xsec = XSec::new();
    xsec.load(storage.clone()).await.unwrap();
    storage.save_fault.store(PAUSE_AFTER_SAVE, Ordering::SeqCst);
    let mut create = Box::pin(xsec.create(&protector));
    poll_pending_once(create.as_mut()).await;
    drop(create);

    assert!(xsec.requires_reload());
    assert!(matches!(
        xsec.create(&protector).await,
        Err(XSecError::ReloadRequired)
    ));
    let mut reloaded = XSec::new();
    reloaded.load(xsec.into_storage().unwrap()).await.unwrap();
    reloaded.unlock(&protector).await.unwrap();
}

#[cfg(feature = "file-storage")]
#[test]
fn cancelled_file_save_cannot_publish_after_the_storage_is_reopened() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("metadata");
        let original = XSecFileStorage::new(&path);
        original.save(b"original").await.unwrap();

        let (started, wait_started) = tokio::sync::oneshot::channel();
        let (resume, wait_resume) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            started.send(()).unwrap();
            wait_resume.recv().unwrap();
        });
        wait_started.await.unwrap();

        let mut save = Box::pin(original.save(b"cancelled"));
        poll_pending_once(save.as_mut()).await;
        drop(save);
        drop(original);
        resume.send(()).unwrap();
        blocker.await.unwrap();

        let reopened = XSecFileStorage::new(&path);
        assert_eq!(
            reopened.load().await.unwrap().as_deref(),
            Some(&b"original"[..])
        );
        reopened.save(b"replacement").await.unwrap();
        assert_eq!(
            reopened.load().await.unwrap().as_deref(),
            Some(&b"replacement"[..])
        );
    });
}
