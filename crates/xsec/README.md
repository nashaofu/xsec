# XSec

XSec is a cross-platform data encryption library. It generates and manages
data-encryption keys (DEKs), protects them with password or system/KMS
protectors, and provides authenticated AES-256-GCM encryption.

Business ciphertext is owned by the caller. `XSecStorage` stores only XSec
metadata.

## Features

- Random-DEK and random-nonce AES-256-GCM encryption
- User AAD authenticated together with the ciphertext header
- Argon2id password protector with blocking work dispatched through Tokio
- Canonical binary metadata authenticated with HKDF/HMAC-SHA256
- Extensible asynchronous `XSecStorage` and `XSecProtector` interfaces
- `SecretBox` and `Zeroizing` for sensitive keys and decrypted data
- Optional atomic file storage with an exclusive lifetime lock
- Stable, platform-independent storage and protector error categories

## Features and platform notes

The default feature set enables `file-storage` and `password-protector`.
`system-protector` is opt-in and controls only whether `XSecSystemProtector` is
compiled and exported. It does not add system-specific methods to `XSec`.
When enabled, it selects the backend for the target platform:

| Platform | System protection |
| --- | --- |
| Windows | Windows Hello credential signing |
| macOS | Secure Enclave and Keychain access control |
| Linux | Session-only protected process memory; no user-presence or persistence guarantee |
| Other targets | `Unavailable` |

Real prompts, credentials, entitlements, desktop agents, and secure hardware
must be tested on the target device; a successful cross-compilation is not
runtime evidence.

### System enrollment and cleanup

On macOS each enrollment creates a separate Secure Enclave key. The `XSecMP`
v2 envelope authenticates a random 128-bit resource ID. The identity is limited
to 4096 UTF-8 bytes. It is a logical name, independent of the signing identity
and Keychain access group. Configure Touch ID and test the signed app with
its data protection Keychain entitlements. Both enrollment and unlock use
`biometryCurrentSet`. Changing the enrolled fingerprints invalidates access.
Keep an independent recovery protector.

With `system-protector`, unlock through the same API as a password protector.
After loading existing metadata on macOS or Windows, supply the enrollment identity.

```rust
let protector = XSecSystemProtector::new("my-app")?;
xsec.unlock(&protector).await?;
```

Linux requires the original live protector.
Use a new handle for each enrollment. Calling `delete()` on a newly constructed
handle cannot delete a previously stored key by identity.

Use `create_with_revoker` or `add_key_protector_with_revoker` to enroll a
protector that supports revocation. If enrollment fails with
`XSecError::EnrollmentRollback { revocation, .. }`, the write did not take
effect and the caller can invoke `revocation.revoke().await`. On
`EnrollmentCommitUncertain`, reload storage to determine its state before
retrying. Keep exclusive access to the storage during changes, including
when implementing a custom `XSecStorage`.

After unlocking, supply the revoker for the enrollment you want to remove.
Use the original enrollment identity for a system protector.

```rust
let revocation = xsec.remove_key_protector(&protector).await?;
revocation.revoke().await?;
```

`remove_key_protector` commits metadata removal before returning the
revocation handle. Retain the handle to retry a failed `revoke()`, even after
dropping `XSec`. There is no automatic revocation on drop or durable retry
state. Custom protectors can implement `XSecRevoker` to supply the same capability.

Use `destroy_metadata()` to delete metadata and clear the in-memory DEK.
To also revoke externally managed resources, pass their revokers to
`destroy_with_revokers(&[&protector])`, then execute the returned handles.
Resources without a supplied revoker remain in place. Initialized storage
must be unlocked before either operation.

macOS v1 envelopes still unlock. Their keys can be shared, so removing the
protector returns `ProtectorChangeRequiresKeyRotation`. Metadata destruction
leaves the shared key in place. To migrate, create fresh storage and re-encrypt the data
before retiring the old storage. Older clients cannot unlock v2 system records.
The data ciphertext and password formats are unchanged.

## Quick start

```rust
use secrecy::SecretBox;
use xsec::{XSec, XSecFileStorage, XSecPasswordProtector, XSecResult};

#[tokio::main]
async fn main() -> XSecResult<()> {
    let storage = XSecFileStorage::new("data/account.xsec.keys");
    let password = SecretBox::new(Box::new(b"correct horse battery staple".to_vec()));
    let protector = XSecPasswordProtector::new(password);
    let mut xsec = XSec::new();
    xsec.load(storage).await?;
    if xsec.is_initialized() {
        xsec.unlock(&protector).await?;
    } else {
        xsec.create(&protector).await?;
    }
    let ciphertext = xsec.encrypt_with_aad(b"alice@example.com", b"user:123/profile/email")?;
    xsec.lock()?;
    xsec.unlock(&protector).await?;
    let plaintext = xsec.decrypt_with_aad(&ciphertext, b"user:123/profile/email")?;
    assert_eq!(plaintext.as_slice(), b"alice@example.com");
    Ok(())
}
```

The Chinese version is [`README.zh-CN.md`](README.zh-CN.md). The workspace
entry point is [`../../README.md`](../../README.md).

## Lifecycle

An `XSec` instance owns one storage object and moves through these states:

```text
new → load → uninitialized → create → unlocked ↔ locked
                                  └──────────────→ destroyed
```

Use `create` only for new storage and `unlock` for existing metadata. Encryption
and decryption require the unlocked state. `lock` clears the in-memory DEK;
`destroy_metadata` removes the current metadata. Backups or snapshots may retain it.

`XSecStorage` stores XSec metadata only. Callers remain responsible for storing
business ciphertext. `XSecProtector` implementations wrap and unwrap the DEK;
custom protectors are trusted code and must not log or retain the plaintext key.

`encrypt_with_aad` authenticates caller-supplied context without encrypting it.
Use stable, non-secret identifiers such as record IDs and field names. Every
encryption operation generates a fresh nonce.

## Security boundaries

- Password strength determines resistance to offline guessing of stolen metadata.
- `destroy_metadata` removes current metadata. It does not guarantee physical erasure from disks, backups, or snapshots.
- Version 1 does not provide rollback protection, DEK rotation, or multi-device synchronization.
- A third-party `XSecProtector` can access the plaintext DEK and must be trusted.
- Losing the storage metadata makes protected data unrecoverable unless a valid backup exists.

## License

Apache-2.0
