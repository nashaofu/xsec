use super::*;
use secrecy::{ExposeSecret, SecretBox};

#[test]
fn identity_is_not_exposed_in_credential_name() {
    let protector = XSecSystemProtector::new("account/secret-name").unwrap();
    assert_eq!(protector.key_name, key_name("account/secret-name"));
    let reopened = XSecSystemProtector::new("account/secret-name").unwrap();
    assert!(protector.key_name == reopened.key_name);
    assert!(matches!(
        map_credential_status(KeyCredentialStatus::CredentialAlreadyExists),
        XSecProtectorError::AlreadyExists
    ));
}

/// Manual Windows security/runtime test. It intentionally produces two
/// Windows Hello prompts and is ignored in normal CI.
#[tokio::test]
#[ignore = "requires an interactive Windows Hello configuration"]
async fn windows_hello_signature_is_stable_for_persistent_challenge() {
    let protector = XSecSystemProtector::new("xsec-manual-signature-stability-test").unwrap();
    protector.check_availability().await.unwrap();
    let created = protector.create_credential().await.unwrap();
    let credential = created.Credential().unwrap();
    let challenge = [11u8; 16];
    let first = XSecSystemProtector::sign(&credential, &challenge)
        .await
        .unwrap();
    let second = XSecSystemProtector::sign(&credential, &challenge)
        .await
        .unwrap();
    let stable = first == second;
    protector.delete().await.unwrap();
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
    let protector = XSecSystemProtector::new("xsec-manual-round-trip-test").unwrap();
    assert!(matches!(
        protector.wrap_key(&expected).await,
        Err(XSecProtectorError::AlreadyExists)
    ));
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
