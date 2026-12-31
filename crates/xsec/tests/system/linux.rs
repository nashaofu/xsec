use super::*;

#[tokio::test]
async fn payload_round_trip() {
    let protector = XSecSystemProtector::new("test-account").unwrap();
    protector.check_availability().await.unwrap();
    let key = SecretBox::new(Box::new([7; KEY_SIZE]));
    let payload = protector.wrap_key(&key).await.unwrap();
    let other = XSecSystemProtector::new("test-account").unwrap();
    assert!(matches!(
        other.unwrap_key(&payload).await,
        Err(XSecProtectorError::KeyNotFound)
    ));

    assert_eq!(payload.len(), PAYLOAD_SIZE);
    assert!(parse_payload(&payload, &protector.identity).is_ok());
    let key_id = parse_payload(&payload, &protector.identity).unwrap();
    assert_eq!(
        protector.copy_key(key_id).unwrap().expose_secret(),
        key.expose_secret()
    );
}

#[tokio::test]
async fn duplicate_registration_preserves_previous_key() {
    let protector = XSecSystemProtector::new("test-account").unwrap();
    let key = SecretBox::new(Box::new([1; KEY_SIZE]));
    let first = protector.wrap_key(&key).await.unwrap();
    assert!(matches!(
        protector
            .wrap_key(&SecretBox::new(Box::new([2; KEY_SIZE])))
            .await,
        Err(XSecProtectorError::Incompatible)
    ));
    let restored = protector.unwrap_key(&first).await.unwrap();
    assert_eq!(restored.expose_secret(), key.expose_secret());
}

#[test]
fn key_is_not_available_to_a_new_protector() {
    let protector = XSecSystemProtector::new("test-account").unwrap();
    let key_id = [0; KEY_ID_SIZE];
    assert!(matches!(
        protector.copy_key(&key_id),
        Err(XSecProtectorError::KeyNotFound)
    ));
}

#[test]
fn parser_rejects_wrong_identity_and_platform() {
    let protector = XSecSystemProtector::new("test-account").unwrap();
    let mut payload = Vec::with_capacity(PAYLOAD_SIZE);
    payload.extend_from_slice(MAGIC);
    payload.extend_from_slice(&PAYLOAD_VERSION.to_be_bytes());
    payload.extend_from_slice(&protector.identity);
    payload.extend_from_slice(&[3; KEY_ID_SIZE]);

    let other_identity = hash_identity("another-account").unwrap();
    assert!(matches!(
        parse_payload(&payload, &other_identity),
        Err(XSecProtectorError::KeyInvalidated)
    ));

    for platform_magic in [WINDOWS_MAGIC, MACOS_MAGIC] {
        assert!(matches!(
            parse_payload(platform_magic, &protector.identity),
            Err(XSecProtectorError::Incompatible)
        ));
    }
}

#[test]
fn parser_rejects_invalid_framing_and_version() {
    let protector = XSecSystemProtector::new("test-account").unwrap();
    let mut payload = Vec::with_capacity(PAYLOAD_SIZE);
    payload.extend_from_slice(MAGIC);
    payload.extend_from_slice(&PAYLOAD_VERSION.to_be_bytes());
    payload.extend_from_slice(&protector.identity);
    payload.extend_from_slice(&[3; KEY_ID_SIZE]);

    assert!(matches!(
        parse_payload(&payload[..payload.len() - 1], &protector.identity),
        Err(XSecProtectorError::InvalidData)
    ));

    payload[MAGIC.len()..MAGIC.len() + 2].copy_from_slice(&2u16.to_be_bytes());
    assert!(matches!(
        parse_payload(&payload, &protector.identity),
        Err(XSecProtectorError::Unsupported)
    ));
}
