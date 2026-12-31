use super::*;
use crate::system::hash_identity;

const IDENTITY_OFFSET: usize = MAGIC.len() + 2;
const CHALLENGE_OFFSET: usize = IDENTITY_OFFSET + IDENTITY_SIZE;
const SALT_OFFSET: usize = CHALLENGE_OFFSET + CHALLENGE_SIZE;
const NONCE_OFFSET: usize = SALT_OFFSET + SALT_SIZE;

fn fixture() -> (
    SecretBox<[u8; KEY_SIZE]>,
    Identity,
    Challenge,
    WindowsHelloPrf,
) {
    (
        SecretBox::new(Box::new([9; KEY_SIZE])),
        hash_identity("test-account").unwrap(),
        Challenge::random().unwrap(),
        WindowsHelloPrf::from_signature(b"stable-windows-hello-signature"),
    )
}

#[test]
fn envelope_round_trip() {
    let (key, identity, challenge, prf) = fixture();
    let payload = seal_key(&key, &identity, &challenge, &prf).unwrap();
    let envelope = SystemEnvelope::parse(&payload, &identity).unwrap();
    assert_eq!(payload.len(), 148);
    let opened = envelope.open(&prf).unwrap();

    assert_eq!(opened.expose_secret(), key.expose_secret());
    assert_eq!(envelope.challenge(), challenge.as_bytes());
}

#[test]
fn wrong_signature_cannot_open_envelope() {
    let (key, identity, challenge, prf) = fixture();
    let payload = seal_key(&key, &identity, &challenge, &prf).unwrap();
    let envelope = SystemEnvelope::parse(&payload, &identity).unwrap();
    let wrong_prf = WindowsHelloPrf::from_signature(b"attacker-controlled-signature");

    assert!(matches!(
        envelope.open(&wrong_prf),
        Err(XSecProtectorError::AuthenticationFailed)
    ));
}

#[test]
fn wrong_identity_is_rejected_before_opening() {
    let (key, identity, challenge, prf) = fixture();
    let payload = seal_key(&key, &identity, &challenge, &prf).unwrap();

    assert!(matches!(
        SystemEnvelope::parse(&payload, &hash_identity("another-account").unwrap()),
        Err(XSecProtectorError::KeyInvalidated)
    ));
}

#[test]
fn authenticated_fields_reject_tampering() {
    let (key, identity, challenge, prf) = fixture();
    let payload = seal_key(&key, &identity, &challenge, &prf).unwrap();

    for offset in [
        CHALLENGE_OFFSET,
        SALT_OFFSET,
        NONCE_OFFSET,
        HEADER_SIZE,
        PAYLOAD_SIZE - 1,
    ] {
        let mut tampered = payload.clone();
        tampered[offset] ^= 1;
        let envelope = SystemEnvelope::parse(&tampered, &identity).unwrap();
        assert!(
            matches!(
                envelope.open(&prf),
                Err(XSecProtectorError::AuthenticationFailed)
            ),
            "tampering at offset {offset} was accepted"
        );
    }
}

#[test]
fn parser_rejects_invalid_framing_and_version() {
    let (key, identity, challenge, prf) = fixture();
    let payload = seal_key(&key, &identity, &challenge, &prf).unwrap();

    assert!(matches!(
        SystemEnvelope::parse(&payload[..payload.len() - 1], &identity),
        Err(XSecProtectorError::InvalidData)
    ));

    let mut trailing = payload.clone();
    trailing.push(0);
    assert!(matches!(
        SystemEnvelope::parse(&trailing, &identity),
        Err(XSecProtectorError::InvalidData)
    ));

    let mut wrong_magic = payload.clone();
    wrong_magic[0] ^= 1;
    assert!(matches!(
        SystemEnvelope::parse(&wrong_magic, &identity),
        Err(XSecProtectorError::InvalidData)
    ));

    let mut wrong_identity = payload.clone();
    wrong_identity[IDENTITY_OFFSET] ^= 1;
    assert!(matches!(
        SystemEnvelope::parse(&wrong_identity, &identity),
        Err(XSecProtectorError::KeyInvalidated)
    ));

    let mut old = payload;
    old[MAGIC.len()..MAGIC.len() + 2].copy_from_slice(&3u16.to_be_bytes());
    old.extend_from_slice(&[0; 16]);
    assert!(matches!(
        SystemEnvelope::parse(&old, &identity),
        Err(XSecProtectorError::Unsupported)
    ));

    for platform_magic in [LINUX_MAGIC, MACOS_MAGIC] {
        assert!(matches!(
            SystemEnvelope::parse(platform_magic, &identity),
            Err(XSecProtectorError::Incompatible)
        ));
    }
}

#[test]
fn each_seal_uses_fresh_salt_and_nonce() {
    let (key, identity, challenge, prf) = fixture();
    let first = seal_key(&key, &identity, &challenge, &prf).unwrap();
    let second = seal_key(&key, &identity, &challenge, &prf).unwrap();

    assert_ne!(
        &first[SALT_OFFSET..SALT_OFFSET + SALT_SIZE],
        &second[SALT_OFFSET..SALT_OFFSET + SALT_SIZE]
    );
    assert_ne!(
        &first[NONCE_OFFSET..NONCE_OFFSET + NONCE_SIZE],
        &second[NONCE_OFFSET..NONCE_OFFSET + NONCE_SIZE]
    );
}
