use super::*;
use crate::system::hash_identity;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};

const IDENTITY_OFFSET: usize = MAGIC.len() + 2;
const KEY_HASH_OFFSET: usize = IDENTITY_OFFSET + IDENTITY_SIZE;
const PUBLIC_KEY_OFFSET: usize = KEY_HASH_OFFSET + KEY_HASH_SIZE;
const SALT_OFFSET: usize = PUBLIC_KEY_OFFSET + PUBLIC_KEY_SIZE;
const NONCE_OFFSET: usize = SALT_OFFSET + SALT_SIZE;

fn fixture() -> (
    SecretBox<[u8; KEY_SIZE]>,
    Identity,
    [u8; KEY_HASH_SIZE],
    PublicKey,
    SharedSecret,
) {
    let mut public_key = [3; PUBLIC_KEY_SIZE];
    public_key[0] = 4;
    (
        SecretBox::new(Box::new([9; KEY_SIZE])),
        hash_identity("test-account").unwrap(),
        Sha256::digest(public_key).into(),
        public_key,
        Zeroizing::new([7; KEY_SIZE]),
    )
}

#[test]
fn envelope_round_trip() {
    let (key, identity, key_hash, public_key, shared_secret) = fixture();
    let payload = seal_key(&key, &identity, &key_hash, &public_key, &shared_secret).unwrap();
    let envelope = MacosEnvelope::parse(&payload, &identity).unwrap();
    assert_eq!(payload.len(), 229);
    let opened = envelope.open(&shared_secret).unwrap();

    assert!(opened.expose_secret() == key.expose_secret());
    assert_eq!(envelope.recipient_key_hash(), &key_hash);
    assert_eq!(envelope.ephemeral_public_key(), &public_key);
}

#[test]
fn wrong_identity_and_key_are_rejected() {
    let (key, identity, key_hash, public_key, shared_secret) = fixture();
    let payload = seal_key(&key, &identity, &key_hash, &public_key, &shared_secret).unwrap();

    assert!(matches!(
        MacosEnvelope::parse(&payload, &hash_identity("another-account").unwrap()),
        Err(XSecProtectorError::KeyInvalidated)
    ));

    let envelope = MacosEnvelope::parse(&payload, &identity).unwrap();
    assert!(matches!(
        envelope.open(&Zeroizing::new([8; KEY_SIZE])),
        Err(XSecProtectorError::AuthenticationFailed)
    ));
}

#[test]
fn authenticated_fields_reject_tampering() {
    let (key, identity, key_hash, public_key, shared_secret) = fixture();
    let payload = seal_key(&key, &identity, &key_hash, &public_key, &shared_secret).unwrap();

    for offset in [
        KEY_HASH_OFFSET,
        PUBLIC_KEY_OFFSET + 1,
        SALT_OFFSET,
        NONCE_OFFSET,
        HEADER_SIZE,
        PAYLOAD_SIZE - 1,
    ] {
        let mut tampered = payload.clone();
        tampered[offset] ^= 1;
        let envelope = MacosEnvelope::parse(&tampered, &identity).unwrap();
        assert!(matches!(
            envelope.open(&shared_secret),
            Err(XSecProtectorError::AuthenticationFailed)
        ));
    }
}

#[test]
fn parser_rejects_invalid_framing_version_and_platform() {
    let (key, identity, key_hash, public_key, shared_secret) = fixture();
    let payload = seal_key(&key, &identity, &key_hash, &public_key, &shared_secret).unwrap();

    assert!(matches!(
        MacosEnvelope::parse(&payload[..payload.len() - 1], &identity),
        Err(XSecProtectorError::InvalidData)
    ));

    let mut trailing = payload.clone();
    trailing.push(0);
    assert!(matches!(
        MacosEnvelope::parse(&trailing, &identity),
        Err(XSecProtectorError::InvalidData)
    ));

    let mut old = payload;
    old[MAGIC.len()..MAGIC.len() + 2].copy_from_slice(&2u16.to_be_bytes());
    old.extend_from_slice(&[0; 16]);
    assert!(matches!(
        MacosEnvelope::parse(&old, &identity),
        Err(XSecProtectorError::Unsupported)
    ));

    for platform_magic in [WINDOWS_MAGIC, LINUX_MAGIC] {
        assert!(matches!(
            MacosEnvelope::parse(platform_magic, &identity),
            Err(XSecProtectorError::Incompatible)
        ));
    }
}

#[test]
fn parser_rejects_invalid_public_key_encoding() {
    let (key, identity, key_hash, public_key, shared_secret) = fixture();
    let mut payload = seal_key(&key, &identity, &key_hash, &public_key, &shared_secret).unwrap();
    payload[PUBLIC_KEY_OFFSET] = 2;

    assert!(matches!(
        MacosEnvelope::parse(&payload, &identity),
        Err(XSecProtectorError::InvalidData)
    ));
}
