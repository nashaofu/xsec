use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretBox};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{XSecProtectorError, XSecProtectorResult};

const MAGIC: &[u8; 6] = b"XSecMP";
const WINDOWS_MAGIC: &[u8; 6] = b"XSecSP";
const LINUX_MAGIC: &[u8; 6] = b"XSecLP";
const LEGACY_VERSION: u16 = 1;
const ENVELOPE_VERSION: u16 = 2;
const RESOURCE_ID_SIZE: usize = 16;
const KEY_SIZE: usize = 32;
const IDENTITY_SIZE: usize = 32;
const KEY_HASH_SIZE: usize = 32;
const PUBLIC_KEY_SIZE: usize = 65;
const SALT_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const KDF_INFO: &[u8] = b"xsec:macos-secure-enclave:kek";
const HEADER_SIZE: usize = MAGIC.len()
    + 2
    + IDENTITY_SIZE
    + RESOURCE_ID_SIZE
    + KEY_HASH_SIZE
    + PUBLIC_KEY_SIZE
    + SALT_SIZE
    + NONCE_SIZE;
const PAYLOAD_SIZE: usize = HEADER_SIZE + KEY_SIZE + TAG_SIZE;

pub(super) type Identity = [u8; IDENTITY_SIZE];
pub(super) type ResourceId = [u8; RESOURCE_ID_SIZE];
pub(super) type PublicKey = [u8; PUBLIC_KEY_SIZE];
pub(super) type SharedSecret = Zeroizing<[u8; KEY_SIZE]>;

pub(super) struct MacosEnvelope<'a> {
    identity: &'a Identity,
    resource_id: Option<&'a ResourceId>,
    recipient_key_hash: &'a [u8; KEY_HASH_SIZE],
    ephemeral_public_key: &'a PublicKey,
    salt: &'a [u8; SALT_SIZE],
    nonce: &'a [u8; NONCE_SIZE],
    header: &'a [u8],
    ciphertext: &'a [u8],
}

impl<'a> MacosEnvelope<'a> {
    pub(super) fn parse(
        payload: &'a [u8],
        expected_identity: &Identity,
    ) -> XSecProtectorResult<Self> {
        Self::parse_inner(payload, Some(expected_identity))
    }

    #[cfg(test)]
    pub(super) fn parse_stored(payload: &'a [u8]) -> XSecProtectorResult<Self> {
        Self::parse_inner(payload, None)
    }

    fn parse_inner(
        payload: &'a [u8],
        expected_identity: Option<&Identity>,
    ) -> XSecProtectorResult<Self> {
        if matches!(
            payload.get(..MAGIC.len()),
            Some(value) if value == WINDOWS_MAGIC || value == LINUX_MAGIC
        ) {
            return Err(XSecProtectorError::Incompatible);
        }
        if payload.get(..MAGIC.len()) != Some(MAGIC) {
            return Err(XSecProtectorError::InvalidData);
        }
        let id_size = match read_u16(payload, MAGIC.len())? {
            LEGACY_VERSION => 0,
            ENVELOPE_VERSION => RESOURCE_ID_SIZE,
            _ => return Err(XSecProtectorError::Unsupported),
        };
        let header_size = HEADER_SIZE - RESOURCE_ID_SIZE + id_size;
        if payload.len() != header_size + KEY_SIZE + TAG_SIZE {
            return Err(XSecProtectorError::InvalidData);
        }

        let identity_start = MAGIC.len() + 2;
        let identity_end = identity_start + IDENTITY_SIZE;
        let identity = array(payload, identity_start)?;
        if expected_identity.is_some_and(|expected| identity != expected) {
            return Err(XSecProtectorError::KeyInvalidated);
        }

        let resource_id = if id_size == 0 {
            None
        } else {
            Some(array(payload, identity_end)?)
        };
        let key_hash_start = identity_end + id_size;
        let key_hash_end = key_hash_start + KEY_HASH_SIZE;
        let public_key_start = key_hash_end;
        let public_key_end = public_key_start + PUBLIC_KEY_SIZE;
        let salt_start = public_key_end;
        let salt_end = salt_start + SALT_SIZE;
        let nonce_start = salt_end;
        let ephemeral_public_key = array(payload, public_key_start)?;
        if ephemeral_public_key[0] != 4 {
            return Err(XSecProtectorError::InvalidData);
        }

        Ok(Self {
            identity,
            resource_id,
            recipient_key_hash: array(payload, key_hash_start)?,
            ephemeral_public_key,
            salt: array(payload, salt_start)?,
            nonce: array(payload, nonce_start)?,
            header: &payload[..header_size],
            ciphertext: &payload[header_size..],
        })
    }

    pub(super) fn identity(&self) -> &Identity {
        self.identity
    }

    pub(super) fn resource_id(&self) -> Option<&ResourceId> {
        self.resource_id
    }

    pub(super) fn recipient_key_hash(&self) -> &[u8; KEY_HASH_SIZE] {
        self.recipient_key_hash
    }

    pub(super) fn ephemeral_public_key(&self) -> &PublicKey {
        self.ephemeral_public_key
    }

    pub(super) fn open(
        &self,
        shared_secret: &SharedSecret,
    ) -> XSecProtectorResult<SecretBox<[u8; KEY_SIZE]>> {
        let kek = derive_kek(
            shared_secret,
            self.salt,
            self.identity,
            self.recipient_key_hash,
        )?;
        let cipher =
            Aes256Gcm::new_from_slice(&kek[..]).map_err(|_| XSecProtectorError::Internal)?;
        let nonce =
            Nonce::try_from(self.nonce.as_slice()).map_err(|_| XSecProtectorError::InvalidData)?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: self.ciphertext,
                        aad: self.header,
                    },
                )
                .map_err(|_| XSecProtectorError::AuthenticationFailed)?,
        );
        if plaintext.len() != KEY_SIZE {
            return Err(XSecProtectorError::InvalidData);
        }

        let mut key = Box::new([0; KEY_SIZE]);
        key.copy_from_slice(&plaintext);
        Ok(SecretBox::new(key))
    }
}

pub(super) fn seal_key(
    key: &SecretBox<[u8; KEY_SIZE]>,
    identity: &Identity,
    resource_id: &ResourceId,
    recipient_key_hash: &[u8; KEY_HASH_SIZE],
    ephemeral_public_key: &PublicKey,
    shared_secret: &SharedSecret,
) -> XSecProtectorResult<Vec<u8>> {
    let mut salt = [0; SALT_SIZE];
    let mut nonce = [0; NONCE_SIZE];
    getrandom::fill(&mut salt).map_err(|_| XSecProtectorError::Internal)?;
    getrandom::fill(&mut nonce).map_err(|_| XSecProtectorError::Internal)?;

    let mut envelope = Vec::with_capacity(PAYLOAD_SIZE);
    envelope.extend_from_slice(MAGIC);
    envelope.extend_from_slice(&ENVELOPE_VERSION.to_be_bytes());
    envelope.extend_from_slice(identity);
    // GCM authenticates the entire header, including the resource selector.
    envelope.extend_from_slice(resource_id);
    envelope.extend_from_slice(recipient_key_hash);
    envelope.extend_from_slice(ephemeral_public_key);
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&nonce);

    let kek = derive_kek(shared_secret, &salt, identity, recipient_key_hash)?;
    let cipher = Aes256Gcm::new_from_slice(&kek[..]).map_err(|_| XSecProtectorError::Internal)?;
    let nonce = Nonce::try_from(nonce.as_slice()).map_err(|_| XSecProtectorError::Internal)?;
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: key.expose_secret(),
                aad: &envelope,
            },
        )
        .map_err(|_| XSecProtectorError::Internal)?;
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

fn derive_kek(
    shared_secret: &SharedSecret,
    salt: &[u8; SALT_SIZE],
    identity: &Identity,
    recipient_key_hash: &[u8; KEY_HASH_SIZE],
) -> XSecProtectorResult<Zeroizing<[u8; KEY_SIZE]>> {
    let mut kek = Zeroizing::new([0; KEY_SIZE]);
    Hkdf::<Sha256>::new(Some(salt), &shared_secret[..])
        .expand_multi_info(&[KDF_INFO, identity, recipient_key_hash], kek.as_mut())
        .map_err(|_| XSecProtectorError::Internal)?;
    Ok(kek)
}

fn array<const N: usize>(payload: &[u8], offset: usize) -> XSecProtectorResult<&[u8; N]> {
    payload
        .get(offset..offset + N)
        .ok_or(XSecProtectorError::InvalidData)?
        .try_into()
        .map_err(|_| XSecProtectorError::InvalidData)
}

fn read_u16(payload: &[u8], offset: usize) -> XSecProtectorResult<u16> {
    Ok(u16::from_be_bytes(*array(payload, offset)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protector::system::hash_identity;
    use secrecy::ExposeSecret;
    use sha2::{Digest, Sha256};

    const IDENTITY_OFFSET: usize = MAGIC.len() + 2;
    const RESOURCE_ID: ResourceId = [5; RESOURCE_ID_SIZE];
    const RESOURCE_OFFSET: usize = IDENTITY_OFFSET + IDENTITY_SIZE;
    const KEY_HASH_OFFSET: usize = RESOURCE_OFFSET + RESOURCE_ID_SIZE;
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
        let payload = seal_key(
            &key,
            &identity,
            &RESOURCE_ID,
            &key_hash,
            &public_key,
            &shared_secret,
        )
        .unwrap();
        let envelope = MacosEnvelope::parse(&payload, &identity).unwrap();
        let stored_envelope = MacosEnvelope::parse_stored(&payload).unwrap();
        let opened = envelope.open(&shared_secret).unwrap();

        assert_eq!(payload.len(), PAYLOAD_SIZE);
        assert!(opened.expose_secret() == key.expose_secret());
        assert_eq!(stored_envelope.resource_id(), Some(&RESOURCE_ID));
        assert_eq!(stored_envelope.identity(), &identity);
        assert_eq!(envelope.recipient_key_hash(), &key_hash);
        assert_eq!(envelope.ephemeral_public_key(), &public_key);
    }

    #[test]
    fn legacy_envelope_opens_without_a_resource_id() {
        let (key, identity, key_hash, public_key, secret) = fixture();
        let salt = [1; SALT_SIZE];
        let nonce = [2; NONCE_SIZE];
        let mut header = [
            b"XSecMP".as_slice(),
            &1u16.to_be_bytes(),
            &identity,
            &key_hash,
            &public_key,
            &salt,
            &nonce,
        ]
        .concat();
        let mut kek = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(&salt), &secret[..])
            .expand_multi_info(
                &[b"xsec:macos-secure-enclave:kek", &identity, &key_hash],
                kek.as_mut(),
            )
            .unwrap();
        let body = Aes256Gcm::new_from_slice(&kek[..])
            .unwrap()
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: key.expose_secret(),
                    aad: &header,
                },
            )
            .unwrap();
        header.extend(body);
        let envelope = MacosEnvelope::parse(&header, &identity).unwrap();
        assert!(envelope.resource_id().is_none());
        use crate::{XSecRevoker, XSecSystemProtector};
        let protector = XSecSystemProtector::new("test-account").unwrap();
        assert!(protector.prepare_revocation(&header).unwrap().is_none());
        assert!(envelope.open(&secret).unwrap().expose_secret() == key.expose_secret());
    }

    #[test]
    fn wrong_identity_and_key_are_rejected() {
        let (key, identity, key_hash, public_key, shared_secret) = fixture();
        let payload = seal_key(
            &key,
            &identity,
            &RESOURCE_ID,
            &key_hash,
            &public_key,
            &shared_secret,
        )
        .unwrap();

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
        let payload = seal_key(
            &key,
            &identity,
            &RESOURCE_ID,
            &key_hash,
            &public_key,
            &shared_secret,
        )
        .unwrap();

        for offset in [
            RESOURCE_OFFSET,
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
        let payload = seal_key(
            &key,
            &identity,
            &RESOURCE_ID,
            &key_hash,
            &public_key,
            &shared_secret,
        )
        .unwrap();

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

        let mut wrong_version = payload;
        wrong_version[MAGIC.len()..MAGIC.len() + 2].copy_from_slice(&3u16.to_be_bytes());
        assert!(matches!(
            MacosEnvelope::parse(&wrong_version, &identity),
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
        let mut payload = seal_key(
            &key,
            &identity,
            &RESOURCE_ID,
            &key_hash,
            &public_key,
            &shared_secret,
        )
        .unwrap();
        payload[PUBLIC_KEY_OFFSET] = 2;

        assert!(matches!(
            MacosEnvelope::parse(&payload, &identity),
            Err(XSecProtectorError::InvalidData)
        ));
    }
}
