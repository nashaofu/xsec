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
const ENVELOPE_VERSION: u16 = 3;
const KEY_SIZE: usize = 32;
const IDENTITY_SIZE: usize = 32;
const KEY_HASH_SIZE: usize = 32;
const PUBLIC_KEY_SIZE: usize = 65;
const SALT_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const KDF_INFO: &[u8] = b"xsec:macos-secure-enclave:kek";
const HEADER_SIZE: usize =
    MAGIC.len() + 2 + IDENTITY_SIZE + KEY_HASH_SIZE + PUBLIC_KEY_SIZE + SALT_SIZE + NONCE_SIZE;
const PAYLOAD_SIZE: usize = HEADER_SIZE + KEY_SIZE + TAG_SIZE;

pub(super) type Identity = [u8; IDENTITY_SIZE];
pub(super) type PublicKey = [u8; PUBLIC_KEY_SIZE];
pub(super) type SharedSecret = Zeroizing<[u8; KEY_SIZE]>;

pub(super) struct MacosEnvelope<'a> {
    identity: &'a Identity,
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
        if matches!(
            payload.get(..MAGIC.len()),
            Some(value) if value == WINDOWS_MAGIC || value == LINUX_MAGIC
        ) {
            return Err(XSecProtectorError::Incompatible);
        }
        if payload.get(..MAGIC.len()) != Some(MAGIC) {
            return Err(XSecProtectorError::InvalidData);
        }
        if read_u16(payload, MAGIC.len())? != ENVELOPE_VERSION {
            return Err(XSecProtectorError::Unsupported);
        }
        if payload.len() != PAYLOAD_SIZE {
            return Err(XSecProtectorError::InvalidData);
        }

        let identity_start = MAGIC.len() + 2;
        let identity_end = identity_start + IDENTITY_SIZE;
        let identity = array(payload, identity_start)?;
        if identity != expected_identity {
            return Err(XSecProtectorError::KeyInvalidated);
        }

        let key_hash_start = identity_end;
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
            recipient_key_hash: array(payload, key_hash_start)?,
            ephemeral_public_key,
            salt: array(payload, salt_start)?,
            nonce: array(payload, nonce_start)?,
            header: &payload[..HEADER_SIZE],
            ciphertext: &payload[HEADER_SIZE..],
        })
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
