use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretBox};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{XSecProtectorError, XSecProtectorResult};

const MAGIC: &[u8; 6] = b"XSecSP";
const LINUX_MAGIC: &[u8; 6] = b"XSecLP";
const MACOS_MAGIC: &[u8; 6] = b"XSecMP";
const ENVELOPE_VERSION: u16 = 4;
const KEY_SIZE: usize = 32;
const IDENTITY_SIZE: usize = 32;
const CHALLENGE_SIZE: usize = 16;
const SALT_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const KDF_INFO: &[u8] = b"xsec:windows-hello:kek";
const HEADER_SIZE: usize =
    MAGIC.len() + 2 + IDENTITY_SIZE + CHALLENGE_SIZE + SALT_SIZE + NONCE_SIZE;
const PAYLOAD_SIZE: usize = HEADER_SIZE + KEY_SIZE + TAG_SIZE;

pub(super) type Identity = [u8; IDENTITY_SIZE];

pub(super) struct Challenge([u8; CHALLENGE_SIZE]);

impl Challenge {
    pub(super) fn random() -> XSecProtectorResult<Self> {
        let mut challenge = Self([0; CHALLENGE_SIZE]);
        getrandom::fill(&mut challenge.0).map_err(|_| XSecProtectorError::Internal)?;
        Ok(challenge)
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct WindowsHelloPrf(Zeroizing<[u8; KEY_SIZE]>);

impl WindowsHelloPrf {
    pub(super) fn from_signature(signature: &[u8]) -> Self {
        Self(Zeroizing::new(Sha256::digest(signature).into()))
    }
}

pub(super) struct SystemEnvelope<'a> {
    identity: &'a Identity,
    challenge: &'a [u8],
    salt: &'a [u8],
    nonce: &'a [u8],
    header: &'a [u8],
    ciphertext: &'a [u8],
}

impl<'a> SystemEnvelope<'a> {
    pub(super) fn parse(
        payload: &'a [u8],
        expected_identity: &Identity,
    ) -> XSecProtectorResult<Self> {
        if matches!(
            payload.get(..MAGIC.len()),
            Some(value) if value == LINUX_MAGIC || value == MACOS_MAGIC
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
        let identity = payload
            .get(identity_start..identity_end)
            .ok_or(XSecProtectorError::InvalidData)?
            .try_into()
            .map_err(|_| XSecProtectorError::InvalidData)?;
        if identity != expected_identity {
            return Err(XSecProtectorError::KeyInvalidated);
        }

        let challenge_start = identity_end;
        let challenge_end = challenge_start + CHALLENGE_SIZE;
        let salt_start = challenge_end;
        let salt_end = salt_start + SALT_SIZE;
        let nonce_start = salt_end;
        let nonce_end = nonce_start + NONCE_SIZE;

        Ok(Self {
            identity,
            challenge: &payload[challenge_start..challenge_end],
            salt: &payload[salt_start..salt_end],
            nonce: &payload[nonce_start..nonce_end],
            header: &payload[..HEADER_SIZE],
            ciphertext: &payload[HEADER_SIZE..],
        })
    }

    pub(super) fn challenge(&self) -> &[u8] {
        self.challenge
    }

    pub(super) fn open(
        &self,
        prf: &WindowsHelloPrf,
    ) -> XSecProtectorResult<SecretBox<[u8; KEY_SIZE]>> {
        let kek = derive_kek(prf, self.salt, self.identity)?;
        let cipher =
            Aes256Gcm::new_from_slice(&kek[..]).map_err(|_| XSecProtectorError::Internal)?;
        let nonce = Nonce::try_from(self.nonce).map_err(|_| XSecProtectorError::InvalidData)?;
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
    challenge: &Challenge,
    prf: &WindowsHelloPrf,
) -> XSecProtectorResult<Vec<u8>> {
    let mut salt = [0; SALT_SIZE];
    let mut nonce = [0; NONCE_SIZE];
    getrandom::fill(&mut salt).map_err(|_| XSecProtectorError::Internal)?;
    getrandom::fill(&mut nonce).map_err(|_| XSecProtectorError::Internal)?;

    let mut envelope = Vec::with_capacity(PAYLOAD_SIZE);
    envelope.extend_from_slice(MAGIC);
    envelope.extend_from_slice(&ENVELOPE_VERSION.to_be_bytes());
    envelope.extend_from_slice(identity);
    envelope.extend_from_slice(challenge.as_bytes());
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&nonce);

    let kek = derive_kek(prf, &salt, identity)?;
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
    prf: &WindowsHelloPrf,
    salt: &[u8],
    identity: &Identity,
) -> XSecProtectorResult<Zeroizing<[u8; KEY_SIZE]>> {
    let mut kek = Zeroizing::new([0; KEY_SIZE]);
    Hkdf::<Sha256>::new(Some(salt), &prf.0[..])
        .expand_multi_info(&[KDF_INFO, identity], kek.as_mut())
        .map_err(|_| XSecProtectorError::Internal)?;
    Ok(kek)
}

fn read_u16(payload: &[u8], offset: usize) -> XSecProtectorResult<u16> {
    let end = offset
        .checked_add(2)
        .ok_or(XSecProtectorError::InvalidData)?;
    Ok(u16::from_be_bytes(
        payload
            .get(offset..end)
            .ok_or(XSecProtectorError::InvalidData)?
            .try_into()
            .map_err(|_| XSecProtectorError::InvalidData)?,
    ))
}
