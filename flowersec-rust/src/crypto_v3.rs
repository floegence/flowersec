#![allow(dead_code)]

use p256::{
    PublicKey as P256PublicKey, SecretKey as P256SecretKey, ecdh::diffie_hellman,
    elliptic_curve::Generate,
};
use x_wing::{Decapsulate, Decapsulator, Encapsulate, KeyExport};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Suite {
    XWing,
    X25519HkdfSha256Aes256Gcm,
    P256HkdfSha256Aes256Gcm,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum CryptoError {
    #[error("invalid key material")]
    InvalidKey,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct Secret32([u8; 32]);

impl Secret32 {
    fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub(crate) fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

pub(crate) enum EphemeralPrivateKey {
    XWing(Box<x_wing::DecapsulationKey>),
    X25519(X25519Secret),
    P256(P256SecretKey),
}

impl std::fmt::Debug for EphemeralPrivateKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EphemeralPrivateKey([REDACTED])")
    }
}

pub(crate) fn generate_ephemeral_keypair(
    suite: Suite,
) -> Result<(EphemeralPrivateKey, Vec<u8>), CryptoError> {
    let mut rng = rand::rng();
    match suite {
        Suite::XWing => {
            let private = x_wing::DecapsulationKey::from(rand::random::<[u8; 32]>());
            let public = private.encapsulation_key().to_bytes().to_vec();
            Ok((EphemeralPrivateKey::XWing(Box::new(private)), public))
        }
        Suite::X25519HkdfSha256Aes256Gcm => {
            let private = X25519Secret::random_from_rng(&mut rng);
            let public = X25519PublicKey::from(&private);
            Ok((
                EphemeralPrivateKey::X25519(private),
                public.as_bytes().to_vec(),
            ))
        }
        Suite::P256HkdfSha256Aes256Gcm => {
            let private = P256SecretKey::generate_from_rng(&mut rng);
            let public = private.public_key();
            Ok((
                EphemeralPrivateKey::P256(private),
                public.to_sec1_bytes().to_vec(),
            ))
        }
    }
}

#[cfg(test)]
pub(crate) fn derive_shared_secret(
    suite: Suite,
    private_key: &[u8],
    peer_public_key: &[u8],
) -> Result<Secret32, CryptoError> {
    match suite {
        Suite::XWing => {
            let seed: [u8; 32] = private_key
                .try_into()
                .map_err(|_| CryptoError::InvalidKey)?;
            EphemeralPrivateKey::XWing(Box::new(x_wing::DecapsulationKey::from(seed)))
                .derive_shared_secret(peer_public_key)
        }
        Suite::X25519HkdfSha256Aes256Gcm => {
            let private: [u8; 32] = private_key
                .try_into()
                .map_err(|_| CryptoError::InvalidKey)?;
            let public: [u8; 32] = peer_public_key
                .try_into()
                .map_err(|_| CryptoError::InvalidKey)?;
            let shared = X25519Secret::from(private).diffie_hellman(&X25519PublicKey::from(public));
            if !shared.was_contributory() {
                return Err(CryptoError::InvalidKey);
            }
            Ok(Secret32::new(*shared.as_bytes()))
        }
        Suite::P256HkdfSha256Aes256Gcm => {
            let private =
                P256SecretKey::from_slice(private_key).map_err(|_| CryptoError::InvalidKey)?;
            let public = P256PublicKey::from_sec1_bytes(peer_public_key)
                .map_err(|_| CryptoError::InvalidKey)?;
            let shared = diffie_hellman(private.to_nonzero_scalar(), public.as_affine());
            let mut bytes = [0; 32];
            bytes.copy_from_slice(shared.raw_secret_bytes());
            Ok(Secret32::new(bytes))
        }
    }
}

impl EphemeralPrivateKey {
    pub(crate) fn derive_shared_secret(
        &self,
        peer_public_key: &[u8],
    ) -> Result<Secret32, CryptoError> {
        match self {
            Self::XWing(private) => {
                let ciphertext = x_wing::Ciphertext::try_from(peer_public_key)
                    .map_err(|_| CryptoError::InvalidKey)?;
                Ok(Secret32::new(private.decapsulate(&ciphertext).into()))
            }
            Self::X25519(private) => {
                let public: [u8; 32] = peer_public_key
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKey)?;
                let shared = private.diffie_hellman(&X25519PublicKey::from(public));
                if !shared.was_contributory() {
                    return Err(CryptoError::InvalidKey);
                }
                Ok(Secret32::new(*shared.as_bytes()))
            }
            Self::P256(private) => {
                let public = P256PublicKey::from_sec1_bytes(peer_public_key)
                    .map_err(|_| CryptoError::InvalidKey)?;
                let shared = diffie_hellman(private.to_nonzero_scalar(), public.as_affine());
                let mut bytes = [0; 32];
                bytes.copy_from_slice(shared.raw_secret_bytes());
                Ok(Secret32::new(bytes))
            }
        }
    }
}

pub(crate) fn server_key_share(
    suite: Suite,
    client_share: &[u8],
) -> Result<(Vec<u8>, Secret32), CryptoError> {
    if suite == Suite::XWing {
        let key = x_wing::EncapsulationKey::try_from(client_share)
            .map_err(|_| CryptoError::InvalidKey)?;
        let (ciphertext, shared) = key.encapsulate();
        Ok((ciphertext.to_vec(), Secret32::new(shared.into())))
    } else {
        let (private, public) = generate_ephemeral_keypair(suite)?;
        Ok((public, private.derive_shared_secret(client_share)?))
    }
}
