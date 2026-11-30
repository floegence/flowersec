use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::AesGcm128, kdf::HkdfSha256,
    kem::X25519HkdfSha256,
};
use std::fmt;
use zeroize::Zeroizing;

type KeyExchange = X25519HkdfSha256;
type PrivateKey = <KeyExchange as Kem>::PrivateKey;
type PublicKey = <KeyExchange as Kem>::PublicKey;
const EXPORTER: &[u8] = b"flowersec-tunnel-auth-v1-auth-secret";

#[derive(Debug, thiserror::Error)]
#[error("invalid tunnel endpoint authentication")]
pub struct EndpointAuthError;

pub struct EndpointIdentity(PrivateKey);
pub struct EndpointPublicKey(PublicKey);

#[derive(Clone)]
pub struct TunnelAuth(std::sync::Arc<EndpointCredentials>);

enum EndpointCredentials {
    Initiator(EndpointPublicKey),
    Responder(EndpointIdentity),
    MutualInitiator(EndpointIdentity, EndpointPublicKey),
    MutualResponder(EndpointIdentity, EndpointPublicKey),
}

impl fmt::Debug for TunnelAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Flowersec.TunnelAuth")
    }
}

impl TunnelAuth {
    pub(crate) fn role(&self) -> crate::transport_v3::SessionRole {
        use crate::transport_v3::SessionRole;
        match self.0.as_ref() {
            EndpointCredentials::Initiator(_) | EndpointCredentials::MutualInitiator(_, _) => {
                SessionRole::Client
            }
            EndpointCredentials::Responder(_) | EndpointCredentials::MutualResponder(_, _) => {
                SessionRole::Server
            }
        }
    }

    pub(crate) fn mode(&self) -> AuthMode {
        match self.0.as_ref() {
            EndpointCredentials::Initiator(_) | EndpointCredentials::Responder(_) => {
                AuthMode::Responder
            }
            EndpointCredentials::MutualInitiator(_, _)
            | EndpointCredentials::MutualResponder(_, _) => AuthMode::Mutual,
        }
    }
    pub fn initiator(trusted_responder: EndpointPublicKey) -> Self {
        Self(EndpointCredentials::Initiator(trusted_responder).into())
    }

    pub fn responder(local: EndpointIdentity) -> Self {
        Self(EndpointCredentials::Responder(local).into())
    }

    pub fn mutual_initiator(
        local: EndpointIdentity,
        trusted_responder: EndpointPublicKey,
    ) -> Result<Self, EndpointAuthError> {
        if local.public_key().0 == trusted_responder.0 {
            return Err(EndpointAuthError);
        }
        Ok(Self(
            EndpointCredentials::MutualInitiator(local, trusted_responder).into(),
        ))
    }

    pub fn mutual_responder(
        local: EndpointIdentity,
        trusted_initiator: EndpointPublicKey,
    ) -> Result<Self, EndpointAuthError> {
        if local.public_key().0 == trusted_initiator.0 {
            return Err(EndpointAuthError);
        }
        Ok(Self(
            EndpointCredentials::MutualResponder(local, trusted_initiator).into(),
        ))
    }

    pub(crate) fn initiate(
        &self,
        binding: &Binding<'_>,
    ) -> Result<([u8; 32], Zeroizing<[u8; 32]>), EndpointAuthError> {
        match self.0.as_ref() {
            EndpointCredentials::Initiator(peer) => binding.initiate(peer, None),
            EndpointCredentials::MutualInitiator(local, peer) => {
                binding.initiate(peer, Some(local))
            }
            _ => Err(EndpointAuthError),
        }
    }

    pub(crate) fn respond(
        &self,
        binding: &Binding<'_>,
        enc: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, EndpointAuthError> {
        match self.0.as_ref() {
            EndpointCredentials::Responder(local) => binding.respond(enc, local, None),
            EndpointCredentials::MutualResponder(local, peer) => {
                binding.respond(enc, local, Some(peer))
            }
            _ => Err(EndpointAuthError),
        }
    }
}

impl fmt::Debug for EndpointIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Flowersec.EndpointIdentity")
    }
}

impl fmt::Debug for EndpointPublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Flowersec.EndpointPublicKey")
    }
}

impl EndpointIdentity {
    pub fn generate() -> Self {
        Self(KeyExchange::gen_keypair().0)
    }
    pub fn import_private(raw: &[u8]) -> Result<Self, EndpointAuthError> {
        PrivateKey::from_bytes(raw)
            .map(Self)
            .map_err(|_| EndpointAuthError)
    }
    pub fn export_private(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes().into())
    }
    pub fn public_key(&self) -> EndpointPublicKey {
        EndpointPublicKey(KeyExchange::sk_to_pk(&self.0))
    }
}

impl EndpointPublicKey {
    pub fn import_public(raw: &[u8]) -> Result<Self, EndpointAuthError> {
        let bytes: [u8; 32] = raw.try_into().map_err(|_| EndpointAuthError)?;
        if bytes[31] > 127
            || (bytes[31] == 127 && bytes[0] >= 237 && bytes[1..31].iter().all(|byte| *byte == 255))
        {
            return Err(EndpointAuthError);
        }
        let probe = x25519_dalek::StaticSecret::from([8; 32]);
        if !probe
            .diffie_hellman(&x25519_dalek::PublicKey::from(bytes))
            .was_contributory()
        {
            return Err(EndpointAuthError);
        }
        PublicKey::from_bytes(raw)
            .map(Self)
            .map_err(|_| EndpointAuthError)
    }
    pub fn export_public(&self) -> [u8; 32] {
        self.0.to_bytes().into()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthMode {
    Responder,
    Mutual,
}

impl AuthMode {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Responder => "responder",
            Self::Mutual => "mutual",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TunnelPolicy {
    pub auth: TunnelAuth,
    pub suite: u16,
    pub channel: Option<String>,
    pub audience: Option<String>,
}

#[derive(Clone, Debug)]
pub struct TunnelAuthOptions {
    pub connector: crate::ConnectorOptions,
    pub suite: u16,
    pub expected_channel: Option<String>,
    pub expected_audience: Option<String>,
}

impl TunnelAuthOptions {
    pub fn new(connector: crate::ConnectorOptions) -> Self {
        Self {
            connector,
            suite: 1,
            expected_channel: None,
            expected_audience: None,
        }
    }

    fn bind(self, auth: TunnelAuth) -> Result<crate::ConnectorOptions, crate::ConnectError> {
        if !(1..=3).contains(&self.suite)
            || self.connector.key_exchange != crate::KeyExchangeMode::Classic
        {
            return Err(crate::ConnectError::from_terminal_runtime_code(
                crate::ConnectErrorCode::ArtifactInvalid,
            ));
        }
        let mut connector = self.connector.with_hybrid_responder(self.suite == 3);
        connector.endpoint = Some(TunnelPolicy {
            auth,
            suite: self.suite,
            channel: self.expected_channel,
            audience: self.expected_audience,
        });
        Ok(connector)
    }
}

#[derive(Clone, Debug)]
pub struct TunnelAuthLease(crate::ArtifactLease);

impl TunnelAuthLease {
    pub fn new<F, Fut>(artifact: crate::TunnelAuthArtifact, spend: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), crate::ArtifactSpendError>> + Send + 'static,
    {
        Self(crate::ArtifactLease::new(artifact.0, spend))
    }

    pub fn new_with_retire<F, Fut, R, RFut>(
        artifact: crate::TunnelAuthArtifact,
        spend: F,
        retire: R,
    ) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), crate::ArtifactSpendError>> + Send + 'static,
        R: FnOnce() -> RFut + Send + 'static,
        RFut: std::future::Future<Output = Result<(), crate::ArtifactSpendError>> + Send + 'static,
    {
        Self(crate::ArtifactLease::new_with_retire(
            artifact.0, spend, retire,
        ))
    }
}

#[async_trait::async_trait]
pub trait TunnelAuthArtifactSource: fmt::Debug + Send + Sync + 'static {
    async fn acquire(
        &self,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> Result<TunnelAuthLease, crate::ArtifactSourceError>;
}

#[derive(Debug)]
struct TunnelSource(std::sync::Arc<dyn TunnelAuthArtifactSource>);

#[async_trait::async_trait]
impl crate::ArtifactSource for TunnelSource {
    async fn acquire(
        &self,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> Result<crate::ArtifactLease, crate::ArtifactSourceError> {
        Ok(self.0.acquire(cancellation).await?.0)
    }
}

pub async fn connect_authenticated_tunnel(
    lease: TunnelAuthLease,
    auth: TunnelAuth,
    options: TunnelAuthOptions,
) -> Result<std::sync::Arc<dyn crate::Session>, crate::ConnectError> {
    crate::connect(lease.0, options.bind(auth)?).await
}

pub fn new_authenticated_tunnel_controller(
    source: std::sync::Arc<dyn TunnelAuthArtifactSource>,
    auth: TunnelAuth,
    options: TunnelAuthOptions,
    maximum_attempts: Option<std::num::NonZeroU64>,
) -> Result<crate::ConnectionController, crate::ConnectError> {
    let mut controller = crate::ConnectionControllerOptions::new(options.bind(auth)?);
    if let Some(attempts) = maximum_attempts {
        controller = controller.with_maximum_attempts(attempts).map_err(|_| {
            crate::ConnectError::from_terminal_runtime_code(
                crate::ConnectErrorCode::ArtifactInvalid,
            )
        })?;
    }
    Ok(crate::ConnectionController::new(
        std::sync::Arc::new(TunnelSource(source)),
        controller,
    ))
}

pub(crate) struct Binding<'a> {
    pub mode: AuthMode,
    pub suite: u16,
    pub channel: &'a str,
    pub group: &'a str,
    pub audience: &'a str,
    pub client: &'a str,
    pub server: &'a str,
    pub contract: [u8; 32],
}

impl Binding<'_> {
    pub(crate) fn info(&self) -> Result<Vec<u8>, EndpointAuthError> {
        let identifiers = [
            self.channel,
            self.group,
            self.audience,
            self.client,
            self.server,
        ];
        if self.client == self.server
            || !(1..=3).contains(&self.suite)
            || identifiers.iter().any(|id| {
                id.is_empty()
                    || id.len() > 128
                    || !id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte))
            })
        {
            return Err(EndpointAuthError);
        }
        let mode = self.mode.name();
        let context = serde_json::json!({"auth_mode":mode,"channel_id":self.channel,"client_endpoint_instance_id":self.client,"contract_hash_b64u":URL_SAFE_NO_PAD.encode(self.contract),"listener_audience":self.audience,"profile":"flowersec-tunnel-auth/1","rendezvous_group_id":self.group,"server_endpoint_instance_id":self.server,"suite":self.suite});
        let bytes = crate::artifact_v3::jcs_value(&context).map_err(|_| EndpointAuthError)?;
        let mut info = b"flowersec-tunnel-auth-v1-hpke\0".to_vec();
        info.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        info.extend_from_slice(&bytes);
        Ok(info)
    }

    pub(crate) fn initiate(
        &self,
        peer: &EndpointPublicKey,
        local: Option<&EndpointIdentity>,
    ) -> Result<([u8; 32], Zeroizing<[u8; 32]>), EndpointAuthError> {
        if local.is_some() != (self.mode == AuthMode::Mutual)
            || local.is_some_and(|identity| identity.public_key().0 == peer.0)
        {
            return Err(EndpointAuthError);
        }
        let mode = match local {
            Some(identity) => OpModeS::Auth((identity.0.clone(), identity.public_key().0)),
            None => OpModeS::Base,
        };
        let (enc, context) =
            hpke::setup_sender::<AesGcm128, HkdfSha256, KeyExchange>(&mode, &peer.0, &self.info()?)
                .map_err(|_| EndpointAuthError)?;
        let mut secret = Zeroizing::new([0u8; 32]);
        context
            .export(EXPORTER, secret.as_mut())
            .map_err(|_| EndpointAuthError)?;
        Ok((enc.to_bytes().into(), secret))
    }

    pub(crate) fn respond(
        &self,
        enc: &[u8],
        local: &EndpointIdentity,
        peer: Option<&EndpointPublicKey>,
    ) -> Result<Zeroizing<[u8; 32]>, EndpointAuthError> {
        if peer.is_some() != (self.mode == AuthMode::Mutual) {
            return Err(EndpointAuthError);
        }
        decapsulate(&self.info()?, EXPORTER, enc, local, peer)
    }
}

fn decapsulate(
    info: &[u8],
    exporter: &[u8],
    enc: &[u8],
    local: &EndpointIdentity,
    peer: Option<&EndpointPublicKey>,
) -> Result<Zeroizing<[u8; 32]>, EndpointAuthError> {
    if peer.is_some_and(|peer| local.public_key().0 == peer.0) {
        return Err(EndpointAuthError);
    }
    EndpointPublicKey::import_public(enc)?;
    let enc = <KeyExchange as Kem>::EncappedKey::from_bytes(enc).map_err(|_| EndpointAuthError)?;
    let mode = match peer {
        Some(peer) => OpModeR::Auth(peer.0.clone()),
        None => OpModeR::Base,
    };
    let context =
        hpke::setup_receiver::<AesGcm128, HkdfSha256, KeyExchange>(&mode, &local.0, &enc, info)
            .map_err(|_| EndpointAuthError)?;
    let mut secret = Zeroizing::new([0u8; 32]);
    context
        .export(exporter, secret.as_mut())
        .map_err(|_| EndpointAuthError)?;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc9180_and_profile_exporters() {
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../testdata/tunnel_auth_v1/hpke.json")).unwrap();
        for vector in vectors {
            let hex = |name: &str| {
                let text = vector[name].as_str().unwrap();
                (0..text.len())
                    .step_by(2)
                    .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
                    .collect::<Vec<_>>()
            };
            let server = EndpointIdentity::import_private(&hex("recipient_private")).unwrap();
            let client = (vector["mode"] == "mutual")
                .then(|| EndpointIdentity::import_private(&hex("sender_private")).unwrap());
            let peer = client.as_ref().map(EndpointIdentity::public_key);
            let secret = decapsulate(
                b"Ode on a Grecian Urn",
                b"",
                &hex("enc"),
                &server,
                peer.as_ref(),
            )
            .unwrap();
            assert_eq!(secret.as_slice(), hex("exported"));
            let binding = Binding {
                mode: if client.is_some() {
                    AuthMode::Mutual
                } else {
                    AuthMode::Responder
                },
                suite: 3,
                channel: "work",
                group: "group",
                audience: "ingress",
                client: "left",
                server: "right",
                contract: [0; 32],
            };
            let (enc, sent) = binding
                .initiate(&server.public_key(), client.as_ref())
                .unwrap();
            let fixed = binding
                .respond(&hex("enc"), &server, peer.as_ref())
                .unwrap();
            assert_eq!(fixed.as_slice(), hex("profile_exported"));
            assert_eq!(
                binding
                    .respond(&enc, &server, peer.as_ref())
                    .unwrap()
                    .as_slice(),
                sent.as_slice()
            );
            assert!(binding.respond(&[0; 32], &server, peer.as_ref()).is_err());
        }
    }
}
