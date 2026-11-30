//! Carrier-neutral Flowersec v5 handshake and session engine.

#![allow(dead_code)]

use std::{
    collections::{HashMap, VecDeque},
    io,
    num::NonZeroU16,
    sync::{
        Arc, Mutex as StdMutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::artifact_v3::WireProfile;
use crate::tunnel_auth::{Binding, TunnelAuth};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use futures_util::FutureExt;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(test)]
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{
    Mutex, Notify, OwnedMutexGuard, OwnedRwLockWriteGuard, RwLock, Semaphore, mpsc, oneshot,
};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use zeroize::Zeroizing;

#[cfg(test)]
use crate::transport_v3::{CarrierKind, SESSION_PROFILE_V3};
use crate::{
    artifact_v3::ConsumedArtifactLeaseV3,
    crypto_v3::{Suite, generate_ephemeral_keypair},
    protocol_v3::{
        AEAD_TAG_V3_SIZE, CipherSuiteV3, DirectionV3, EpochRootsV3, INNER_HEADER_V3_SIZE,
        InnerRecordTypeV3, MAX_DATA_V3_BYTES, MAX_UNRELIABLE_PLAINTEXT_V3_BYTES,
        MAX_UNRELIABLE_WIRE_V3_BYTES, OpenPayloadV3, RECORD_HEADER_V3_SIZE, RecordHeaderV3,
        RecordMaterialV3, SETUP_PREFACE_V3_SIZE, SetupPrefaceV3, StreamOpenerRoleV3,
        UNRELIABLE_HEADER_V3_SIZE, UnreliableHeaderV3, compute_fss3_hash_v3, compute_open_hash_v3,
        compute_setup_mac_v3, decode_inner_record_v3, decode_open_payload_v3,
        derive_control_material_v3, derive_epoch_zero_v3, derive_next_epoch_v3,
        derive_stream_material_v3, derive_unreliable_material_v3, encode_inner_record_v3,
        encode_open_payload_v3, open_record_v3, open_unreliable_v3, seal_record_v3,
        seal_unreliable_v3, verify_setup_mac_v3,
    },
    transport_v3::{
        ByteStream, CLIENT_FINISHED_LABEL_V3, CarrierSessionV3, CarrierStreamV3,
        CarrierUnreliableMessageErrorV3, HANDSHAKE_DOMAIN_V3, IncomingStream, JsonObject,
        NotificationSubscription, PathKind, RpcCallError, RpcError, RpcPeer,
        SERVER_FINISHED_LABEL_V3, Session, SessionError, SessionRole, SessionTermination,
        StreamMetadata, UnreliableMessageChannel, UnreliableMessageError, UnreliableSendOutcome,
        carrier_inbound_stream_limit_v3,
    },
};

const CONTROL_PREFACE_BYTES: usize = 16;
const HANDSHAKE_HEADER_BYTES: usize = 12;
pub(crate) const MAX_HANDSHAKE_PAYLOAD_BYTES: usize = 8_192;
pub(crate) const MAX_BUFFERED_STREAM_BYTES_V3: usize = 4 * 1024 * 1024;
const RESERVED_RPC_KIND: &str = "flowersec.rpc.v5";
const OPEN_REJECT_INVALID_METADATA_V3: u16 = 4;
const MAX_LEDGER_SLOTS: u64 = 1_048_576;
const NORMAL_CLOSE_REASON_V3: u16 = 1;
const IDLE_TIMEOUT_REASON_V3: u16 = 4;
pub(crate) const UNRELIABLE_MESSAGES_FEATURE_V1: u32 = 0x0000_0001;
const KNOWN_FEATURES_V3: u32 = UNRELIABLE_MESSAGES_FEATURE_V1;
const UNRELIABLE_SEND_BUDGET: usize = 64;

/// Authenticated configuration for one side of a v3 session.
#[derive(Clone)]
pub struct SessionConfigV3 {
    pub role: SessionRole,
    pub path: PathKind,
    pub channel_id: String,
    pub session_contract_hash: [u8; 32],
    pub suite: CipherSuiteV3,
    pub(crate) authentication: SessionAuthentication,
    pub max_inbound_streams: u16,
    /// Idle timeout copied from the signed `idle_timeout_seconds` contract.
    /// Zero disables the application-level idle watchdog.
    pub idle_timeout: Duration,
    pub local_admission_binding: [u8; 32],
    pub peer_admission_binding: Option<[u8; 32]>,
    pub local_endpoint_instance_id: Option<String>,
    pub expected_peer_endpoint_instance_id: Option<String>,
    pub rpc_handler: Option<Arc<dyn RpcHandlerV3>>,
    pub deadlines: SessionDeadlinesV3,
}

impl std::fmt::Debug for SessionConfigV3 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionConfigV3")
            .field("role", &self.role)
            .field("path", &self.path)
            .field("channel_id", &self.channel_id)
            .field("session_contract_hash", &self.session_contract_hash)
            .field("suite", &self.suite)
            .field("psk", &format_args!("[REDACTED]"))
            .field("max_inbound_streams", &self.max_inbound_streams)
            .field("idle_timeout", &self.idle_timeout)
            .field("local_admission_binding", &format_args!("[REDACTED]"))
            .field("peer_admission_binding", &format_args!("[REDACTED]"))
            .field(
                "local_endpoint_instance_id",
                &self.local_endpoint_instance_id,
            )
            .field(
                "expected_peer_endpoint_instance_id",
                &self.expected_peer_endpoint_instance_id,
            )
            .field("has_rpc_handler", &self.rpc_handler.is_some())
            .field("deadlines", &self.deadlines)
            .finish()
    }
}

/// Internal upper bounds. Callers may cancel their future earlier; after a
/// rekey commit is written the owned completion task still uses this bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionDeadlinesV3 {
    pub establish: Duration,
    pub rekey_prepare: Duration,
    pub rekey_completion: Duration,
    /// Versioned upper bound for flushing GOAWAY and SESSION_CLOSE.
    pub close_flush: Duration,
}

impl Default for SessionDeadlinesV3 {
    fn default() -> Self {
        Self {
            establish: Duration::from_secs(30),
            rekey_prepare: Duration::from_secs(10),
            rekey_completion: Duration::from_secs(30),
            close_flush: Duration::from_secs(7),
        }
    }
}

impl SessionConfigV3 {
    fn binding<'a>(
        &'a self,
        auth: &TunnelAuth,
        group: &'a str,
        audience: &'a str,
    ) -> io::Result<Binding<'a>> {
        let local = self
            .local_endpoint_instance_id
            .as_deref()
            .ok_or_else(|| invalid("missing local endpoint"))?;
        let peer = self
            .expected_peer_endpoint_instance_id
            .as_deref()
            .ok_or_else(|| invalid("missing peer endpoint"))?;
        if self.path != PathKind::Tunnel || self.role != auth.role() {
            return Err(invalid("invalid endpoint role"));
        }
        let (client, server) = if self.role == SessionRole::Client {
            (local, peer)
        } else {
            (peer, local)
        };
        Ok(Binding {
            mode: auth.mode(),
            suite: suite_id(self.suite),
            channel: &self.channel_id,
            group,
            audience,
            client,
            server,
            contract: self.session_contract_hash,
        })
    }

    fn validate(&self) -> io::Result<()> {
        let endpoint_shape_is_valid = match self.path {
            PathKind::Direct => {
                self.local_endpoint_instance_id.is_none()
                    && self.expected_peer_endpoint_instance_id.is_none()
            }
            PathKind::Tunnel => {
                self.local_endpoint_instance_id
                    .as_deref()
                    .is_some_and(|value| !value.is_empty())
                    && self
                        .expected_peer_endpoint_instance_id
                        .as_deref()
                        .is_some_and(|value| !value.is_empty())
            }
        };
        carrier_inbound_stream_limit_v3(self.max_inbound_streams).map_err(io::Error::other)?;
        if !endpoint_shape_is_valid
            || self.channel_id.is_empty()
            || self.channel_id.len() > 255
            || self.deadlines.establish.is_zero()
            || self.deadlines.rekey_prepare.is_zero()
            || self.deadlines.rekey_completion.is_zero()
            || self.deadlines.close_flush.is_zero()
            || self
                .local_endpoint_instance_id
                .as_deref()
                .is_some_and(str::is_empty)
            || self
                .expected_peer_endpoint_instance_id
                .as_deref()
                .is_some_and(str::is_empty)
        {
            return Err(invalid("invalid Flowersec v5 session configuration"));
        }
        Ok(())
    }
}

#[derive(Debug)]
struct HandshakeMaterialV3 {
    h3: [u8; 32],
    session_prk: [u8; 32],
    negotiated_features: u32,
}

/// Application-owned bidirectional RPC dispatch for the reserved encrypted
/// `flowersec.rpc.v5` logical stream kind.
#[async_trait]
pub trait RpcHandlerV3: Send + Sync + 'static {
    async fn call(
        &self,
        type_id: u32,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, RpcError>;
    async fn notify(&self, type_id: u32, request: serde_json::Value) -> Result<(), RpcError>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientInitWire {
    channel_id: String,
    client_admission_binding_b64u: String,
    client_endpoint_instance_id: String,
    client_eph_pub_b64u: String,
    client_role: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    hpke_enc_b64u: Option<String>,
    max_inbound_streams: u16,
    nonce_c_b64u: String,
    profile: String,
    selected_features: u32,
    session_contract_hash_b64u: String,
    suite: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerCoreWire {
    handshake_id: String,
    max_inbound_streams: u16,
    nonce_s_b64u: String,
    selected_features: u32,
    server_admission_binding_b64u: String,
    server_endpoint_instance_id: String,
    server_eph_pub_b64u: String,
    session_contract_hash_b64u: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerFinishedWire {
    handshake_id: String,
    max_inbound_streams: u16,
    nonce_s_b64u: String,
    selected_features: u32,
    server_admission_binding_b64u: String,
    server_confirm_b64u: String,
    server_endpoint_instance_id: String,
    server_eph_pub_b64u: String,
    session_contract_hash_b64u: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientCoreWire {
    handshake_id: String,
}

impl From<&ServerFinishedWire> for ServerCoreWire {
    fn from(server: &ServerFinishedWire) -> Self {
        Self {
            handshake_id: server.handshake_id.clone(),
            max_inbound_streams: server.max_inbound_streams,
            nonce_s_b64u: server.nonce_s_b64u.clone(),
            selected_features: server.selected_features,
            server_admission_binding_b64u: server.server_admission_binding_b64u.clone(),
            server_endpoint_instance_id: server.server_endpoint_instance_id.clone(),
            server_eph_pub_b64u: server.server_eph_pub_b64u.clone(),
            session_contract_hash_b64u: server.session_contract_hash_b64u.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientFinishedWire {
    client_confirm_b64u: String,
    handshake_id: String,
}

#[derive(Debug)]
struct EngineStateV3 {
    send_epoch: u32,
    recv_epoch: u32,
    send_roots: HashMap<u32, EpochRootsV3>,
    recv_roots: HashMap<u32, EpochRootsV3>,
    control_send_sequence: u64,
    control_recv_epoch: u32,
    control_recv_sequence: u64,
}

#[derive(Debug, Default)]
struct InboundResponderStateV3 {
    active: u64,
    local_frozen: bool,
    peer_frozen: bool,
}

#[derive(Debug, Default)]
struct PendingPingsV3 {
    entries: StdMutex<HashMap<u64, oneshot::Sender<Instant>>>,
}

impl PendingPingsV3 {
    fn register(
        self: &Arc<Self>,
        nonce: u64,
        sender: oneshot::Sender<Instant>,
    ) -> io::Result<PendingPingGuardV3> {
        let mut entries = self.entries.lock().expect("pending ping registry poisoned");
        if nonce == 0 || entries.contains_key(&nonce) {
            return Err(invalid("duplicate ping nonce"));
        }
        entries.insert(nonce, sender);
        drop(entries);
        Ok(PendingPingGuardV3 {
            pings: self.clone(),
            nonce,
        })
    }

    fn take(&self, nonce: u64) -> Option<oneshot::Sender<Instant>> {
        self.entries
            .lock()
            .expect("pending ping registry poisoned")
            .remove(&nonce)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries
            .lock()
            .expect("pending ping registry poisoned")
            .len()
    }
}

struct PendingPingGuardV3 {
    pings: Arc<PendingPingsV3>,
    nonce: u64,
}

impl Drop for PendingPingGuardV3 {
    fn drop(&mut self) {
        self.pings.take(self.nonce);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum LedgerStateV3 {
    Unseen = 0,
    AbandonedNoFss3 = 1,
    OpenSeen = 2,
    UsedOrTerminal = 3,
}

#[derive(Debug)]
struct StreamLedgerV3 {
    opener: StreamOpenerRoleV3,
    pages: HashMap<u64, Box<[u8; 256]>>,
    frontier: u64,
}

impl StreamLedgerV3 {
    fn new(opener: StreamOpenerRoleV3) -> Self {
        Self {
            opener,
            pages: HashMap::new(),
            frontier: 0,
        }
    }

    fn mark_fss3(&mut self, id: u64) -> io::Result<()> {
        let index = self.index(id)?;
        if self.state(index) != LedgerStateV3::Unseen {
            return Err(invalid("duplicate logical stream ID"));
        }
        self.set(index, LedgerStateV3::OpenSeen);
        Ok(())
    }

    fn mark_terminal(&mut self, id: u64) -> io::Result<()> {
        let index = self.index(id)?;
        match self.state(index) {
            LedgerStateV3::OpenSeen => self.set(index, LedgerStateV3::UsedOrTerminal),
            LedgerStateV3::UsedOrTerminal => return Ok(()),
            LedgerStateV3::Unseen | LedgerStateV3::AbandonedNoFss3 => {
                return Err(invalid("terminal stream was never opened"));
            }
        }
        self.advance();
        Ok(())
    }

    fn mark_peer_reset(&mut self, id: u64) -> io::Result<()> {
        let index = self.index(id)?;
        match self.state(index) {
            LedgerStateV3::Unseen => self.set(index, LedgerStateV3::AbandonedNoFss3),
            LedgerStateV3::OpenSeen => self.set(index, LedgerStateV3::UsedOrTerminal),
            LedgerStateV3::AbandonedNoFss3 | LedgerStateV3::UsedOrTerminal => return Ok(()),
        }
        self.advance();
        Ok(())
    }

    fn mark_late_fss3_for_abandoned(&mut self, id: u64) -> io::Result<()> {
        let index = self.index(id)?;
        if self.state(index) != LedgerStateV3::AbandonedNoFss3 {
            return Err(invalid("duplicate logical stream ID"));
        }
        self.set(index, LedgerStateV3::UsedOrTerminal);
        self.advance();
        Ok(())
    }

    fn frontier(&self) -> u64 {
        self.frontier
    }

    fn index(&self, id: u64) -> io::Result<u64> {
        let valid = match self.opener {
            StreamOpenerRoleV3::Client => id != 0 && id & 1 == 1,
            StreamOpenerRoleV3::Server => id != 0 && id & 1 == 0,
        };
        if !valid {
            return Err(invalid("invalid logical stream parity"));
        }
        let ordinal = match self.opener {
            StreamOpenerRoleV3::Client => id / 2 + 1,
            StreamOpenerRoleV3::Server => id / 2,
        };
        if ordinal == 0 || ordinal > MAX_LEDGER_SLOTS {
            return Err(invalid("logical stream ledger exhausted"));
        }
        Ok(ordinal - 1)
    }

    fn state(&self, index: u64) -> LedgerStateV3 {
        let shift = (index % 4) * 2;
        let Some(page) = self.pages.get(&(index / 1024)) else {
            return LedgerStateV3::Unseen;
        };
        match (page[((index % 1024) / 4) as usize] >> shift) & 3 {
            0 => LedgerStateV3::Unseen,
            1 => LedgerStateV3::AbandonedNoFss3,
            2 => LedgerStateV3::OpenSeen,
            _ => LedgerStateV3::UsedOrTerminal,
        }
    }

    fn set(&mut self, index: u64, state: LedgerStateV3) {
        let page = self
            .pages
            .entry(index / 1024)
            .or_insert_with(|| Box::new([0; 256]));
        let byte = &mut page[((index % 1024) / 4) as usize];
        let shift = (index % 4) * 2;
        *byte = (*byte & !(3 << shift)) | ((state as u8) << shift);
    }

    fn advance(&mut self) {
        let mut next = if self.frontier == 0 {
            match self.opener {
                StreamOpenerRoleV3::Client => 1,
                StreamOpenerRoleV3::Server => 2,
            }
        } else {
            self.frontier.saturating_add(2)
        };
        while let Ok(index) = self.index(next) {
            if !matches!(
                self.state(index),
                LedgerStateV3::AbandonedNoFss3 | LedgerStateV3::UsedOrTerminal
            ) {
                break;
            }
            self.frontier = next;
            next = next.saturating_add(2);
        }
    }
}

/// Concrete carrier-neutral Flowersec v5 session.
pub struct EncryptedSessionV3 {
    carrier: Arc<dyn CarrierSessionV3>,
    rpc_frame_limit: RpcFrameLimit,
    rpc_concurrency: NonZeroU16,
    config: SessionConfigV3,
    h3: [u8; 32],
    send_direction: DirectionV3,
    recv_direction: DirectionV3,
    control: Arc<dyn CarrierStreamV3>,
    state: Mutex<EngineStateV3>,
    control_write: Mutex<()>,
    control_terminal_committed: AtomicBool,
    open_lock: Arc<RwLock<()>>,
    rekey_lock: Arc<Mutex<()>>,
    rekeying: AtomicBool,
    rekey_changed: Notify,
    inbound_responders: StdMutex<InboundResponderStateV3>,
    inbound_responders_changed: Notify,
    next_stream_id: AtomicU64,
    rotation_budget: OnceLock<(u64, tokio_util::sync::CancellationToken)>,
    local_open_high_watermark: AtomicU64,
    outbound_ledger: Mutex<StreamLedgerV3>,
    peer_ledger: Mutex<StreamLedgerV3>,
    outbound_ledger_changed: Notify,
    next_transition: AtomicU64,
    recv_transition: AtomicU64,
    sent_goaway: AtomicBool,
    sent_goaway_last: AtomicU64,
    received_goaway: AtomicBool,
    received_goaway_last: AtomicU64,
    received_session_close: OnceLock<Result<(), io::ErrorKind>>,
    received_session_close_changed: Notify,
    incoming_rx: Mutex<mpsc::Receiver<IncomingStream>>,
    incoming_tx: mpsc::Sender<IncomingStream>,
    outbound_permits: Arc<Semaphore>,
    inbound_permits: Arc<Semaphore>,
    inbound_rpc_opened: AtomicBool,
    streams: StdMutex<HashMap<u64, Weak<EncryptedStreamV3>>>,
    pings: Arc<PendingPingsV3>,
    rekeys: Mutex<HashMap<u64, PendingSessionRekeyV3>>,
    last_session_rekey_ack: Mutex<Option<[u8; 20]>>,
    next_ping: AtomicU64,
    activity_generation: AtomicU64,
    activity_changed: Notify,
    lifecycle: AtomicU8,
    close_complete: AtomicBool,
    close_complete_changed: Notify,
    close_error: StdMutex<Option<io::ErrorKind>>,
    admission_lease: StdMutex<Option<ConsumedArtifactLeaseV3>>,
    canceled: CancellationToken,
    io_tasks: TaskTracker,
    terminal: StdMutex<Option<TerminalCauseV3>>,
    rpc: SessionRpcPeerV3,
    unreliable: SessionUnreliableMessageChannelV3,
    negotiated_features: u32,
    unreliable_send_sequence: StdMutex<(u32, u64)>,
    unreliable_send_budget: Semaphore,
    unreliable_receive_lock: Mutex<()>,
    unreliable_replay: StdMutex<HashMap<u32, ReplayWindowV3>>,
    self_weak: OnceLock<Weak<SelfSession>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum SessionLifecycleV3 {
    Opening = 0,
    Open = 1,
    Closing = 2,
    Closed = 3,
}

impl EncryptedSessionV3 {
    fn profile(&self) -> WireProfile {
        self.config.authentication.profile()
    }

    fn lifecycle(&self) -> SessionLifecycleV3 {
        match self.lifecycle.load(Ordering::Acquire) {
            0 => SessionLifecycleV3::Opening,
            1 => SessionLifecycleV3::Open,
            2 => SessionLifecycleV3::Closing,
            _ => SessionLifecycleV3::Closed,
        }
    }

    fn is_closed(&self) -> bool {
        matches!(
            self.lifecycle(),
            SessionLifecycleV3::Closing | SessionLifecycleV3::Closed
        )
    }

    fn begin_closing(&self) -> bool {
        let won = self
            .lifecycle
            .compare_exchange(
                SessionLifecycleV3::Open as u8,
                SessionLifecycleV3::Closing as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();
        if won {
            self.io_tasks.close();
        }
        won
    }

    fn finish_closed(&self) {
        self.lifecycle
            .store(SessionLifecycleV3::Closed as u8, Ordering::Release);
    }

    async fn finish_close_workflow(&self) {
        let lease = self
            .admission_lease
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(lease) = lease
            && lease.release().await.is_err()
        {
            self.remember_close_error(io::ErrorKind::Other);
        }
        self.finish_closed();
        self.close_complete.store(true, Ordering::Release);
        self.close_complete_changed.notify_waiters();
    }

    fn remember_close_error(&self, kind: io::ErrorKind) {
        self.close_error
            .lock()
            .expect("close error lock poisoned")
            .get_or_insert(kind);
    }

    fn live_streams(&self) -> Vec<Arc<EncryptedStreamV3>> {
        // The last strong reference takes this lock to unregister on drop.
        self.streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .filter_map(Weak::upgrade)
            .collect()
    }

    fn terminate_stream_buffers(&self) {
        for stream in self.live_streams() {
            stream.retire_record_material();
            stream.buffered_reads.terminate();
        }
    }
}

impl std::fmt::Debug for EncryptedSessionV3 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EncryptedSessionV3 { <opaque> }")
    }
}

/// Establishes FSC5/FSH5 and verifies all authenticated bindings before
/// returning a session.
pub async fn establish_session_v3(
    carrier: Arc<dyn CarrierSessionV3>,
    config: SessionConfigV3,
) -> io::Result<Arc<dyn Session>> {
    establish_session_with_limit(
        carrier,
        config,
        RpcFrameLimit::default(),
        DEFAULT_RPC_CONCURRENCY,
        None,
        false,
    )
    .await
}

pub(crate) async fn establish_session_with_limit(
    carrier: Arc<dyn CarrierSessionV3>,
    config: SessionConfigV3,
    limit: RpcFrameLimit,
    concurrency: NonZeroU16,
    lease: Option<ConsumedArtifactLeaseV3>,
    hybrid_responder: bool,
) -> io::Result<Arc<dyn Session>> {
    config.validate()?;
    let expected_carrier_limit =
        carrier_inbound_stream_limit_v3(config.max_inbound_streams).map_err(io::Error::other)?;
    if carrier.inbound_bidirectional_stream_capacity() != expected_carrier_limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "carrier stream limit does not match Session logical limit",
        ));
    }
    let deadline = config.deadlines.establish;
    let session = tokio::time::timeout(
        deadline,
        establish_inner_with_limit(carrier, config, limit, concurrency, lease, hybrid_responder),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Flowersec v5 establish timeout"))??;
    Ok(session)
}

async fn establish_session_v3_inner(
    carrier: Arc<dyn CarrierSessionV3>,
    config: SessionConfigV3,
) -> io::Result<Arc<SelfSession>> {
    establish_inner_with_limit(
        carrier,
        config,
        RpcFrameLimit::default(),
        DEFAULT_RPC_CONCURRENCY,
        None,
        false,
    )
    .await
}

async fn establish_inner_with_limit(
    carrier: Arc<dyn CarrierSessionV3>,
    config: SessionConfigV3,
    rpc_frame_limit: RpcFrameLimit,
    rpc_concurrency: NonZeroU16,
    lease: Option<ConsumedArtifactLeaseV3>,
    hybrid_responder: bool,
) -> io::Result<Arc<SelfSession>> {
    let locally_supported_features = if carrier
        .unreliable_message_max_size()
        .is_some_and(|maximum| maximum >= MAX_UNRELIABLE_WIRE_V3_BYTES)
    {
        UNRELIABLE_MESSAGES_FEATURE_V1
    } else {
        0
    };
    let (control, material) = match config.role {
        SessionRole::Client => {
            let control = carrier.open_stream().await?;
            let material = client_handshake_v3(&control, &config, locally_supported_features)
                .await
                .map_err(|error| config.authentication.handshake_error(error))?;
            (control, material)
        }
        SessionRole::Server => {
            let control = carrier.accept_stream().await?;
            let material = server_handshake_v3(
                &control,
                &config,
                locally_supported_features,
                hybrid_responder,
            )
            .await
            .map_err(|error| config.authentication.handshake_error(error))?;
            (control, material)
        }
    };
    let (send_direction, recv_direction, send_role) = match config.role {
        SessionRole::Client => (
            DirectionV3::ClientToServer,
            DirectionV3::ServerToClient,
            StreamOpenerRoleV3::Client,
        ),
        SessionRole::Server => (
            DirectionV3::ServerToClient,
            DirectionV3::ClientToServer,
            StreamOpenerRoleV3::Server,
        ),
    };
    let send_zero = derive_epoch_zero_v3(
        config.authentication.profile(),
        &material.session_prk,
        send_direction,
    )
    .map_err(proto)?;
    let recv_zero = derive_epoch_zero_v3(
        config.authentication.profile(),
        &material.session_prk,
        recv_direction,
    )
    .map_err(proto)?;
    let (incoming_tx, incoming_rx) = mpsc::channel(usize::from(config.max_inbound_streams));
    let mut send_roots = HashMap::new();
    send_roots.insert(0, send_zero);
    let mut recv_roots = HashMap::new();
    recv_roots.insert(0, recv_zero);
    let local_max_inbound_streams = config.max_inbound_streams;
    let session = Arc::new(SelfSession(EncryptedSessionV3 {
        carrier,
        rpc_frame_limit,
        rpc_concurrency,
        config,
        h3: material.h3,
        send_direction,
        recv_direction,
        control,
        state: Mutex::new(EngineStateV3 {
            send_epoch: 0,
            recv_epoch: 0,
            send_roots,
            recv_roots,
            control_send_sequence: 0,
            control_recv_epoch: 0,
            control_recv_sequence: 0,
        }),
        control_write: Mutex::new(()),
        control_terminal_committed: AtomicBool::new(false),
        open_lock: Arc::new(RwLock::new(())),
        rekey_lock: Arc::new(Mutex::new(())),
        rekeying: AtomicBool::new(false),
        rekey_changed: Notify::new(),
        inbound_responders: StdMutex::new(InboundResponderStateV3::default()),
        inbound_responders_changed: Notify::new(),
        rotation_budget: OnceLock::new(),
        next_stream_id: AtomicU64::new(match send_role {
            StreamOpenerRoleV3::Client => 1,
            StreamOpenerRoleV3::Server => 2,
        }),
        local_open_high_watermark: AtomicU64::new(0),
        outbound_ledger: Mutex::new(StreamLedgerV3::new(send_role)),
        peer_ledger: Mutex::new(StreamLedgerV3::new(match send_role {
            StreamOpenerRoleV3::Client => StreamOpenerRoleV3::Server,
            StreamOpenerRoleV3::Server => StreamOpenerRoleV3::Client,
        })),
        outbound_ledger_changed: Notify::new(),
        next_transition: AtomicU64::new(1),
        recv_transition: AtomicU64::new(0),
        sent_goaway: AtomicBool::new(false),
        sent_goaway_last: AtomicU64::new(0),
        received_goaway: AtomicBool::new(false),
        received_goaway_last: AtomicU64::new(0),
        received_session_close: OnceLock::new(),
        received_session_close_changed: Notify::new(),
        incoming_rx: Mutex::new(incoming_rx),
        incoming_tx,
        outbound_permits: Arc::new(Semaphore::new(usize::from(local_max_inbound_streams))),
        inbound_permits: Arc::new(Semaphore::new(usize::from(local_max_inbound_streams))),
        inbound_rpc_opened: AtomicBool::new(false),
        streams: StdMutex::new(HashMap::new()),
        pings: Arc::new(PendingPingsV3::default()),
        rekeys: Mutex::new(HashMap::new()),
        last_session_rekey_ack: Mutex::new(None),
        next_ping: AtomicU64::new(1),
        activity_generation: AtomicU64::new(0),
        activity_changed: Notify::new(),
        lifecycle: AtomicU8::new(SessionLifecycleV3::Opening as u8),
        close_complete: AtomicBool::new(false),
        admission_lease: StdMutex::new(lease),
        close_complete_changed: Notify::new(),
        close_error: StdMutex::new(None),
        canceled: CancellationToken::new(),
        io_tasks: TaskTracker::new(),
        terminal: StdMutex::new(None),
        rpc: SessionRpcPeerV3 {
            in_flight: Semaphore::new(usize::from(rpc_concurrency.get())),
            notification_writes: Arc::new(Semaphore::new(MAX_QUEUED_RPC_NOTIFICATIONS)),
            session: OnceLock::new(),
            serial: Arc::new(Mutex::new(())),
            stream: Arc::new(Mutex::new(None)),
            pending: Arc::new(StdMutex::new(HashMap::new())),
            next_request_id: AtomicU64::new(1),
            notifications: Arc::new(NotificationRegistryV3::default()),
        },
        unreliable: SessionUnreliableMessageChannelV3 {
            session: OnceLock::new(),
        },
        negotiated_features: material.negotiated_features,
        unreliable_send_sequence: StdMutex::new((0, 1)),
        unreliable_send_budget: Semaphore::new(UNRELIABLE_SEND_BUDGET),
        unreliable_receive_lock: Mutex::new(()),
        unreliable_replay: StdMutex::new(HashMap::new()),
        self_weak: OnceLock::new(),
    }));
    session
        .self_weak
        .set(Arc::downgrade(&session))
        .expect("session self reference is initialized once");
    session
        .rpc
        .session
        .set(Arc::downgrade(&session))
        .expect("RPC session reference is initialized once");
    session
        .unreliable
        .session
        .set(Arc::downgrade(&session))
        .expect("unreliable message session reference is initialized once");
    session
        .lifecycle
        .store(SessionLifecycleV3::Open as u8, Ordering::Release);
    let startup = session.io_tasks.token();
    let accept_session = session.clone();
    session
        .io_tasks
        .spawn(async move { accept_carrier_loop_v3(accept_session).await });
    let control_session = session.clone();
    session
        .io_tasks
        .spawn(async move { control_loop_v3(control_session).await });
    if !session.config.idle_timeout.is_zero() {
        let idle_session = session.clone();
        session
            .io_tasks
            .spawn(async move { idle_watchdog_v3(idle_session).await });
    }
    drop(startup);
    Ok(session)
}

struct SelfSession(EncryptedSessionV3);

#[derive(Clone, Debug)]
struct TerminalCauseV3 {
    kind: io::ErrorKind,
    message: String,
}

impl std::ops::Deref for SelfSession {
    type Target = EncryptedSessionV3;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::fmt::Debug for SelfSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

struct SessionRpcPeerV3 {
    in_flight: Semaphore,
    notification_writes: Arc<Semaphore>,
    session: OnceLock<Weak<SelfSession>>,
    serial: Arc<Mutex<()>>,
    stream: Arc<Mutex<Option<Arc<dyn ByteStream>>>>,
    pending: Arc<StdMutex<HashMap<u64, PendingRpcCallV3>>>,
    next_request_id: AtomicU64,
    notifications: Arc<NotificationRegistryV3>,
}

type PendingRpcCallV3 = (
    u32,
    oneshot::Sender<Result<RpcEnvelopeWireV3, SessionError>>,
);

struct PendingRpcGuardV3 {
    pending: Arc<StdMutex<HashMap<u64, PendingRpcCallV3>>>,
    id: u64,
}

impl Drop for PendingRpcGuardV3 {
    fn drop(&mut self) {
        self.pending
            .lock()
            .expect("RPC pending registry poisoned")
            .remove(&self.id);
    }
}

#[derive(Default)]
struct NotificationRegistryV3 {
    handlers: StdMutex<HashMap<u64, NotificationRegistrationV3>>,
    closed: AtomicBool,
    next_id: AtomicU64,
}

type NotificationHandlerV3 = Arc<dyn Fn(serde_json::Value) + Send + Sync>;
type NotificationRegistrationV3 = (u32, NotificationHandlerV3);

impl std::fmt::Debug for NotificationRegistryV3 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("NotificationRegistryV3 { <opaque> }")
    }
}

impl NotificationRegistryV3 {
    fn subscribe(
        self: &Arc<Self>,
        type_id: u32,
        handler: Arc<dyn Fn(serde_json::Value) + Send + Sync>,
    ) -> Result<NotificationSubscription, SessionError> {
        let mut handlers = self
            .handlers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.closed.load(Ordering::Relaxed) {
            return Err(SessionError::Closed);
        }
        let id = self
            .next_id
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| SessionError::ResourceExhausted)?;
        handlers.insert(id, (type_id, handler));
        let registry = Arc::clone(self);
        Ok(NotificationSubscription::new(move || {
            let removed = registry
                .handlers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&id);
            drop(removed);
        }))
    }

    fn dispatch(&self, type_id: u32, payload: serde_json::Value) {
        let handlers = self
            .handlers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .filter(|(registered, _)| *registered == type_id)
            .map(|(_, handler)| Arc::clone(handler))
            .collect::<Vec<_>>();
        for handler in handlers {
            let result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(payload.clone())));
            let _ = result;
        }
    }

    fn clear(&self) {
        let removed = {
            let mut handlers = self
                .handlers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.closed.store(true, Ordering::Relaxed);
            std::mem::take(&mut *handlers)
        };
        drop(removed);
    }
}

struct SessionUnreliableMessageChannelV3 {
    session: OnceLock<Weak<SelfSession>>,
}

impl std::fmt::Debug for SessionUnreliableMessageChannelV3 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SessionUnreliableMessageChannelV3(..)")
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ReplayWindowV3 {
    highest: Option<u64>,
    seen: u128,
}

impl ReplayWindowV3 {
    fn contains(&self, sequence: u64) -> bool {
        let Some(highest) = self.highest else {
            return false;
        };
        if sequence > highest {
            return false;
        }
        let distance = highest - sequence;
        distance >= 128 || self.seen & (1_u128 << distance) != 0
    }

    fn insert(&mut self, sequence: u64) {
        match self.highest {
            None => {
                self.highest = Some(sequence);
                self.seen = 1;
            }
            Some(highest) if sequence > highest => {
                let distance = sequence - highest;
                self.seen = if distance >= 128 {
                    1
                } else {
                    (self.seen << distance) | 1
                };
                self.highest = Some(sequence);
            }
            Some(highest) => {
                let distance = highest - sequence;
                if distance < 128 {
                    self.seen |= 1_u128 << distance;
                }
            }
        }
    }
}

struct PendingSessionRekeyV3 {
    payload: [u8; 20],
    sender: oneshot::Sender<()>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AckDispositionV3 {
    Pending,
    Duplicate,
}

fn classify_ack_v3<T: Eq>(
    pending: Option<&T>,
    last: Option<&T>,
    received: &T,
) -> io::Result<AckDispositionV3> {
    if last.is_some_and(|value| value == received) {
        return Ok(AckDispositionV3::Duplicate);
    }
    if pending.is_some_and(|value| value == received) {
        return Ok(AckDispositionV3::Pending);
    }
    Err(invalid("unexpected rekey ACK"))
}

impl std::fmt::Debug for SessionRpcPeerV3 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SessionRpcPeerV3(..)")
    }
}

#[async_trait]
impl RpcPeer for SessionRpcPeerV3 {
    async fn call(
        &self,
        type_id: u32,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, RpcCallError> {
        rpc_call_v3(self, type_id, request).await
    }
    async fn notify(&self, type_id: u32, request: serde_json::Value) -> Result<(), SessionError> {
        rpc_notify_v3(self, type_id, request)
            .await
            .map_err(|error| SessionError::from_io(&error))
    }

    fn subscribe_notification(
        &self,
        type_id: u32,
        handler: Arc<dyn Fn(serde_json::Value) + Send + Sync>,
    ) -> Result<NotificationSubscription, SessionError> {
        if type_id == 0 {
            return Err(SessionError::OperationFailed);
        }
        self.notifications.subscribe(type_id, handler)
    }
}

#[async_trait]
impl UnreliableMessageChannel for SessionUnreliableMessageChannelV3 {
    fn max_message_size(&self) -> usize {
        MAX_UNRELIABLE_PLAINTEXT_V3_BYTES
    }

    async fn send(
        &self,
        payload: Bytes,
        expires_at: SystemTime,
    ) -> Result<UnreliableSendOutcome, UnreliableMessageError> {
        let session = self
            .session
            .get()
            .and_then(Weak::upgrade)
            .ok_or(UnreliableMessageError::Closed)?;
        send_unreliable_message_v3(&session, payload, expires_at).await
    }

    async fn receive(&self) -> Result<Bytes, UnreliableMessageError> {
        let session = self
            .session
            .get()
            .and_then(Weak::upgrade)
            .ok_or(UnreliableMessageError::Closed)?;
        receive_unreliable_message_v3(&session).await
    }
}

#[async_trait]
impl Session for SelfSession {
    fn uses_hybrid_key_exchange(&self) -> bool {
        self.config.suite == CipherSuiteV3::XWing
    }
    fn remaining_stream_ids(&self) -> Option<u64> {
        if self.lifecycle() != SessionLifecycleV3::Open
            || self.sent_goaway.load(Ordering::Acquire)
            || self.received_goaway.load(Ordering::Acquire)
        {
            return Some(0);
        }
        Some(
            MAX_LEDGER_SLOTS.saturating_sub(
                self.next_stream_id
                    .load(Ordering::Acquire)
                    .saturating_sub(1)
                    / 2,
            ),
        )
    }
    async fn wait_for_stream_budget(&self, minimum: u64) {
        let (_, ready) = self
            .rotation_budget
            .get_or_init(|| (minimum, tokio_util::sync::CancellationToken::new()));
        if self.remaining_stream_ids().unwrap_or(0) <= minimum {
            return;
        }
        ready.cancelled().await;
    }
    fn admission_binding(&self) -> Option<[u8; 32]> {
        Some(self.config.local_admission_binding)
    }
    fn business_stream_counts(&self) -> Option<(usize, usize)> {
        Some(
            self.live_streams()
                .into_iter()
                .filter(|s| s.kind != RESERVED_RPC_KIND)
                .fold((0, 0), |(active, retained), s| {
                    let open = !s.reset.load(Ordering::Acquire)
                        && !(s.local_fin.load(Ordering::Acquire)
                            && s.remote_fin.load(Ordering::Acquire));
                    (active + usize::from(open), retained + 1)
                }),
        )
    }
    #[cfg(test)]
    fn internal_test_inbound_available_permits(&self) -> usize {
        self.inbound_permits.available_permits()
    }
    #[cfg(test)]
    fn internal_test_registered_streams(&self) -> usize {
        self.streams.lock().unwrap().len()
    }
    #[cfg(test)]
    async fn internal_test_send_goaway(&self, reason: u16) -> Result<(), SessionError> {
        send_goaway_v3(self, reason)
            .await
            .map_err(|error| SessionError::from_io(&error))
    }
    fn rpc(&self) -> &dyn RpcPeer {
        &self.rpc
    }
    fn unreliable_messages(&self) -> Result<&dyn UnreliableMessageChannel, UnreliableMessageError> {
        if self.negotiated_features & UNRELIABLE_MESSAGES_FEATURE_V1 == 0 {
            return Err(UnreliableMessageError::Unavailable);
        }
        Ok(&self.unreliable)
    }
    async fn open_stream(
        &self,
        kind: &str,
        metadata: StreamMetadata,
    ) -> Result<Box<dyn ByteStream>, SessionError> {
        if kind == RESERVED_RPC_KIND {
            return Err(SessionError::OperationFailed);
        }
        open_stream_v3(self, kind, metadata.values().clone())
            .await
            .map_err(|error| SessionError::from_io(&error))
    }
    async fn accept_stream(&self) -> Result<IncomingStream, SessionError> {
        let mut incoming = self.incoming_rx.lock().await;
        tokio::select! {
            biased;
            _ = self.canceled.cancelled() => Err(terminal_error_v3(self)),
            value = incoming.recv() => value.ok_or_else(|| terminal_error_v3(self)),
        }
        .map_err(|error| SessionError::from_io(&error))
    }
    async fn rekey(&self) -> Result<(), SessionError> {
        rekey_v3(self).await.map_err(|error| {
            let public = SessionError::from_io(&error);
            match public {
                SessionError::Canceled
                | SessionError::Closed
                | SessionError::GoingAway
                | SessionError::ResourceExhausted => public,
                _ => SessionError::RekeyFailed,
            }
        })
    }
    async fn probe_liveness(&self) -> Result<Duration, SessionError> {
        probe_v3(self).await.map_err(|error| {
            let public = SessionError::from_io(&error);
            match public {
                SessionError::Canceled | SessionError::Closed | SessionError::GoingAway => public,
                _ => SessionError::LivenessFailed,
            }
        })
    }
    async fn wait_termination(&self) -> SessionTermination {
        self.canceled.cancelled().await;
        SessionTermination {
            error: SessionError::from_io(&terminal_error_v3(self)),
        }
    }
    async fn close(&self) -> Result<(), SessionError> {
        close_session_v3(self)
            .await
            .map_err(|error| SessionError::from_io(&error))
    }
}

async fn send_unreliable_message_v3(
    session: &SelfSession,
    payload: Bytes,
    expires_at: SystemTime,
) -> Result<UnreliableSendOutcome, UnreliableMessageError> {
    if session.negotiated_features & UNRELIABLE_MESSAGES_FEATURE_V1 == 0 {
        return Err(UnreliableMessageError::Unavailable);
    }
    if payload.is_empty() {
        return Err(UnreliableMessageError::InvalidMessage);
    }
    if payload.len() > MAX_UNRELIABLE_PLAINTEXT_V3_BYTES {
        return Err(UnreliableMessageError::TooLarge);
    }
    let expires_at_unix_ms = unix_millis(expires_at)?;
    if expires_at_unix_ms <= unix_millis(SystemTime::now())? {
        return Ok(UnreliableSendOutcome::DroppedExpired);
    }
    if session.is_closed() {
        return Err(UnreliableMessageError::Closed);
    }
    let Ok(_send_permit) = session.unreliable_send_budget.try_acquire() else {
        return Ok(UnreliableSendOutcome::DroppedBudget);
    };
    if expires_at_unix_ms <= unix_millis(SystemTime::now())? {
        return Ok(UnreliableSendOutcome::DroppedExpired);
    }

    let wire = {
        let state = session.state.lock().await;
        let epoch = state.send_epoch;
        let roots = state
            .send_roots
            .get(&epoch)
            .ok_or(UnreliableMessageError::OperationFailed)?;
        let material = derive_unreliable_material_v3(
            session.profile(),
            roots,
            &session.h3,
            session.send_direction,
            epoch,
        )
        .map_err(|_| UnreliableMessageError::OperationFailed)?;
        let sequence = {
            let mut sequence = session
                .unreliable_send_sequence
                .lock()
                .expect("unreliable send sequence lock poisoned");
            if sequence.0 != epoch {
                *sequence = (epoch, 1);
            }
            let value = sequence.1;
            sequence.1 = value
                .checked_add(1)
                .ok_or(UnreliableMessageError::OperationFailed)?;
            value
        };
        let header = UnreliableHeaderV3 {
            epoch,
            sequence,
            expires_at_unix_ms,
            ciphertext_length: (payload.len() + AEAD_TAG_V3_SIZE) as u32,
        };
        let raw_header = header
            .encode(session.profile())
            .map_err(|_| UnreliableMessageError::OperationFailed)?;
        let ciphertext = seal_unreliable_v3(
            session.profile(),
            session.config.suite,
            &material,
            &session.h3,
            session.send_direction,
            header,
            &payload,
        )
        .map_err(|_| UnreliableMessageError::OperationFailed)?;
        let mut wire = Vec::with_capacity(raw_header.len() + ciphertext.len());
        wire.extend_from_slice(&raw_header);
        wire.extend_from_slice(&ciphertext);
        Bytes::from(wire)
    };

    if let Err(error) = session.carrier.send_unreliable_message(wire).await {
        return map_carrier_unreliable_send_error(error);
    }
    touch_activity_v3(session);
    Ok(UnreliableSendOutcome::Accepted)
}

async fn receive_unreliable_message_v3(
    session: &SelfSession,
) -> Result<Bytes, UnreliableMessageError> {
    if session.negotiated_features & UNRELIABLE_MESSAGES_FEATURE_V1 == 0 {
        return Err(UnreliableMessageError::Unavailable);
    }
    let _receive = session.unreliable_receive_lock.lock().await;
    loop {
        let wire = tokio::select! {
            biased;
            _ = session.canceled.cancelled() => return Err(UnreliableMessageError::Closed),
            result = session.carrier.receive_unreliable_message() => {
                result.map_err(map_carrier_unreliable_error)?
            }
        };
        if is_previous_version_unreliable_datagram_v3(&wire) {
            fail_session_v3(session, invalid("previous protocol unreliable frame"));
            return Err(UnreliableMessageError::Closed);
        }
        if !(UNRELIABLE_HEADER_V3_SIZE + AEAD_TAG_V3_SIZE + 1..=MAX_UNRELIABLE_WIRE_V3_BYTES)
            .contains(&wire.len())
        {
            continue;
        }
        let Ok(header) =
            UnreliableHeaderV3::decode(session.profile(), &wire[..UNRELIABLE_HEADER_V3_SIZE])
        else {
            continue;
        };
        if wire.len() != UNRELIABLE_HEADER_V3_SIZE + header.ciphertext_length as usize
            || header.expires_at_unix_ms <= unix_millis(SystemTime::now())?
        {
            continue;
        }
        {
            let replay = session
                .unreliable_replay
                .lock()
                .expect("unreliable replay lock poisoned");
            if replay
                .get(&header.epoch)
                .is_some_and(|window| window.contains(header.sequence))
            {
                continue;
            }
        }
        let plaintext = {
            let state = session.state.lock().await;
            if !unreliable_receive_epoch_is_committed_v3(state.recv_epoch, header.epoch) {
                continue;
            }
            let Some(roots) = state.recv_roots.get(&header.epoch) else {
                continue;
            };
            let Ok(material) = derive_unreliable_material_v3(
                session.profile(),
                roots,
                &session.h3,
                session.recv_direction,
                header.epoch,
            ) else {
                continue;
            };
            let Ok(plaintext) = open_unreliable_v3(
                session.profile(),
                session.config.suite,
                &material,
                &session.h3,
                session.recv_direction,
                header,
                &wire[UNRELIABLE_HEADER_V3_SIZE..],
            ) else {
                continue;
            };
            plaintext
        };
        if header.expires_at_unix_ms <= unix_millis(SystemTime::now())? {
            continue;
        }
        let mut replay = session
            .unreliable_replay
            .lock()
            .expect("unreliable replay lock poisoned");
        record_unreliable_sequence_v3(&mut replay, header.epoch, header.sequence);
        touch_activity_v3(session);
        return Ok(Bytes::from(plaintext));
    }
}

fn unix_millis(value: SystemTime) -> Result<u64, UnreliableMessageError> {
    let millis = value
        .duration_since(UNIX_EPOCH)
        .map_err(|_| UnreliableMessageError::InvalidMessage)?
        .as_millis();
    u64::try_from(millis).map_err(|_| UnreliableMessageError::InvalidMessage)
}

fn record_unreliable_sequence_v3(
    replay: &mut HashMap<u32, ReplayWindowV3>,
    epoch: u32,
    sequence: u64,
) {
    let inserted_epoch = !replay.contains_key(&epoch);
    replay.entry(epoch).or_default().insert(sequence);
    if inserted_epoch {
        replay.retain(|candidate, _| !(*candidate < epoch && epoch - *candidate > 1));
    }
}

fn unreliable_receive_epoch_is_committed_v3(recv_epoch: u32, message_epoch: u32) -> bool {
    message_epoch <= recv_epoch && recv_epoch - message_epoch <= 1
}

fn is_previous_version_unreliable_datagram_v3(wire: &[u8]) -> bool {
    wire.len() >= 5
        && wire[0] == b'F'
        && wire[1] == b'S'
        && wire[2] == b'D'
        && (wire[3] != b'5' || wire[4] != 5)
}

fn map_carrier_unreliable_error(error: CarrierUnreliableMessageErrorV3) -> UnreliableMessageError {
    match error {
        CarrierUnreliableMessageErrorV3::Unavailable => UnreliableMessageError::Unavailable,
        CarrierUnreliableMessageErrorV3::TooLarge => UnreliableMessageError::TooLarge,
        CarrierUnreliableMessageErrorV3::Dropped => UnreliableMessageError::OperationFailed,
        CarrierUnreliableMessageErrorV3::Closed => UnreliableMessageError::Closed,
    }
}

fn map_carrier_unreliable_send_error(
    error: CarrierUnreliableMessageErrorV3,
) -> Result<UnreliableSendOutcome, UnreliableMessageError> {
    match error {
        CarrierUnreliableMessageErrorV3::Dropped => Ok(UnreliableSendOutcome::DroppedCarrier),
        CarrierUnreliableMessageErrorV3::Unavailable => Err(UnreliableMessageError::Unavailable),
        CarrierUnreliableMessageErrorV3::TooLarge => Err(UnreliableMessageError::TooLarge),
        CarrierUnreliableMessageErrorV3::Closed => Err(UnreliableMessageError::Closed),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn resource_exhausted(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::OutOfMemory, message)
}
fn next_session_transition_v3(current: u64) -> Option<u64> {
    (current != 0).then(|| current.wrapping_add(1))
}
fn expected_session_transition_v3(current: u64) -> Option<u64> {
    current.checked_add(1)
}
fn closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "Flowersec v5 session closed",
    )
}

fn record_terminal_v3(session: &EncryptedSessionV3, error: &io::Error) {
    let mut terminal = session.terminal.lock().expect("terminal lock poisoned");
    if terminal.is_none() {
        *terminal = Some(TerminalCauseV3 {
            kind: error.kind(),
            message: error.to_string(),
        });
    }
}

fn terminal_error_v3(session: &EncryptedSessionV3) -> io::Error {
    session
        .terminal
        .lock()
        .expect("terminal lock poisoned")
        .as_ref()
        .map(|cause| io::Error::new(cause.kind, cause.message.clone()))
        .unwrap_or_else(closed)
}
fn proto(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[derive(Clone)]
pub(crate) enum SessionAuthentication {
    PreShared(Zeroizing<[u8; 32]>),
    Endpoint {
        auth: TunnelAuth,
        group: String,
        audience: String,
    },
}

impl From<[u8; 32]> for SessionAuthentication {
    fn from(psk: [u8; 32]) -> Self {
        Self::PreShared(Zeroizing::new(psk))
    }
}

impl SessionAuthentication {
    fn handshake_error(&self, error: io::Error) -> io::Error {
        if matches!(self, Self::Endpoint { .. }) && error.kind() == io::ErrorKind::InvalidData {
            io::Error::new(io::ErrorKind::InvalidData, crate::EndpointAuthError)
        } else {
            error
        }
    }

    pub(crate) fn profile(&self) -> WireProfile {
        match self {
            Self::PreShared(_) => WireProfile::TransportV5,
            Self::Endpoint { .. } => WireProfile::EndpointAuth,
        }
    }

    fn psk(&self) -> io::Result<&[u8; 32]> {
        match self {
            Self::PreShared(psk) => Ok(psk),
            Self::Endpoint { .. } => Err(invalid("unexpected handshake rejection")),
        }
    }
}

impl WireProfile {
    fn handshake_domain(self) -> &'static [u8] {
        match self {
            Self::TransportV5 => HANDSHAKE_DOMAIN_V3,
            Self::EndpointAuth => b"flowersec-tunnel-auth-v1-handshake\0",
        }
    }
    fn server_finished(self) -> &'static [u8] {
        match self {
            Self::TransportV5 => SERVER_FINISHED_LABEL_V3,
            Self::EndpointAuth => b"flowersec tunnel-auth v1 server finished",
        }
    }
    fn client_finished(self) -> &'static [u8] {
        match self {
            Self::TransportV5 => CLIENT_FINISHED_LABEL_V3,
            Self::EndpointAuth => b"flowersec tunnel-auth v1 client finished",
        }
    }
    fn handshake_magic(self) -> &'static [u8; 4] {
        match self {
            Self::TransportV5 => b"FSH5",
            Self::EndpointAuth => b"FTH1",
        }
    }
}

async fn client_handshake_v3(
    control: &Arc<dyn CarrierStreamV3>,
    config: &SessionConfigV3,
    locally_supported_features: u32,
) -> io::Result<HandshakeMaterialV3> {
    let (private, public) =
        generate_ephemeral_keypair(handshake_suite(config.suite)).map_err(proto)?;
    let mut nonce = [0; 32];
    rand::fill(&mut nonce);
    let profile = config.authentication.profile();
    let (hpke_enc_b64u, salt) = match &config.authentication {
        SessionAuthentication::PreShared(psk) => (None, psk.clone()),
        SessionAuthentication::Endpoint {
            auth,
            group,
            audience,
        } => {
            let (enc, salt) = auth
                .initiate(&config.binding(auth, group, audience)?)
                .map_err(proto)?;
            (Some(b64(&enc)), salt)
        }
    };
    let preface = control_preface(profile);
    let init = ClientInitWire {
        channel_id: config.channel_id.clone(),
        client_admission_binding_b64u: b64(&config.local_admission_binding),
        client_endpoint_instance_id: config
            .local_endpoint_instance_id
            .clone()
            .unwrap_or_default(),
        client_eph_pub_b64u: b64(&public),
        client_role: 1,
        hpke_enc_b64u,
        max_inbound_streams: config.max_inbound_streams,
        nonce_c_b64u: b64(&nonce),
        profile: profile.name().into(),
        selected_features: locally_supported_features,
        session_contract_hash_b64u: b64(&config.session_contract_hash),
        suite: suite_id(config.suite),
    };
    let init_raw = handshake_frame(profile, 1, &init)?;
    write_all_v3(control, &preface).await?;
    write_all_v3(control, &init_raw).await?;
    let server_raw = read_handshake_frame(profile, control, 2).await?;
    if server_raw[5] == 4 {
        let h0 = hash_parts(&[HANDSHAKE_DOMAIN_V3, &preface, &length_prefix(&init_raw)]);
        verify_unavailable(&server_raw, config, &h0)?;
        control.close_write().await?;
        return Err(io::Error::other(HybridUnavailable));
    }
    let server: ServerFinishedWire = canonical_handshake_v3(&server_raw[HANDSHAKE_HEADER_BYTES..])?;
    validate_server_v3(&server, config, locally_supported_features)?;
    let peer_public = decode_b64(&server.server_eph_pub_b64u)?;
    let shared = private.derive_shared_secret(&peer_public).map_err(proto)?;
    let handshake_prk = Zeroizing::new(hkdf_extract_v3(salt.as_ref(), shared.expose()));
    let h0 = hash_parts(&[
        profile.handshake_domain(),
        &preface,
        &length_prefix(&init_raw),
    ]);
    let core = ServerCoreWire::from(&server);
    let core_raw = handshake_frame(profile, 2, &core)?;
    let h1 = hash_parts(&[&h0, &length_prefix(&core_raw)]);
    let expected_server = confirm_v3(&handshake_prk, profile.server_finished(), &h1)?;
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        &decode_fixed_32(&server.server_confirm_b64u)?[..],
        &expected_server[..],
    )) {
        return Err(invalid("FSH5 server confirmation mismatch"));
    }
    let client_core = ClientCoreWire {
        handshake_id: server.handshake_id.clone(),
    };
    let client_core_raw = handshake_frame(profile, 3, &client_core)?;
    let h2 = hash_parts(&[
        &h1,
        &length_prefix(&server_raw),
        &length_prefix(&client_core_raw),
    ]);
    let client_confirm = confirm_v3(&handshake_prk, profile.client_finished(), &h2)?;
    let finished = ClientFinishedWire {
        client_confirm_b64u: b64(&client_confirm),
        handshake_id: server.handshake_id,
    };
    let finished_raw = handshake_frame(profile, 3, &finished)?;
    write_all_v3(control, &finished_raw).await?;
    let h3 = hash_parts(&[&h2, &length_prefix(&finished_raw)]);
    Ok(HandshakeMaterialV3 {
        h3,
        session_prk: hkdf_extract_v3(&h3, handshake_prk.as_ref()),
        negotiated_features: server.selected_features,
    })
}

async fn server_handshake_v3(
    control: &Arc<dyn CarrierStreamV3>,
    config: &SessionConfigV3,
    locally_supported_features: u32,
    hybrid_responder: bool,
) -> io::Result<HandshakeMaterialV3> {
    let mut preface = [0; CONTROL_PREFACE_BYTES];
    read_exact_v3(control, &mut preface).await?;
    let profile = config.authentication.profile();
    if preface != control_preface(profile) {
        return Err(invalid("invalid FSC5 control preface"));
    }
    let init_raw = read_handshake_frame(profile, control, 1).await?;
    let init: ClientInitWire = canonical_handshake_v3(&init_raw[HANDSHAKE_HEADER_BYTES..])?;
    validate_client_v3(&init, config)?;
    let peer_public = decode_b64(&init.client_eph_pub_b64u)?;
    if config.suite == CipherSuiteV3::XWing && !hybrid_responder {
        if peer_public.len() != x_wing::ENCAPSULATION_KEY_SIZE {
            return Err(invalid("invalid hybrid key length"));
        }
        let h0 = hash_parts(&[HANDSHAKE_DOMAIN_V3, &preface, &length_prefix(&init_raw)]);
        let core = UnavailableCore {
            reason: "hybrid_unavailable".into(),
            server_admission_binding_b64u: b64(&config.local_admission_binding),
            server_endpoint_instance_id: config
                .local_endpoint_instance_id
                .clone()
                .unwrap_or_default(),
            suite: 3,
        };
        let tag = unavailable_mac(config.authentication.psk()?, &h0, &core)?
            .finalize()
            .into_bytes();
        write_all_v3(
            control,
            &handshake_frame_v3(
                4,
                &UnavailableWire {
                    core,
                    tag_b64u: b64(&tag),
                },
            )?,
        )
        .await?;
        control.close_write().await?;
        if control.read(&mut [0; 1]).await? != 0 {
            return Err(invalid("trailing rejection data"));
        }
        return Err(io::Error::other(HybridUnavailable));
    }
    let (public, shared) =
        crate::crypto_v3::server_key_share(handshake_suite(config.suite), &peer_public)
            .map_err(proto)?;
    let salt = match &config.authentication {
        SessionAuthentication::PreShared(psk) => psk.clone(),
        SessionAuthentication::Endpoint {
            auth,
            group,
            audience,
        } => {
            let enc = decode_fixed_32(
                init.hpke_enc_b64u
                    .as_deref()
                    .ok_or_else(|| invalid("missing encapsulation"))?,
            )?;
            auth.respond(&config.binding(auth, group, audience)?, &enc)
                .map_err(proto)?
        }
    };
    let handshake_prk = Zeroizing::new(hkdf_extract_v3(salt.as_ref(), shared.expose()));
    let mut nonce = [0; 32];
    let mut handshake_id = [0; 16];
    rand::fill(&mut nonce);
    rand::fill(&mut handshake_id);
    let core = ServerCoreWire {
        handshake_id: b64(&handshake_id),
        max_inbound_streams: config.max_inbound_streams,
        nonce_s_b64u: b64(&nonce),
        selected_features: init.selected_features & locally_supported_features,
        server_admission_binding_b64u: b64(&config.local_admission_binding),
        server_endpoint_instance_id: config
            .local_endpoint_instance_id
            .clone()
            .unwrap_or_default(),
        server_eph_pub_b64u: b64(&public),
        session_contract_hash_b64u: b64(&config.session_contract_hash),
    };
    let h0 = hash_parts(&[
        profile.handshake_domain(),
        &preface,
        &length_prefix(&init_raw),
    ]);
    let core_raw = handshake_frame(profile, 2, &core)?;
    let h1 = hash_parts(&[&h0, &length_prefix(&core_raw)]);
    let confirm = confirm_v3(&handshake_prk, profile.server_finished(), &h1)?;
    let finished = ServerFinishedWire {
        handshake_id: core.handshake_id.clone(),
        max_inbound_streams: core.max_inbound_streams,
        nonce_s_b64u: core.nonce_s_b64u.clone(),
        selected_features: core.selected_features,
        server_admission_binding_b64u: core.server_admission_binding_b64u.clone(),
        server_confirm_b64u: b64(&confirm),
        server_endpoint_instance_id: core.server_endpoint_instance_id.clone(),
        server_eph_pub_b64u: core.server_eph_pub_b64u.clone(),
        session_contract_hash_b64u: core.session_contract_hash_b64u.clone(),
    };
    let server_raw = handshake_frame(profile, 2, &finished)?;
    write_all_v3(control, &server_raw).await?;
    let client_raw = read_handshake_frame(profile, control, 3).await?;
    let client: ClientFinishedWire = canonical_handshake_v3(&client_raw[HANDSHAKE_HEADER_BYTES..])?;
    if client.handshake_id != core.handshake_id {
        return Err(invalid("FSH5 handshake ID mismatch"));
    }
    let client_core_raw = handshake_frame(
        profile,
        3,
        &ClientCoreWire {
            handshake_id: client.handshake_id.clone(),
        },
    )?;
    let h2 = hash_parts(&[
        &h1,
        &length_prefix(&server_raw),
        &length_prefix(&client_core_raw),
    ]);
    let expected_client = confirm_v3(&handshake_prk, profile.client_finished(), &h2)?;
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        &decode_fixed_32(&client.client_confirm_b64u)?[..],
        &expected_client[..],
    )) {
        return Err(invalid("FSH5 client confirmation mismatch"));
    }
    let h3 = hash_parts(&[&h2, &length_prefix(&client_raw)]);
    Ok(HandshakeMaterialV3 {
        h3,
        session_prk: hkdf_extract_v3(&h3, handshake_prk.as_ref()),
        negotiated_features: core.selected_features,
    })
}

fn validate_client_v3(init: &ClientInitWire, config: &SessionConfigV3) -> io::Result<()> {
    let profile = config.authentication.profile();
    if init.profile != profile.name()
        || init.hpke_enc_b64u.is_some() != (profile == WireProfile::EndpointAuth)
        || init.channel_id != config.channel_id
        || init.client_role != 1
        || init.suite != suite_id(config.suite)
        || init.selected_features & !KNOWN_FEATURES_V3 != 0
        || init.max_inbound_streams != config.max_inbound_streams
        || decode_fixed_32(&init.session_contract_hash_b64u)? != config.session_contract_hash
    {
        return Err(invalid("invalid FSH5 CLIENT_INIT"));
    }
    validate_peer_binding_v3(&init.client_admission_binding_b64u, config)?;
    validate_peer_endpoint_v3(&init.client_endpoint_instance_id, config)
}

fn validate_server_v3(
    server: &ServerFinishedWire,
    config: &SessionConfigV3,
    offered_features: u32,
) -> io::Result<()> {
    if server.selected_features & !KNOWN_FEATURES_V3 != 0
        || server.selected_features & !offered_features != 0
        || server.max_inbound_streams != config.max_inbound_streams
        || decode_fixed_32(&server.session_contract_hash_b64u)? != config.session_contract_hash
        || decode_b64(&server.handshake_id)?.len() != 16
    {
        return Err(invalid("invalid FSH5 SERVER_FINISHED"));
    }
    validate_peer_binding_v3(&server.server_admission_binding_b64u, config)?;
    validate_peer_endpoint_v3(&server.server_endpoint_instance_id, config)
}

fn validate_peer_binding_v3(encoded: &str, config: &SessionConfigV3) -> io::Result<()> {
    let got = decode_fixed_32(encoded)?;
    if got == [0; 32]
        || config
            .peer_admission_binding
            .is_some_and(|expected| expected != got)
    {
        return Err(invalid("FSH5 admission binding mismatch"));
    }
    Ok(())
}

fn validate_peer_endpoint_v3(got: &str, config: &SessionConfigV3) -> io::Result<()> {
    let valid = match config.path {
        PathKind::Direct => got.is_empty(),
        PathKind::Tunnel => config
            .expected_peer_endpoint_instance_id
            .as_deref()
            .is_some_and(|expected| expected == got),
    };
    if !valid {
        return Err(invalid("FSH5 endpoint instance mismatch"));
    }
    Ok(())
}

fn handshake_suite(suite: CipherSuiteV3) -> Suite {
    match suite {
        CipherSuiteV3::ChaCha20Poly1305 => Suite::X25519HkdfSha256Aes256Gcm,
        CipherSuiteV3::Aes256Gcm => Suite::P256HkdfSha256Aes256Gcm,
        CipherSuiteV3::XWing => Suite::XWing,
    }
}
fn suite_id(suite: CipherSuiteV3) -> u16 {
    match suite {
        CipherSuiteV3::ChaCha20Poly1305 => 1,
        CipherSuiteV3::Aes256Gcm => 2,
        CipherSuiteV3::XWing => 3,
    }
}
#[cfg(test)]
fn control_preface_v3() -> [u8; CONTROL_PREFACE_BYTES] {
    control_preface(WireProfile::TransportV5)
}
fn control_preface(profile: WireProfile) -> [u8; CONTROL_PREFACE_BYTES] {
    let mut raw = [0; CONTROL_PREFACE_BYTES];
    raw[..4].copy_from_slice(match profile {
        WireProfile::TransportV5 => b"FSC5",
        WireProfile::EndpointAuth => b"FTC1",
    });
    raw[4] = profile.version();
    raw[5] = 1;
    raw
}
fn handshake_frame_v3<T: Serialize>(kind: u8, message: &T) -> io::Result<Vec<u8>> {
    handshake_frame(WireProfile::TransportV5, kind, message)
}
fn handshake_frame<T: Serialize>(
    profile: WireProfile,
    kind: u8,
    message: &T,
) -> io::Result<Vec<u8>> {
    let payload = serde_json::to_vec(message).map_err(proto)?;
    if payload.is_empty() || payload.len() > MAX_HANDSHAKE_PAYLOAD_BYTES {
        return Err(invalid("FSH5 payload length"));
    }
    let mut raw = Vec::with_capacity(HANDSHAKE_HEADER_BYTES + payload.len());
    raw.extend_from_slice(profile.handshake_magic());
    raw.extend_from_slice(&[profile.version(), kind, 0, 0]);
    raw.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    raw.extend_from_slice(&payload);
    Ok(raw)
}
async fn read_handshake_frame(
    profile: WireProfile,
    control: &Arc<dyn CarrierStreamV3>,
    kind: u8,
) -> io::Result<Vec<u8>> {
    let mut header = [0; HANDSHAKE_HEADER_BYTES];
    read_exact_v3(control, &mut header).await?;
    if &header[..4] != profile.handshake_magic()
        || header[4] != profile.version()
        || (header[5] != kind
            && !(profile == WireProfile::TransportV5 && kind == 2 && header[5] == 4))
        || header[6] != 0
        || header[7] != 0
    {
        return Err(invalid("invalid FSH5 header"));
    }
    let length = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
    if length == 0 || length > MAX_HANDSHAKE_PAYLOAD_BYTES {
        return Err(invalid("invalid FSH5 length"));
    }
    let mut raw = header.to_vec();
    raw.resize(HANDSHAKE_HEADER_BYTES + length, 0);
    read_exact_v3(control, &mut raw[HANDSHAKE_HEADER_BYTES..]).await?;
    Ok(raw)
}
fn canonical_handshake_v3<T>(payload: &[u8]) -> io::Result<T>
where
    T: serde::de::DeserializeOwned + Serialize,
{
    let value: T = serde_json::from_slice(payload).map_err(proto)?;
    if serde_json::to_vec(&value).map_err(proto)? != payload {
        return Err(invalid("non-canonical FSH5 JSON"));
    }
    Ok(value)
}
fn b64(raw: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(raw)
}
fn decode_b64(value: &str) -> io::Result<Vec<u8>> {
    let raw = URL_SAFE_NO_PAD.decode(value).map_err(proto)?;
    if b64(&raw) != value {
        return Err(invalid("non-canonical base64url"));
    }
    Ok(raw)
}
fn decode_fixed_32(value: &str) -> io::Result<[u8; 32]> {
    decode_b64(value)?
        .try_into()
        .map_err(|_| invalid("expected 32-byte base64url value"))
}
fn length_prefix(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + raw.len());
    out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    out.extend_from_slice(raw);
    out
}
fn hash_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}
#[derive(Debug, thiserror::Error)]
#[error("hybrid key exchange unavailable")]
pub(crate) struct HybridUnavailable;

#[derive(Deserialize, Serialize)]
struct UnavailableCore {
    reason: String,
    server_admission_binding_b64u: String,
    server_endpoint_instance_id: String,
    suite: u16,
}

#[derive(Deserialize, Serialize)]
struct UnavailableWire {
    #[serde(flatten)]
    core: UnavailableCore,
    tag_b64u: String,
}

fn unavailable_mac(
    psk: &[u8; 32],
    h0: &[u8; 32],
    core: &UnavailableCore,
) -> io::Result<Hmac<Sha256>> {
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::from_prk(psk)
        .map_err(proto)?
        .expand(b"flowersec v5 server hybrid unavailable", &mut key[..])
        .map_err(proto)?;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key[..]).map_err(proto)?;
    mac.update(h0);
    mac.update(&length_prefix(&serde_json::to_vec(core).map_err(proto)?));
    Ok(mac)
}

fn verify_unavailable(raw: &[u8], config: &SessionConfigV3, h0: &[u8; 32]) -> io::Result<()> {
    let wire: UnavailableWire = canonical_handshake_v3(&raw[HANDSHAKE_HEADER_BYTES..])?;
    if config.suite != CipherSuiteV3::XWing
        || wire.core.reason != "hybrid_unavailable"
        || wire.core.suite != 3
    {
        return Err(invalid("unexpected rejection"));
    }
    validate_peer_binding_v3(&wire.core.server_admission_binding_b64u, config)?;
    validate_peer_endpoint_v3(&wire.core.server_endpoint_instance_id, config)?;
    unavailable_mac(config.authentication.psk()?, h0, &wire.core)?
        .verify_slice(&decode_fixed_32(&wire.tag_b64u)?)
        .map_err(proto)
}

fn hkdf_extract_v3(salt: &[u8], input: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), input);
    let mut out = [0; 32];
    out.copy_from_slice(prk.as_ref());
    out
}
fn confirm_v3(prk: &[u8; 32], label: &[u8], transcript: &[u8; 32]) -> io::Result<[u8; 32]> {
    let mut info = label.to_vec();
    info.extend_from_slice(transcript);
    let hkdf = Hkdf::<Sha256>::from_prk(prk).map_err(proto)?;
    let mut key = [0; 32];
    hkdf.expand(&info, &mut key).map_err(proto)?;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).map_err(proto)?;
    mac.update(transcript);
    Ok(mac.finalize().into_bytes().into())
}

async fn send_control_v3(
    session: &EncryptedSessionV3,
    kind: InnerRecordTypeV3,
    payload: &[u8],
) -> io::Result<()> {
    let _write = session.control_write.lock().await;
    if session.is_closed() {
        return Err(closed());
    }
    write_control_locked_v3(session, kind, payload).await
}

async fn send_control_response_v3(
    session: &EncryptedSessionV3,
    kind: InnerRecordTypeV3,
    payload: &[u8],
) -> io::Result<bool> {
    let _write = session.control_write.lock().await;
    if session.is_closed() {
        return Ok(false);
    }
    write_control_locked_v3(session, kind, payload)
        .await
        .map(|()| true)
}

async fn send_control_cleanup_v3(
    session: &EncryptedSessionV3,
    kind: InnerRecordTypeV3,
    payload: &[u8],
) -> io::Result<()> {
    let _write = session.control_write.lock().await;
    if session.lifecycle() == SessionLifecycleV3::Closed
        || session.control_terminal_committed.load(Ordering::Acquire)
    {
        return Err(closed());
    }
    write_control_locked_v3(session, kind, payload).await
}

async fn write_control_locked_v3(
    session: &EncryptedSessionV3,
    kind: InnerRecordTypeV3,
    payload: &[u8],
) -> io::Result<()> {
    let inner = encode_inner_record_v3(kind, payload).map_err(proto)?;
    let (epoch, sequence, key, nonce) = {
        let mut state = session.state.lock().await;
        let epoch = state.send_epoch;
        let sequence = state.control_send_sequence;
        state.control_send_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| invalid("control sequence exhausted"))?;
        let roots = state
            .send_roots
            .get(&epoch)
            .ok_or_else(|| invalid("missing send epoch roots"))?;
        let material = derive_control_material_v3(
            session.profile(),
            roots.control_root(),
            &session.h3,
            session.send_direction,
            epoch,
        )
        .map_err(proto)?;
        (
            epoch,
            sequence,
            *material.record_key(),
            *material.nonce_prefix(),
        )
    };
    let header = RecordHeaderV3::new(epoch, sequence, (inner.len() + AEAD_TAG_V3_SIZE) as u32);
    let ciphertext = seal_record_v3(
        session.profile(),
        session.config.suite,
        &key,
        &nonce,
        &session.h3,
        0,
        session.send_direction,
        &header,
        &inner,
    )
    .map_err(proto)?;
    let raw_header = header.encode(session.profile()).map_err(proto)?;
    let mut wire = Vec::with_capacity(raw_header.len() + ciphertext.len());
    wire.extend_from_slice(&raw_header);
    wire.extend_from_slice(&ciphertext);
    write_all_v3(&session.control, &wire).await?;
    touch_activity_v3(session);
    Ok(())
}

async fn read_control_v3(session: &EncryptedSessionV3) -> io::Result<(InnerRecordTypeV3, Vec<u8>)> {
    let mut raw_header = [0; RECORD_HEADER_V3_SIZE];
    read_exact_v3(&session.control, &mut raw_header).await?;
    let header = RecordHeaderV3::decode(session.profile(), &raw_header).map_err(proto)?;
    let mut ciphertext = vec![0; header.ciphertext_length() as usize];
    read_exact_v3(&session.control, &mut ciphertext).await?;
    let (key, nonce, control_epoch_advanced) = {
        let mut state = session.state.lock().await;
        let control_epoch_advanced = if header.epoch() == state.control_recv_epoch {
            if header.sequence() != state.control_recv_sequence {
                return Err(invalid("invalid control sequence"));
            }
            state.control_recv_sequence = state
                .control_recv_sequence
                .checked_add(1)
                .ok_or_else(|| invalid("control sequence exhausted"))?;
            false
        } else if header.epoch() == state.recv_epoch
            && header.epoch() == state.control_recv_epoch.saturating_add(1)
            && header.sequence() == 0
        {
            state.control_recv_epoch = header.epoch();
            state.control_recv_sequence = 1;
            true
        } else {
            return Err(invalid("invalid control epoch"));
        };
        let roots = state
            .recv_roots
            .get(&header.epoch())
            .ok_or_else(|| invalid("missing receive epoch roots"))?;
        let material = derive_control_material_v3(
            session.profile(),
            roots.control_root(),
            &session.h3,
            session.recv_direction,
            header.epoch(),
        )
        .map_err(proto)?;
        (
            *material.record_key(),
            *material.nonce_prefix(),
            control_epoch_advanced,
        )
    };
    let plaintext = open_record_v3(
        session.profile(),
        session.config.suite,
        &key,
        &nonce,
        &session.h3,
        0,
        session.recv_direction,
        &header,
        &ciphertext,
    )
    .map_err(proto)?;
    let (kind, payload) = decode_inner_record_v3(&plaintext).map_err(proto)?;
    if control_epoch_advanced && !session.rekeying.load(Ordering::Acquire) {
        let mut state = session.state.lock().await;
        let recv_epoch = state.recv_epoch;
        let control_recv_epoch = state.control_recv_epoch;
        retain_receive_epoch_roots_v3(&mut state.recv_roots, recv_epoch, control_recv_epoch);
    }
    touch_activity_v3(session);
    Ok((kind, payload.to_vec()))
}

async fn control_loop_v3(session: Arc<SelfSession>) {
    loop {
        let result = read_control_v3(&session).await;
        let (kind, payload) = match result {
            Ok(value) => value,
            Err(error) => {
                publish_control_end_v3(&session, Err(error.kind()));
                fail_session_v3(&session, error);
                return;
            }
        };
        let handled = match kind {
            InnerRecordTypeV3::Ping => {
                send_control_response_v3(&session, InnerRecordTypeV3::Pong, &payload)
                    .await
                    .map(|_| ())
            }
            InnerRecordTypeV3::Pong => {
                if payload.len() != 8 {
                    Err(invalid("invalid PONG"))
                } else {
                    let nonce = u64::from_be_bytes(payload[..8].try_into().unwrap());
                    if let Some(waiter) = session.pings.take(nonce) {
                        let _ = waiter.send(Instant::now());
                    }
                    Ok(())
                }
            }
            InnerRecordTypeV3::SessionKeyUpdate => receive_rekey_v3(&session, &payload).await,
            InnerRecordTypeV3::SessionKeyUpdateAck => {
                if payload.len() != 20 {
                    Err(invalid("invalid SESSION_KEY_UPDATE_ACK"))
                } else {
                    let transition = u64::from_be_bytes(payload[..8].try_into().unwrap());
                    let received: [u8; 20] = payload.as_slice().try_into().unwrap();
                    let disposition = {
                        let rekeys = session.rekeys.lock().await;
                        let last = session.last_session_rekey_ack.lock().await;
                        classify_ack_v3(
                            rekeys.get(&transition).map(|pending| &pending.payload),
                            last.as_ref(),
                            &received,
                        )
                    };
                    match disposition {
                        Ok(AckDispositionV3::Pending) => {
                            match session.rekeys.lock().await.remove(&transition) {
                                Some(pending) => {
                                    *session.last_session_rekey_ack.lock().await = Some(received);
                                    let _ = pending.sender.send(());
                                    Ok(())
                                }
                                None => Err(invalid("missing pending rekey ACK")),
                            }
                        }
                        Ok(AckDispositionV3::Duplicate) => Ok(()),
                        Err(_) => Err(invalid("unexpected SESSION_KEY_UPDATE_ACK")),
                    }
                }
            }
            InnerRecordTypeV3::StreamReset => receive_stream_reset_v3(&session, &payload).await,
            InnerRecordTypeV3::GoAway => receive_goaway_v3(&session, &payload).await,
            InnerRecordTypeV3::SessionClose => match validate_session_close_payload_v3(&payload) {
                Ok(()) => {
                    let normal = payload == NORMAL_CLOSE_REASON_V3.to_be_bytes();
                    if !normal {
                        session.remember_close_error(io::ErrorKind::ConnectionAborted);
                    }
                    publish_control_end_v3(
                        &session,
                        if normal {
                            Ok(())
                        } else {
                            Err(io::ErrorKind::ConnectionAborted)
                        },
                    );
                    close_peer_session_v3(&session);
                    return;
                }
                Err(error) => Err(error),
            },
            _ => Err(invalid("unexpected control record")),
        };
        if let Err(error) = handled {
            publish_control_end_v3(&session, Err(error.kind()));
            fail_session_v3(&session, error);
            return;
        }
    }
}

async fn probe_v3(session: &EncryptedSessionV3) -> io::Result<Duration> {
    confirm_control_delivery_v3(session).await
}

async fn confirm_control_delivery_v3(session: &EncryptedSessionV3) -> io::Result<Duration> {
    probe_with_timeout_v3(session, Duration::from_secs(10)).await
}

async fn probe_with_timeout_v3(
    session: &EncryptedSessionV3,
    limit: Duration,
) -> io::Result<Duration> {
    if session.is_closed() {
        return Err(closed());
    }
    let nonce = session.next_ping.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = oneshot::channel();
    let _pending = session.pings.register(nonce, tx)?;
    let start = Instant::now();
    let deadline = tokio::time::Instant::now() + limit;
    let timeout = || io::Error::new(io::ErrorKind::TimedOut, "Flowersec v5 liveness timeout");
    {
        let _write = tokio::time::timeout_at(deadline, session.control_write.lock())
            .await
            .map_err(|_| timeout())?;
        if session.is_closed() {
            return Err(closed());
        }
        let mut guard = PendingControlWrite(Some(session));
        tokio::time::timeout_at(
            deadline,
            write_control_locked_v3(session, InnerRecordTypeV3::Ping, &nonce.to_be_bytes()),
        )
        .await
        .map_err(|_| timeout())??;
        guard.0 = None;
    }
    let end = tokio::select! {
        _ = session.canceled.cancelled() => return Err(closed()),
        result = tokio::time::timeout_at(deadline, rx) => {
            result
                .map_err(|_| timeout())?
                .map_err(|_| closed())?
        }
    };
    Ok(end.duration_since(start))
}

struct PendingControlWrite<'session>(Option<&'session EncryptedSessionV3>);

impl Drop for PendingControlWrite<'_> {
    fn drop(&mut self) {
        if let Some(session) = self.0 {
            fail_session_v3(session, io::Error::other("incomplete control write"));
        }
    }
}

async fn rekey_v3(session: &EncryptedSessionV3) -> io::Result<()> {
    let operation = session.io_tasks.token();
    if session.is_closed() {
        return Err(terminal_error_v3(session));
    }
    let session = session
        .self_weak
        .get()
        .and_then(Weak::upgrade)
        .ok_or_else(closed)?;
    let prepared = tokio::time::timeout(
        session.config.deadlines.rekey_prepare,
        prepare_rekey_v3(&session),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "Flowersec v5 rekey prepare timeout",
        )
    })??;
    // The prepared plan has no wire or epoch side effects. Ownership moves
    // before the first irreversible rekey record can be written.
    let (sender, receiver) = oneshot::channel();
    tokio::spawn(async move {
        let _operation = operation;
        let result = run_owned_rekey_v3(&session, prepared).await;
        if let Err(error) = &result {
            fail_session_v3(&session, io::Error::new(error.kind(), error.to_string()));
        }
        let _ = sender.send(result);
    });
    receiver.await.map_err(|_| closed())?
}

struct PreparedRekeyV3 {
    transition: u64,
    next_epoch: u32,
    next_roots: EpochRootsV3,
    streams: Vec<Arc<EncryptedStreamV3>>,
    payload: [u8; 20],
    _rekey_lock: OwnedMutexGuard<()>,
    _open_lock: OwnedRwLockWriteGuard<()>,
    _responder_freeze: InboundResponderFreezeGuardV3,
    _activity: RekeyActivityGuardV3,
}

struct CommittedRekeyV3 {
    transition: u64,
    next_epoch: u32,
    streams: Vec<Arc<EncryptedStreamV3>>,
    session_ack: oneshot::Receiver<()>,
}

struct RekeyActivityGuardV3 {
    session: Arc<SelfSession>,
}

impl RekeyActivityGuardV3 {
    fn new(session: Arc<SelfSession>) -> Self {
        session.rekeying.store(true, Ordering::Release);
        Self { session }
    }
}

impl Drop for RekeyActivityGuardV3 {
    fn drop(&mut self) {
        self.session.rekeying.store(false, Ordering::Release);
        self.session.rekey_changed.notify_waiters();
    }
}

struct ExhaustionGoAwayGuardV3 {
    session: Arc<SelfSession>,
    armed: bool,
}

impl Drop for ExhaustionGoAwayGuardV3 {
    fn drop(&mut self) {
        if self.armed {
            fail_session_v3(
                &self.session,
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Flowersec v5 exhaustion GOAWAY did not complete",
                ),
            );
        }
    }
}

async fn send_exhaustion_goaway_v3(session: &Arc<SelfSession>) {
    let mut guard = ExhaustionGoAwayGuardV3 {
        session: session.clone(),
        armed: true,
    };
    if let Err(error) = send_goaway_v3(session, 5).await {
        guard.armed = false;
        fail_session_v3(
            session,
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Flowersec v5 exhaustion GOAWAY failed: {error}"),
            ),
        );
        return;
    }
    guard.armed = false;
}

async fn prepare_rekey_v3(session: &Arc<SelfSession>) -> io::Result<PreparedRekeyV3> {
    let rekey_lock = session.rekey_lock.clone().lock_owned().await;
    let open_lock = session.open_lock.clone().write_owned().await;
    if session.is_closed() {
        return Err(terminal_error_v3(session));
    }
    let epoch_exhausted = session.state.lock().await.send_epoch == u32::MAX;
    let transition = session.next_transition.load(Ordering::Acquire);
    if epoch_exhausted || transition == 0 {
        send_exhaustion_goaway_v3(session).await;
        let message = if epoch_exhausted {
            "session epoch exhausted"
        } else {
            "rekey transition exhausted"
        };
        return Err(resource_exhausted(message));
    }
    let activity = RekeyActivityGuardV3::new(session.clone());
    let responder_freeze = freeze_inbound_responders_v3(session, false).await?;
    let watermark = session.local_open_high_watermark.load(Ordering::Acquire);
    wait_outbound_frontier_v3(session, watermark).await?;
    let (next_epoch, next_roots) = {
        let state = session.state.lock().await;
        let next = state
            .send_epoch
            .checked_add(1)
            .ok_or_else(|| resource_exhausted("session epoch exhausted"))?;
        let roots = state
            .send_roots
            .get(&state.send_epoch)
            .ok_or_else(|| invalid("missing send epoch roots"))?;
        let next_roots = derive_next_epoch_v3(
            session.profile(),
            roots.rekey_root(),
            &session.h3,
            session.send_direction,
            next,
        )
        .map_err(proto)?;
        (next, next_roots)
    };
    let streams = active_send_streams_v3(session);
    if streams
        .iter()
        .any(|stream| stream.remote_fin.load(Ordering::Acquire))
    {
        return Err(resource_exhausted(
            "stream acknowledgement direction has finished",
        ));
    }
    let mut payload = [0; 20];
    payload[..8].copy_from_slice(&transition.to_be_bytes());
    payload[8..12].copy_from_slice(&next_epoch.to_be_bytes());
    payload[12..20].copy_from_slice(&watermark.to_be_bytes());
    Ok(PreparedRekeyV3 {
        transition,
        next_epoch,
        next_roots,
        streams,
        payload,
        _rekey_lock: rekey_lock,
        _open_lock: open_lock,
        _responder_freeze: responder_freeze,
        _activity: activity,
    })
}

async fn run_owned_rekey_v3(session: &SelfSession, prepared: PreparedRekeyV3) -> io::Result<()> {
    match tokio::time::timeout(
        session.config.deadlines.rekey_completion,
        commit_and_complete_rekey_v3(session, prepared),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) if session.is_closed() => Err(terminal_error_v3(session)),
        Ok(Err(error)) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Flowersec v5 rekey completion failed: {error}"),
        )),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Flowersec v5 rekey completion timeout",
        )),
    }
}

async fn commit_and_complete_rekey_v3(
    session: &EncryptedSessionV3,
    prepared: PreparedRekeyV3,
) -> io::Result<()> {
    let next_transition = next_session_transition_v3(prepared.transition)
        .ok_or_else(|| resource_exhausted("rekey transition exhausted"))?;
    session
        .next_transition
        .compare_exchange(
            prepared.transition,
            next_transition,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .map_err(|_| invalid("rekey transition changed during prepare"))?;
    {
        let mut state = session.state.lock().await;
        if state
            .send_epoch
            .checked_add(1)
            .ok_or_else(|| invalid("session epoch exhausted"))?
            != prepared.next_epoch
        {
            return Err(invalid("session epoch changed during rekey prepare"));
        }
        state
            .send_roots
            .insert(prepared.next_epoch, prepared.next_roots.clone());
    }
    let (tx, rx) = oneshot::channel();
    session.rekeys.lock().await.insert(
        prepared.transition,
        PendingSessionRekeyV3 {
            payload: prepared.payload,
            sender: tx,
        },
    );
    let mut updating = Vec::with_capacity(prepared.streams.len());
    for stream in &prepared.streams {
        if stream
            .send_stream_update(prepared.transition, prepared.next_epoch)
            .await?
        {
            updating.push(stream.clone());
        }
    }
    if let Err(error) = send_control_v3(
        session,
        InnerRecordTypeV3::SessionKeyUpdate,
        &prepared.payload,
    )
    .await
    {
        session.rekeys.lock().await.remove(&prepared.transition);
        return Err(error);
    }
    complete_rekey_v3(
        session,
        CommittedRekeyV3 {
            transition: prepared.transition,
            next_epoch: prepared.next_epoch,
            streams: updating,
            session_ack: rx,
        },
    )
    .await
}

async fn wait_outbound_frontier_v3(session: &EncryptedSessionV3, watermark: u64) -> io::Result<()> {
    loop {
        let changed = session.outbound_ledger_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let frontier = session.outbound_ledger.lock().await.frontier();
        if frontier == watermark {
            return Ok(());
        }
        if frontier > watermark {
            return Err(invalid("outbound ledger frontier exceeded watermark"));
        }
        tokio::select! {
            _ = session.canceled.cancelled() => return Err(closed()),
            () = &mut changed => {}
        }
    }
}

async fn complete_rekey_v3(
    session: &EncryptedSessionV3,
    prepared: CommittedRekeyV3,
) -> io::Result<()> {
    tokio::select! {
        biased;
        _ = session.canceled.cancelled() => return Err(terminal_error_v3(session)),
        result = prepared.session_ack => result.map_err(|_| closed())?,
    }
    {
        let mut state = session.state.lock().await;
        state.send_epoch = prepared.next_epoch;
        state.control_send_sequence = 0;
    }
    for stream in prepared.streams {
        stream
            .await_stream_update_ack(prepared.transition, prepared.next_epoch)
            .await?;
    }
    {
        let mut state = session.state.lock().await;
        let current = state.send_epoch;
        retain_current_epoch_roots_v3(&mut state.send_roots, current);
        let recv_epoch = state.recv_epoch;
        let control_recv_epoch = state.control_recv_epoch;
        retain_receive_epoch_roots_v3(&mut state.recv_roots, recv_epoch, control_recv_epoch);
    }
    Ok(())
}

async fn receive_rekey_v3(session: &EncryptedSessionV3, payload: &[u8]) -> io::Result<()> {
    validate_receive_rekey_sequence_v3(session, payload).await?;
    tokio::time::timeout(session.config.deadlines.rekey_completion, async {
        let _responder_freeze = freeze_inbound_responders_v3(session, true).await?;
        receive_rekey_inner_v3(session, payload).await
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "Flowersec v5 peer rekey completion timeout",
        )
    })?
}

async fn validate_receive_rekey_sequence_v3(
    session: &EncryptedSessionV3,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() != 20 {
        return Err(invalid("invalid SESSION_KEY_UPDATE"));
    }
    let transition = u64::from_be_bytes(payload[..8].try_into().unwrap());
    let next = u32::from_be_bytes(payload[8..12].try_into().unwrap());
    let expected_transition =
        expected_session_transition_v3(session.recv_transition.load(Ordering::Acquire))
            .ok_or_else(|| invalid("receive transition exhausted"))?;
    if transition == 0 || transition != expected_transition {
        return Err(invalid("non-consecutive receive transition"));
    }
    let state = session.state.lock().await;
    let expected_epoch = state
        .recv_epoch
        .checked_add(1)
        .ok_or_else(|| invalid("session epoch exhausted"))?;
    if next != expected_epoch {
        return Err(invalid("non-consecutive session epoch"));
    }
    Ok(())
}

async fn receive_rekey_inner_v3(session: &EncryptedSessionV3, payload: &[u8]) -> io::Result<()> {
    if payload.len() != 20 {
        return Err(invalid("invalid SESSION_KEY_UPDATE"));
    }
    let transition = u64::from_be_bytes(payload[..8].try_into().unwrap());
    let next = u32::from_be_bytes(payload[8..12].try_into().unwrap());
    let watermark = u64::from_be_bytes(payload[12..20].try_into().unwrap());
    let expected_transition =
        expected_session_transition_v3(session.recv_transition.load(Ordering::Acquire))
            .ok_or_else(|| invalid("receive transition exhausted"))?;
    if transition == 0 || transition != expected_transition {
        return Err(invalid("non-consecutive receive transition"));
    }
    let inserted_receive_root = {
        let mut state = session.state.lock().await;
        if next
            != state
                .recv_epoch
                .checked_add(1)
                .ok_or_else(|| invalid("session epoch exhausted"))?
        {
            return Err(invalid("non-consecutive session epoch"));
        }
        let roots = state
            .recv_roots
            .get(&state.recv_epoch)
            .ok_or_else(|| invalid("missing receive epoch roots"))?;
        let next_roots = derive_next_epoch_v3(
            session.profile(),
            roots.rekey_root(),
            &session.h3,
            session.recv_direction,
            next,
        )
        .map_err(proto)?;
        state.recv_roots.insert(next, next_roots).is_none()
    };
    let peer_frontier = session.peer_ledger.lock().await.frontier();
    if peer_frontier != watermark {
        return Err(invalid("rekey watermark does not match resolved frontier"));
    }
    let streams = active_receive_streams_v3(session);
    for stream in &streams {
        stream.await_stream_update(transition, next).await?;
    }
    let _control_write = session.control_write.lock().await;
    if session.is_closed() {
        if inserted_receive_root {
            let mut state = session.state.lock().await;
            state.recv_roots.remove(&next);
        }
        return Ok(());
    }
    for stream in &streams {
        let mut update = stream.recv_update.lock().await;
        if *update == Some((transition, next)) {
            *update = None;
        }
    }
    {
        let mut state = session.state.lock().await;
        state.recv_epoch = next;
        let recv_epoch = state.recv_epoch;
        let control_recv_epoch = state.control_recv_epoch;
        if !session.rekeying.load(Ordering::Acquire) {
            retain_receive_epoch_roots_v3(&mut state.recv_roots, recv_epoch, control_recv_epoch);
        }
    }
    session.recv_transition.store(transition, Ordering::Release);
    if let Err(error) =
        write_control_locked_v3(session, InnerRecordTypeV3::SessionKeyUpdateAck, payload).await
    {
        let returned = io::Error::new(error.kind(), error.to_string());
        fail_session_v3(session, error);
        return Err(returned);
    }
    Ok(())
}

fn retain_current_epoch_roots_v3(roots: &mut HashMap<u32, EpochRootsV3>, current: u32) {
    roots.retain(|epoch, _| *epoch == current);
}

fn retain_receive_epoch_roots_v3(
    roots: &mut HashMap<u32, EpochRootsV3>,
    recv_epoch: u32,
    control_recv_epoch: u32,
) {
    let oldest_live_epoch = recv_epoch.min(control_recv_epoch);
    roots.retain(|epoch, _| *epoch >= oldest_live_epoch);
}

fn encode_stream_key_update_ack_v3(logical_id: u64, transition: u64, next_epoch: u32) -> [u8; 20] {
    let mut payload = [0; 20];
    payload[..8].copy_from_slice(&logical_id.to_be_bytes());
    payload[8..16].copy_from_slice(&transition.to_be_bytes());
    payload[16..].copy_from_slice(&next_epoch.to_be_bytes());
    payload
}

fn decode_stream_key_update_ack_v3(payload: &[u8]) -> io::Result<(u64, u64, u32)> {
    if payload.len() != 20 {
        return Err(invalid("invalid STREAM_KEY_UPDATE_ACK"));
    }
    let logical_id = u64::from_be_bytes(payload[..8].try_into().unwrap());
    let transition = u64::from_be_bytes(payload[8..16].try_into().unwrap());
    let next_epoch = u32::from_be_bytes(payload[16..20].try_into().unwrap());
    if logical_id == 0 || transition == 0 || next_epoch == 0 {
        return Err(invalid("invalid STREAM_KEY_UPDATE_ACK"));
    }
    Ok((logical_id, transition, next_epoch))
}

fn active_send_streams_v3(session: &EncryptedSessionV3) -> Vec<Arc<EncryptedStreamV3>> {
    session
        .live_streams()
        .into_iter()
        .filter(|stream| {
            !stream.reset.load(Ordering::Acquire) && !stream.local_fin.load(Ordering::Acquire)
        })
        .collect()
}

fn active_receive_streams_v3(session: &EncryptedSessionV3) -> Vec<Arc<EncryptedStreamV3>> {
    session
        .live_streams()
        .into_iter()
        .filter(|stream| {
            !stream.reset.load(Ordering::Acquire) && !stream.remote_fin.load(Ordering::Acquire)
        })
        .collect()
}

async fn receive_stream_reset_v3(session: &EncryptedSessionV3, payload: &[u8]) -> io::Result<()> {
    let id = validate_stream_reset_payload_v3(payload)?;
    let stream = session
        .streams
        .lock()
        .expect("stream registry poisoned")
        .get(&id)
        .and_then(Weak::upgrade);
    if let Some(stream) = stream {
        let rekey_pending =
            stream.send_update.lock().await.is_some() || stream.recv_update.lock().await.is_some();
        stream.start_reset(false);
        if rekey_pending {
            return Err(invalid("stream reset during rekey"));
        }
    }
    if session.peer_ledger.lock().await.index(id).is_ok() {
        session.peer_ledger.lock().await.mark_peer_reset(id)?;
    } else if session.outbound_ledger.lock().await.index(id).is_ok() {
        session.outbound_ledger.lock().await.mark_peer_reset(id)?;
        session.outbound_ledger_changed.notify_waiters();
    } else {
        return Err(invalid("invalid STREAM_RESET logical stream ID"));
    }
    Ok(())
}

fn validate_stream_reset_payload_v3(payload: &[u8]) -> io::Result<u64> {
    if payload.len() != 10 || u16::from_be_bytes(payload[8..].try_into().unwrap()) == 0 {
        return Err(invalid("invalid STREAM_RESET"));
    }
    Ok(u64::from_be_bytes(payload[..8].try_into().unwrap()))
}

async fn receive_goaway_v3(session: &EncryptedSessionV3, payload: &[u8]) -> io::Result<()> {
    if payload.len() != 10 {
        return Err(invalid("invalid GOAWAY"));
    }
    let last = u64::from_be_bytes(payload[..8].try_into().unwrap());
    let reason = u16::from_be_bytes(payload[8..10].try_into().unwrap());
    let high = session.local_open_high_watermark.load(Ordering::Acquire);
    let valid = valid_goaway_boundary_v3(session.config.role, last, high);
    if reason == 0 || !valid {
        return Err(invalid("invalid GOAWAY boundary"));
    }
    if session.received_goaway.swap(true, Ordering::AcqRel)
        && session.received_goaway_last.load(Ordering::Acquire) != last
    {
        return Err(invalid("GOAWAY boundary changed"));
    }
    session.received_goaway_last.store(last, Ordering::Release);
    if let Some((_, ready)) = session.rotation_budget.get() {
        ready.cancel();
    }
    Ok(())
}

fn valid_goaway_boundary_v3(role: SessionRole, last: u64, high: u64) -> bool {
    last == 0
        || (last <= high
            && match role {
                SessionRole::Client => last & 1 == 1,
                SessionRole::Server => last & 1 == 0,
            })
}

async fn write_goaway_locked_v3(session: &EncryptedSessionV3, reason: u16) -> io::Result<()> {
    if reason == 0 {
        return Err(invalid("invalid GOAWAY reason"));
    }
    if session.sent_goaway.load(Ordering::Acquire) {
        return Ok(());
    }
    let last = session.peer_ledger.lock().await.frontier();
    let mut payload = [0; 10];
    payload[..8].copy_from_slice(&last.to_be_bytes());
    payload[8..].copy_from_slice(&reason.to_be_bytes());
    session.sent_goaway_last.store(last, Ordering::Relaxed);
    session.sent_goaway.store(true, Ordering::Release);
    if let Some((_, ready)) = session.rotation_budget.get() {
        ready.cancel();
    }
    write_control_locked_v3(session, InnerRecordTypeV3::GoAway, &payload).await
}

async fn send_goaway_v3(session: &EncryptedSessionV3, reason: u16) -> io::Result<()> {
    let _control_write = session.control_write.lock().await;
    if session.is_closed() {
        return Err(closed());
    }
    write_goaway_locked_v3(session, reason).await
}

async fn close_session_v3(session: &EncryptedSessionV3) -> io::Result<()> {
    let close_deadline = tokio::time::Instant::now() + session.config.deadlines.close_flush;
    if session.begin_closing() {
        let Some(owner) = session.self_weak.get().and_then(Weak::upgrade) else {
            session.finish_close_workflow().await;
            return Err(closed());
        };
        tokio::spawn(async move {
            let result = std::panic::AssertUnwindSafe(close_session_workflow_v3(&owner))
                .catch_unwind()
                .await
                .unwrap_or_else(|_| Err(io::Error::other("Flowersec v5 close workflow panicked")));
            if let Err(error) = &result {
                owner.remember_close_error(error.kind());
            }
            drain_and_finish_close_v3(&owner).await;
        });
    }
    drop(acquire_rekey_for_close(&session.rekey_lock, close_deadline).await?);
    tokio::time::timeout_at(close_deadline, wait_for_close_completion_v3(session))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "Flowersec v5 close is still in progress",
            )
        })?;
    session
        .close_error
        .lock()
        .expect("close error lock poisoned")
        .map_or(Ok(()), |kind| {
            Err(io::Error::new(kind, "Flowersec v5 close failed"))
        })
}

async fn acquire_rekey_for_close<'a>(
    rekey_lock: &'a Mutex<()>,
    close_deadline: tokio::time::Instant,
) -> io::Result<tokio::sync::MutexGuard<'a, ()>> {
    tokio::time::timeout_at(close_deadline, rekey_lock.lock())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Flowersec v5 rekey close timeout"))
}

async fn close_session_workflow_v3(session: &EncryptedSessionV3) -> io::Result<()> {
    if session.config.path == PathKind::Direct {
        record_terminal_v3(session, &closed());
    }
    session.rpc.notifications.clear();
    let deadline = tokio::time::Instant::now() + session.config.deadlines.close_flush;
    let flush = match tokio::time::timeout_at(deadline, async {
        {
            let _control_write = session.control_write.lock().await;
            session
                .control_terminal_committed
                .store(true, Ordering::Release);
            write_goaway_locked_v3(session, NORMAL_CLOSE_REASON_V3).await?;
            write_control_locked_v3(
                session,
                InnerRecordTypeV3::SessionClose,
                &NORMAL_CLOSE_REASON_V3.to_be_bytes(),
            )
            .await?;
        }
        if session.config.path == PathKind::Tunnel {
            return finish_tunnel_control_v3(session).await;
        }
        session.control.close_write_delivered().await?;
        wait_for_peer_session_close_v3(session).await
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Flowersec v5 close flush timeout",
        )),
    };
    let cleanup = finish_session_close_v3(session, deadline, &flush).await;
    flush.and(cleanup)
}

async fn finish_session_close_v3(
    session: &EncryptedSessionV3,
    deadline: tokio::time::Instant,
    protocol: &io::Result<()>,
) -> io::Result<()> {
    if session.config.path == PathKind::Tunnel {
        record_terminal_v3(session, protocol.as_ref().err().unwrap_or(&closed()));
    }
    session
        .control_terminal_committed
        .store(true, Ordering::Release);
    session.terminate_stream_buffers();
    session.canceled.cancel();
    let close = async {
        if session.config.path == PathKind::Tunnel {
            if protocol.is_ok() && session.config.role == SessionRole::Client {
                return Ok(());
            }
            session.carrier.close_tunnel(protocol.is_ok()).await
        } else {
            session.carrier.close().await
        }
    };
    match tokio::time::timeout_at(deadline, close).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => {
            session.carrier.abort();
            Err(error)
        }
        Err(_) => {
            session.carrier.abort();
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Flowersec v5 carrier close timeout",
            ))
        }
    }
}

// Only the cleanup owner publishes completion. A timed out or dropped caller
// cannot release handlers that are still running on another executor thread.
async fn drain_and_finish_close_v3(session: &EncryptedSessionV3) {
    if !session.canceled.is_cancelled() {
        session.rpc.notifications.clear();
        session.terminate_stream_buffers();
        session.canceled.cancel();
        session.carrier.abort();
    }
    session.io_tasks.close();
    session.io_tasks.wait().await;
    session.carrier.wait_shutdown().await;
    session.rpc.stream.lock().await.take();
    let mut incoming = session.incoming_rx.lock().await;
    incoming.close();
    while incoming.try_recv().is_ok() {}
    drop(incoming);
    session.finish_close_workflow().await;
}

async fn wait_for_close_completion_v3(session: &EncryptedSessionV3) {
    loop {
        let changed = session.close_complete_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if session.close_complete.load(Ordering::Acquire) {
            return;
        }
        changed.await;
    }
}

fn publish_control_end_v3(session: &EncryptedSessionV3, result: Result<(), io::ErrorKind>) {
    let _ = session.received_session_close.set(result);
    session.received_session_close_changed.notify_waiters();
}

async fn wait_for_peer_session_close_v3(session: &EncryptedSessionV3) -> io::Result<()> {
    loop {
        let changed = session.received_session_close_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if let Some(result) = session.received_session_close.get() {
            return result.map_err(io::Error::from);
        }
        changed.await;
    }
}

fn close_peer_session_v3(session: &Arc<SelfSession>) {
    if !session.begin_closing() {
        return;
    }
    let owner = session.clone();
    tokio::spawn(async move {
        let result = std::panic::AssertUnwindSafe(close_peer_workflow_v3(&owner))
            .catch_unwind()
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::other(
                    "Flowersec v5 peer close workflow panicked",
                ))
            });
        if let Err(error) = result {
            owner.remember_close_error(error.kind());
        }
        drain_and_finish_close_v3(&owner).await;
    });
}

async fn finish_tunnel_control_v3(session: &EncryptedSessionV3) -> io::Result<()> {
    wait_for_peer_session_close_v3(session).await?;
    if session.config.role == SessionRole::Server {
        session.control.close_write().await?;
    }
    if session.control.read(&mut [0_u8; 1]).await? != 0 {
        return Err(invalid("control bytes after SESSION_CLOSE"));
    }
    if session.config.role == SessionRole::Client {
        session.control.close_write().await?;
        session.carrier.wait_tunnel_release().await?;
    }
    Ok(())
}

async fn close_peer_workflow_v3(session: &EncryptedSessionV3) -> io::Result<()> {
    if session.config.path == PathKind::Direct {
        record_terminal_v3(session, &closed());
    }
    session.rpc.notifications.clear();
    let deadline = tokio::time::Instant::now() + session.config.deadlines.close_flush;
    let reply = tokio::time::timeout_at(deadline, async {
        let _control_write = session.control_write.lock().await;
        session
            .control_terminal_committed
            .store(true, Ordering::Release);
        write_control_locked_v3(
            session,
            InnerRecordTypeV3::SessionClose,
            &NORMAL_CLOSE_REASON_V3.to_be_bytes(),
        )
        .await?;
        if session.config.path == PathKind::Tunnel {
            return finish_tunnel_control_v3(session).await;
        }
        session.control.close_write_delivered().await
    })
    .await
    .unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Flowersec v5 peer close reply timeout",
        ))
    });
    let cleanup = finish_session_close_v3(session, deadline, &reply).await;
    reply.and(cleanup)
}

fn validate_session_close_payload_v3(payload: &[u8]) -> io::Result<()> {
    if payload.len() != 2 || u16::from_be_bytes(payload.try_into().unwrap()) == 0 {
        return Err(invalid("invalid SESSION_CLOSE reason"));
    }
    Ok(())
}

fn touch_activity_v3(session: &EncryptedSessionV3) {
    session.activity_generation.fetch_add(1, Ordering::AcqRel);
    session.activity_changed.notify_waiters();
}

async fn idle_watchdog_v3(session: Arc<SelfSession>) {
    let idle_timeout = session.config.idle_timeout;
    let mut observed = session.activity_generation.load(Ordering::Acquire);
    loop {
        let changed = session.activity_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let current = session.activity_generation.load(Ordering::Acquire);
        if current != observed {
            observed = current;
            continue;
        }
        tokio::select! {
            _ = session.canceled.cancelled() => return,
            () = &mut changed => {
                observed = session.activity_generation.load(Ordering::Acquire);
            }
            () = tokio::time::sleep(idle_timeout) => {
                if session.activity_generation.load(Ordering::Acquire) != observed {
                    observed = session.activity_generation.load(Ordering::Acquire);
                    continue;
                }
                if session.begin_closing() {
                    session.remember_close_error(io::ErrorKind::TimedOut);
                    record_terminal_v3(
                        &session,
                        &io::Error::new(
                            io::ErrorKind::TimedOut,
                            "Flowersec v5 session idle timeout",
                        ),
                    );
                    session.rpc.notifications.clear();
                    session.terminate_stream_buffers();
                    session.canceled.cancel();
                    let _ = tokio::time::timeout(session.config.deadlines.close_flush, async {
                        let _control_write = session.control_write.lock().await;
                        session
                            .control_terminal_committed
                            .store(true, Ordering::Release);
                        write_goaway_locked_v3(&session, IDLE_TIMEOUT_REASON_V3).await?;
                        Ok::<(), io::Error>(())
                    })
                    .await;
                    session
                        .control_terminal_committed
                        .store(true, Ordering::Release);
                    let carrier = tokio::time::timeout(
                        session.config.deadlines.close_flush,
                        session.carrier.close(),
                    )
                    .await;
                    if !matches!(carrier, Ok(Ok(()))) {
                        session.carrier.abort();
                    }
                    let owner = session.clone();
                    tokio::spawn(async move { drain_and_finish_close_v3(&owner).await; });
                }
                return;
            }
        }
    }
}

fn fail_session_v3(session: &EncryptedSessionV3, error: io::Error) {
    if session.begin_closing() {
        session.remember_close_error(error.kind());
        record_terminal_v3(session, &error);
        session.rpc.notifications.clear();
        session.terminate_stream_buffers();
        session.canceled.cancel();
        session
            .control_terminal_committed
            .store(true, Ordering::Release);
        session.carrier.abort();
        if let Some(owner) = session.self_weak.get().and_then(Weak::upgrade) {
            tokio::spawn(async move {
                drain_and_finish_close_v3(&owner).await;
            });
        }
    }
}

struct OutboundOpenGuardV3 {
    session: Weak<SelfSession>,
    id: u64,
    carrier: Option<Arc<dyn CarrierStreamV3>>,
    armed: bool,
}

impl OutboundOpenGuardV3 {
    fn new(session: &Arc<SelfSession>, id: u64) -> Self {
        Self {
            session: Arc::downgrade(session),
            id,
            carrier: None,
            armed: true,
        }
    }

    fn set_carrier(&mut self, carrier: Arc<dyn CarrierStreamV3>) {
        self.carrier = Some(carrier);
    }

    async fn abandon(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let Some(session) = self.session.upgrade() else {
            return;
        };
        let id = self.id;
        let carrier = self.carrier.clone();
        let tasks = session.io_tasks.clone();
        let completion = tasks.spawn(async move {
            commit_outbound_abandonment_v3(session, id, carrier).await;
        });
        let _ = completion.await;
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for OutboundOpenGuardV3 {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Some(session) = self.session.upgrade() else {
            return;
        };
        let id = self.id;
        let carrier = self.carrier.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let tasks = session.io_tasks.clone();
            tasks.spawn_on(
                async move {
                    commit_outbound_abandonment_v3(session, id, carrier).await;
                },
                &runtime,
            );
        }
    }
}

async fn commit_outbound_abandonment_v3(
    session: Arc<SelfSession>,
    id: u64,
    carrier: Option<Arc<dyn CarrierStreamV3>>,
) {
    if let Some(carrier) = carrier {
        let _ = carrier.reset().await;
    }
    let mut payload = [0; 10];
    payload[..8].copy_from_slice(&id.to_be_bytes());
    payload[8..].copy_from_slice(&6_u16.to_be_bytes());
    if let Err(error) =
        send_control_cleanup_v3(&session, InnerRecordTypeV3::StreamReset, &payload).await
    {
        if !session.is_closed() {
            fail_session_v3(&session, error);
        }
        return;
    }
    if let Err(error) = session.outbound_ledger.lock().await.mark_terminal(id) {
        fail_session_v3(&session, error);
        return;
    }
    session.outbound_ledger_changed.notify_waiters();
}

struct EncryptedStreamV3 {
    send_material: StreamMaterialSlot,
    recv_material: StreamMaterialSlot,
    session: Weak<SelfSession>,
    carrier: Arc<dyn CarrierStreamV3>,
    id: u64,
    kind: String,
    send_epoch: AtomicU64,
    send_sequence: AtomicU64,
    recv_epoch: AtomicU64,
    recv_sequence: AtomicU64,
    prior_ack: Mutex<Option<(u32, u64)>>,
    recv_update: Mutex<Option<(u64, u32)>>,
    recv_update_changed: Notify,
    send_update: Mutex<Option<(u64, u32)>>,
    send_update_ack: Mutex<Option<(u64, u32)>>,
    send_update_changed: Notify,
    buffered_reads: BoundedReadQueueV3,
    send_lock: Mutex<()>,
    read_lock: Mutex<()>,
    local_fin: AtomicBool,
    remote_fin: AtomicBool,
    reset: AtomicBool,
    application_reset_changed: Notify,
    incoming_reset: Option<CancellationToken>,
    reset_changed: Notify,
    reset_cleanup_done: AtomicBool,
    reset_cleanup_changed: Notify,
    reset_cleanup_error: StdMutex<Option<io::ErrorKind>>,
    terminal: OnceLock<SessionError>,
    _outbound_permit: StdMutex<Option<tokio::sync::OwnedSemaphorePermit>>,
    _inbound_permit: StdMutex<Option<tokio::sync::OwnedSemaphorePermit>>,
}

#[derive(Default)]
struct BoundedReadQueueStateV3 {
    items: VecDeque<Option<Bytes>>,
    bytes: usize,
    terminal: bool,
}

#[derive(Default)]
struct BoundedReadQueueV3 {
    state: StdMutex<BoundedReadQueueStateV3>,
    capacity_changed: Notify,
    state_changed: Notify,
}

enum BufferedReadPushV3 {
    Pushed,
    Full(Bytes),
    Terminal,
}

enum BufferedReadPopV3 {
    Item(Option<Bytes>),
    Empty,
    Terminal,
}

impl BoundedReadQueueV3 {
    fn pop(&self) -> BufferedReadPopV3 {
        let mut state = self.state.lock().expect("buffered read queue poisoned");
        if state.terminal {
            return BufferedReadPopV3::Terminal;
        }
        let Some(item) = state.items.pop_front() else {
            return BufferedReadPopV3::Empty;
        };
        let released_capacity = if let Some(data) = &item {
            state.bytes -= data.len();
            true
        } else {
            false
        };
        drop(state);
        if released_capacity {
            self.capacity_changed.notify_one();
        }
        BufferedReadPopV3::Item(item)
    }

    fn try_push_data(&self, data: Bytes) -> BufferedReadPushV3 {
        let mut state = self.state.lock().expect("buffered read queue poisoned");
        if state.terminal {
            return BufferedReadPushV3::Terminal;
        }
        if state
            .bytes
            .checked_add(data.len())
            .is_none_or(|bytes| bytes > MAX_BUFFERED_STREAM_BYTES_V3)
        {
            return BufferedReadPushV3::Full(data);
        }
        state.bytes += data.len();
        state.items.push_back(Some(data));
        drop(state);
        self.state_changed.notify_waiters();
        BufferedReadPushV3::Pushed
    }

    fn push_fin(&self) -> bool {
        let mut state = self.state.lock().expect("buffered read queue poisoned");
        if state.terminal {
            return false;
        }
        state.items.push_back(None);
        drop(state);
        self.state_changed.notify_waiters();
        true
    }

    fn terminate(&self) {
        let mut state = self.state.lock().expect("buffered read queue poisoned");
        state.terminal = true;
        state.items.clear();
        state.bytes = 0;
        drop(state);
        self.capacity_changed.notify_waiters();
        self.state_changed.notify_waiters();
    }

    #[cfg(test)]
    fn buffered_bytes(&self) -> usize {
        self.state
            .lock()
            .expect("buffered read queue poisoned")
            .bytes
    }
}

impl std::fmt::Debug for EncryptedStreamV3 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EncryptedStreamV3 { <opaque> }")
    }
}

async fn open_stream_v3(
    session: &SelfSession,
    kind: &str,
    metadata: JsonObject,
) -> io::Result<Box<dyn ByteStream>> {
    open_stream_with_capacity_v3(session, kind, metadata, true).await
}

async fn open_reserved_rpc_stream_v3(session: &SelfSession) -> io::Result<Box<dyn ByteStream>> {
    open_stream_with_capacity_v3(session, RESERVED_RPC_KIND, JsonObject::new(), false).await
}

async fn open_stream_with_capacity_v3(
    session: &SelfSession,
    kind: &str,
    metadata: JsonObject,
    counts_toward_data_limit: bool,
) -> io::Result<Box<dyn ByteStream>> {
    let _operation = session.io_tasks.token();
    if session.is_closed() {
        return Err(terminal_error_v3(session));
    }
    let permit = if counts_toward_data_limit {
        Some(tokio::select! {
            biased;
            _ = session.canceled.cancelled() => return Err(terminal_error_v3(session)),
            permit = session.outbound_permits.clone().acquire_owned() => {
                permit.map_err(|_| terminal_error_v3(session))?
            }
        })
    } else {
        None
    };
    let _open = session.open_lock.read().await;
    loop {
        let changed = session.rekey_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if !session.rekeying.load(Ordering::Acquire) {
            break;
        }
        tokio::select! {
            biased;
            _ = session.canceled.cancelled() => return Err(terminal_error_v3(session)),
            () = &mut changed => {}
        }
    }
    if session.is_closed() {
        return Err(terminal_error_v3(session));
    }
    if session.received_goaway.load(Ordering::Acquire) {
        return Err(going_away());
    }
    let mut ledger = session.outbound_ledger.lock().await;
    let id = session
        .next_stream_id
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |id| id.checked_add(2))
        .map_err(|_| invalid("logical stream ID exhausted"))?;
    if let Some((minimum, ready)) = session.rotation_budget.get()
        && MAX_LEDGER_SLOTS.saturating_sub(id.div_ceil(2)) <= *minimum
    {
        ready.cancel();
    }
    if let Err(error) = ledger.mark_fss3(id) {
        drop(ledger);
        let _ = send_goaway_v3(session, 5).await;
        return Err(error);
    }
    session
        .local_open_high_watermark
        .store(id, Ordering::Release);
    drop(ledger);
    session.outbound_ledger_changed.notify_waiters();
    let owner = session_arc(session)?;
    let mut guard = OutboundOpenGuardV3::new(&owner, id);
    let carrier = match session.carrier.open_stream().await {
        Ok(carrier) => carrier,
        Err(error) => {
            guard.abandon().await;
            return Err(error);
        }
    };
    guard.set_carrier(carrier.clone());
    if !local_open_allowed_after_goaway_v3(session, id) {
        guard.abandon().await;
        return Err(going_away());
    }
    let (epoch, receive_epoch, setup_root) = {
        let state = session.state.lock().await;
        let Some(roots) = state.send_roots.get(&state.send_epoch) else {
            drop(state);
            guard.abandon().await;
            return Err(invalid("missing send roots"));
        };
        (state.send_epoch, state.recv_epoch, *roots.setup_root())
    };
    let role = match session.config.role {
        SessionRole::Client => StreamOpenerRoleV3::Client,
        SessionRole::Server => StreamOpenerRoleV3::Server,
    };
    let mut preface = SetupPrefaceV3::new(role, id, epoch);
    let setup_mac =
        match compute_setup_mac_v3(session.profile(), &setup_root, &session.h3, &preface) {
            Ok(value) => value,
            Err(error) => {
                guard.abandon().await;
                return Err(proto(error));
            }
        };
    preface.set_setup_mac(setup_mac);
    let raw_preface = match preface.encode(session.profile()) {
        Ok(value) => value,
        Err(error) => {
            guard.abandon().await;
            return Err(proto(error));
        }
    };
    if let Err(error) = write_all_v3(&carrier, &raw_preface).await {
        guard.abandon().await;
        return Err(error);
    }
    if !local_open_allowed_after_goaway_v3(session, id) {
        guard.abandon().await;
        return Err(going_away());
    }
    let fss3_hash = match compute_fss3_hash_v3(session.profile(), &raw_preface) {
        Ok(value) => value,
        Err(error) => {
            guard.abandon().await;
            return Err(proto(error));
        }
    };
    let metadata_raw = match serde_json::to_vec(&metadata) {
        Ok(value) => value,
        Err(error) => {
            guard.abandon().await;
            return Err(proto(error));
        }
    };
    let open = match encode_open_payload_v3(&OpenPayloadV3::new(
        id,
        fss3_hash,
        kind.to_owned(),
        metadata_raw,
    )) {
        Ok(value) => value,
        Err(error) => {
            guard.abandon().await;
            return Err(proto(error));
        }
    };
    if let Err(error) = write_stream_record_v3(
        session,
        &carrier,
        id,
        (epoch, 0),
        None,
        InnerRecordTypeV3::Open,
        &open,
    )
    .await
    {
        guard.abandon().await;
        return Err(error);
    }
    if !local_open_allowed_after_goaway_v3(session, id) {
        guard.abandon().await;
        return Err(going_away());
    }
    let (response, payload, response_epoch, response_sequence) =
        match read_stream_record_v3(session, &carrier, id).await {
            Ok(value) => value,
            Err(error) => {
                guard.abandon().await;
                return Err(error);
            }
        };
    if response_epoch != receive_epoch || response_sequence != 0 {
        guard.abandon().await;
        return Err(invalid("invalid OPEN response epoch/sequence"));
    }
    let open_hash = match compute_open_hash_v3(session.profile(), &open) {
        Ok(value) => value,
        Err(error) => {
            guard.abandon().await;
            return Err(proto(error));
        }
    };
    let accepted = match response {
        InnerRecordTypeV3::OpenAck if payload == open_hash => true,
        InnerRecordTypeV3::OpenReject => {
            let _reason = match validate_open_reject_payload_v3(&payload, &open_hash) {
                Ok(reason) => reason,
                Err(error) => {
                    guard.abandon().await;
                    return Err(error);
                }
            };
            mark_outbound_resolved_v3(session, id).await?;
            let _ = carrier.reset().await;
            guard.disarm();
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "logical stream rejected",
            ));
        }
        _ => {
            guard.abandon().await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid OPEN response kind={response:?} payload_len={} hash_match={}",
                    payload.len(),
                    payload == open_hash
                ),
            ));
        }
    };
    let stream = Arc::new(EncryptedStreamV3 {
        session: Arc::downgrade(&owner),
        send_material: StreamMaterialSlot::default(),
        recv_material: StreamMaterialSlot::default(),
        carrier,
        id,
        kind: kind.to_owned(),
        send_epoch: AtomicU64::new(u64::from(epoch)),
        send_sequence: AtomicU64::new(1),
        recv_epoch: AtomicU64::new(u64::from(response_epoch)),
        recv_sequence: AtomicU64::new(1),
        prior_ack: Mutex::new(None),
        recv_update: Mutex::new(None),
        recv_update_changed: Notify::new(),
        send_update: Mutex::new(None),
        send_update_ack: Mutex::new(None),
        send_update_changed: Notify::new(),
        buffered_reads: BoundedReadQueueV3::default(),
        send_lock: Mutex::new(()),
        read_lock: Mutex::new(()),
        local_fin: AtomicBool::new(false),
        remote_fin: AtomicBool::new(false),
        reset: AtomicBool::new(false),
        application_reset_changed: Notify::new(),
        incoming_reset: None,
        reset_changed: Notify::new(),
        reset_cleanup_done: AtomicBool::new(false),
        reset_cleanup_changed: Notify::new(),
        reset_cleanup_error: StdMutex::new(None),
        terminal: OnceLock::new(),
        _outbound_permit: StdMutex::new(permit),
        _inbound_permit: StdMutex::new(None),
    });
    session
        .streams
        .lock()
        .expect("stream registry poisoned")
        .insert(id, Arc::downgrade(&stream));
    if !local_open_allowed_after_goaway_v3(session, id) {
        guard.abandon().await;
        return Err(going_away());
    }
    if accepted {
        // Publish the stream before resolving the open. The peer may start a
        // rekey as soon as it observes the corresponding OpenAck.
        mark_outbound_resolved_v3(session, id).await?;
    }
    guard.disarm();
    Ok(Box::new(StreamHandleV3(stream)))
}

fn going_away() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "peer is going away")
}

fn local_open_allowed_after_goaway_v3(session: &EncryptedSessionV3, id: u64) -> bool {
    !session.received_goaway.load(Ordering::Acquire)
        || (session.received_goaway_last.load(Ordering::Acquire) != 0
            && id <= session.received_goaway_last.load(Ordering::Acquire))
}

async fn mark_outbound_resolved_v3(session: &EncryptedSessionV3, id: u64) -> io::Result<()> {
    session.outbound_ledger.lock().await.mark_terminal(id)?;
    session.outbound_ledger_changed.notify_waiters();
    Ok(())
}

// Public methods receive `&SelfSession`; recover the owning Arc from a weak
// registry entry created during establishment without exposing self-references.
fn session_arc(session: &SelfSession) -> io::Result<Arc<SelfSession>> {
    session
        .self_weak
        .get()
        .and_then(Weak::upgrade)
        .ok_or_else(closed)
}

#[derive(Clone)]
struct StreamHandleV3(Arc<EncryptedStreamV3>);

impl std::fmt::Debug for StreamHandleV3 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

fn validate_open_reject_payload_v3(
    payload: &[u8],
    expected_open_hash: &[u8; 32],
) -> io::Result<u16> {
    if payload.len() != 34 || payload[..32] != expected_open_hash[..] {
        return Err(invalid("invalid OPEN_REJECT hash"));
    }
    let reason = u16::from_be_bytes(payload[32..34].try_into().unwrap());
    if reason == 0 {
        return Err(invalid("invalid OPEN_REJECT reason"));
    }
    Ok(reason)
}

#[async_trait]
impl ByteStream for StreamHandleV3 {
    #[cfg(test)]
    fn internal_test_id(&self) -> u64 {
        self.0.id
    }
    #[cfg(test)]
    fn internal_test_buffered_bytes(&self) -> usize {
        self.0.buffered_reads.buffered_bytes()
    }
    fn kind(&self) -> &str {
        &self.0.kind
    }
    fn terminal_error(&self) -> Option<SessionError> {
        self.0.terminal_error()
    }
    async fn read(&self) -> Result<Option<Bytes>, SessionError> {
        match self.0.read_next().await {
            Ok(payload) => Ok(payload),
            Err(error) => {
                self.0.record_terminal(&error);
                self.0.begin_reset();
                Err(SessionError::from_io(&error))
            }
        }
    }
    async fn write(&self, payload: Bytes) -> Result<usize, SessionError> {
        match self.0.write_data(payload).await {
            Ok(written) => Ok(written),
            Err(error) => {
                self.0.record_terminal(&error);
                self.0.begin_reset();
                Err(SessionError::from_io(&error))
            }
        }
    }
    async fn close_write(&self) -> Result<(), SessionError> {
        match self.0.close_write_inner().await {
            Ok(()) => Ok(()),
            Err(error) => {
                self.0.record_terminal(&error);
                self.0.begin_reset();
                Err(SessionError::from_io(&error))
            }
        }
    }
    async fn reset(&self) -> Result<(), SessionError> {
        self.0
            .reset_inner()
            .await
            .map_err(|error| SessionError::from_io(&error))
    }
    async fn close(&self) -> Result<(), SessionError> {
        if self.0.local_fin.load(Ordering::Acquire) && self.0.remote_fin.load(Ordering::Acquire) {
            return Ok(());
        }
        self.0
            .reset_inner()
            .await
            .map_err(|error| SessionError::from_io(&error))
    }
}

struct StreamRecordProgress<'a> {
    stream: &'a Arc<EncryptedStreamV3>,
    started: bool,
}

impl Drop for StreamRecordProgress<'_> {
    fn drop(&mut self) {
        if self.started
            && !self.stream.reset.load(Ordering::Acquire)
            && self
                .stream
                .session
                .upgrade()
                .is_some_and(|s| !s.is_closed())
        {
            let _ = self.stream.terminal.set(SessionError::Canceled);
            self.stream.begin_reset();
        }
    }
}

impl Drop for EncryptedStreamV3 {
    fn drop(&mut self) {
        if let Some(session) = self.session.upgrade() {
            let mut streams = session
                .streams
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let std::collections::hash_map::Entry::Occupied(entry) = streams.entry(self.id)
                && std::ptr::eq(entry.get().as_ptr(), self)
            {
                entry.remove();
            }
        }
    }
}

impl EncryptedStreamV3 {
    fn retire_record_material(&self) {
        self.send_material.retire();
        self.recv_material.retire();
    }
    fn terminal_error(&self) -> Option<SessionError> {
        if let Some(error) = self.terminal.get() {
            return Some(*error);
        }
        if self.reset.load(Ordering::Acquire) {
            return Some(SessionError::StreamReset);
        }
        let Some(session) = self.session.upgrade() else {
            return Some(SessionError::Closed);
        };
        if !session.canceled.is_cancelled() {
            return None;
        }
        let terminal = session.terminal.lock().expect("terminal lock poisoned");
        Some(match terminal.as_ref().map(|cause| cause.kind) {
            Some(io::ErrorKind::TimedOut) => SessionError::Timeout,
            Some(io::ErrorKind::InvalidData | io::ErrorKind::PermissionDenied) => {
                SessionError::OperationFailed
            }
            _ => SessionError::Closed,
        })
    }

    fn record_terminal(&self, error: &io::Error) {
        let _ = self.terminal.set(SessionError::from_io(error));
    }

    fn fail_read(self: &Arc<Self>, error: io::Error) -> io::Error {
        self.record_terminal(&error);
        self.begin_reset();
        error
    }

    async fn write_data(self: &Arc<Self>, payload: Bytes) -> io::Result<usize> {
        if payload.is_empty() {
            return Ok(0);
        }
        let _lock = self.application_send_guard().await?;
        if self.local_fin.load(Ordering::Acquire) || self.reset.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "logical stream send direction closed",
            ));
        }
        let length = payload.len().min(MAX_DATA_V3_BYTES);
        let mut progress = StreamRecordProgress {
            stream: self,
            started: true,
        };
        let result = self
            .write_record_locked_cancelable(InnerRecordTypeV3::Data, &payload[..length])
            .await;
        progress.started = false;
        result?;
        Ok(length)
    }
    async fn close_write_inner(self: &Arc<Self>) -> io::Result<()> {
        let _lock = self.application_send_guard().await?;
        if self.reset.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "logical stream reset",
            ));
        }
        if !self.local_fin.load(Ordering::Acquire) {
            let reset_changed = self.application_reset_changed.notified();
            tokio::pin!(reset_changed);
            reset_changed.as_mut().enable();
            if self.reset.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "logical stream reset",
                ));
            }
            let mut progress = StreamRecordProgress {
                stream: self,
                started: true,
            };
            let result = tokio::select! {
                biased;
                _ = &mut reset_changed => Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "logical stream reset",
                )),
                result = async {
                    self.write_record_locked(InnerRecordTypeV3::Fin, &[]).await?;
                    self.carrier.close_write().await
                } => result,
            };
            progress.started = false;
            result?;
            self.local_fin.store(true, Ordering::Release);
        }
        self.release_if_clean();
        Ok(())
    }
    async fn reset_inner(self: &Arc<Self>) -> io::Result<()> {
        self.begin_reset();
        self.wait_reset_cleanup().await
    }
    fn begin_reset(self: &Arc<Self>) {
        self.start_reset(true);
    }

    fn start_reset(self: &Arc<Self>, signal_peer: bool) {
        let session = self.session.upgrade();
        let _admission = session.as_ref().map(|s| s.io_tasks.token());
        if self.reset.swap(true, Ordering::AcqRel) {
            return;
        }
        self.application_reset_changed.notify_waiters();
        if let Some(reset) = &self.incoming_reset {
            reset.cancel();
        }
        let Some(session) = session.filter(|s| !s.canceled.is_cancelled()) else {
            let cause = self
                .session
                .upgrade()
                .map(|s| terminal_error_v3(&s))
                .unwrap_or_else(closed);
            let _ = self.terminal.set(SessionError::from_io(&cause));
            self.buffered_reads.terminate();
            self.reset_changed.notify_waiters();
            self.complete_reset(Err(cause));
            return;
        };
        let _ = self.terminal.set(SessionError::StreamReset);
        let stream = self.clone();
        if signal_peer {
            session.io_tasks.spawn(async move {
                stream.finish_reset().await;
            });
        } else {
            self.buffered_reads.terminate();
            self.reset_changed.notify_waiters();
            session.io_tasks.spawn(async move {
                stream.finish_physical_reset().await;
            });
        }
    }
    async fn wait_reset_cleanup(&self) -> io::Result<()> {
        loop {
            let changed = self.reset_cleanup_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.reset_cleanup_done.load(Ordering::Acquire) {
                break;
            }
            changed.await;
        }
        match *self
            .reset_cleanup_error
            .lock()
            .expect("reset cleanup error lock poisoned")
        {
            Some(kind) => Err(io::Error::new(kind, "logical stream reset cleanup failed")),
            None => Ok(()),
        }
    }
    async fn finish_reset(self: Arc<Self>) {
        if let Some(session) = self.session.upgrade() {
            let mut payload = [0; 10];
            payload[..8].copy_from_slice(&self.id.to_be_bytes());
            payload[8..].copy_from_slice(&1_u16.to_be_bytes());
            let result =
                match send_control_cleanup_v3(&session, InnerRecordTypeV3::StreamReset, &payload)
                    .await
                {
                    Ok(()) if self.remote_fin.load(Ordering::Acquire) => {
                        confirm_control_delivery_v3(&session).await.map(|_| ())
                    }
                    result => result,
                };
            if let Err(error) = result
                && !session.is_closed()
            {
                fail_session_v3(&session, io::Error::new(error.kind(), error.to_string()));
            }
        }
        self.buffered_reads.terminate();
        self.reset_changed.notify_waiters();
        self.finish_physical_reset().await;
    }
    async fn finish_physical_reset(&self) {
        self.complete_reset(self.carrier.reset().await);
    }
    fn complete_reset(&self, result: io::Result<()>) {
        self.release_capacity();
        if let Err(error) = result {
            *self
                .reset_cleanup_error
                .lock()
                .expect("reset cleanup error lock poisoned") = Some(error.kind());
        }
        self.reset_cleanup_done.store(true, Ordering::Release);
        self.reset_cleanup_changed.notify_waiters();
    }
    async fn write_record(&self, kind: InnerRecordTypeV3, payload: &[u8]) -> io::Result<()> {
        let _lock = self.send_lock.lock().await;
        if self.reset.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "logical stream reset",
            ));
        }
        self.write_record_locked_cancelable(kind, payload).await
    }
    async fn write_record_locked_cancelable(
        &self,
        kind: InnerRecordTypeV3,
        payload: &[u8],
    ) -> io::Result<()> {
        let reset_changed = self.application_reset_changed.notified();
        tokio::pin!(reset_changed);
        reset_changed.as_mut().enable();
        if self.reset.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "logical stream reset",
            ));
        }
        tokio::select! {
            biased;
            _ = &mut reset_changed => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "logical stream reset",
            )),
            result = self.write_record_locked(kind, payload) => result,
        }
    }
    async fn write_record_locked(&self, kind: InnerRecordTypeV3, payload: &[u8]) -> io::Result<()> {
        let session = self.session.upgrade().ok_or_else(closed)?;
        let epoch = self.send_epoch.load(Ordering::Acquire) as u32;
        let sequence = next_stream_send_sequence_v3(&self.send_sequence)?;
        write_stream_record_v3(
            &session,
            &self.carrier,
            self.id,
            (epoch, sequence),
            Some(&self.send_material),
            kind,
            payload,
        )
        .await
    }
    async fn read_next(self: &Arc<Self>) -> io::Result<Option<Bytes>> {
        let session = self.session.upgrade().ok_or_else(closed)?;
        loop {
            let state_changed = self.buffered_reads.state_changed.notified();
            tokio::pin!(state_changed);
            state_changed.as_mut().enable();
            let reset_changed = self.application_reset_changed.notified();
            tokio::pin!(reset_changed);
            reset_changed.as_mut().enable();
            if self.reset.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "logical stream reset",
                ));
            }
            if session.canceled.is_cancelled() {
                return Err(terminal_error_v3(&session));
            }
            match self.buffered_reads.pop() {
                BufferedReadPopV3::Item(item) => return Ok(item),
                BufferedReadPopV3::Terminal => return Err(terminal_error_v3(&session)),
                BufferedReadPopV3::Empty => {}
            }
            if self.remote_fin.load(Ordering::Acquire) {
                return Ok(None);
            }
            let _read_lock = tokio::select! {
                biased;
                _ = &mut reset_changed => return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "logical stream reset",
                )),
                _ = session.canceled.cancelled() => return Err(terminal_error_v3(&session)),
                _ = &mut state_changed => continue,
                lock = self.read_lock.lock() => lock,
            };
            if self.reset.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "logical stream reset",
                ));
            }
            if session.canceled.is_cancelled() {
                return Err(terminal_error_v3(&session));
            }
            match self.buffered_reads.pop() {
                BufferedReadPopV3::Item(item) => return Ok(item),
                BufferedReadPopV3::Terminal => return Err(terminal_error_v3(&session)),
                BufferedReadPopV3::Empty => {}
            }
            if self.remote_fin.load(Ordering::Acquire) {
                return Ok(None);
            }
            let mut progress = StreamRecordProgress {
                stream: self,
                started: false,
            };
            let result = self
                .read_application_record(&session, &mut reset_changed, &mut progress.started)
                .await;
            progress.started = false;
            if let std::ops::ControlFlow::Break(item) = result? {
                return Ok(item);
            }
        }
    }

    async fn read_application_record(
        &self,
        session: &EncryptedSessionV3,
        reset: impl std::future::Future<Output = ()>,
        started: &mut bool,
    ) -> io::Result<std::ops::ControlFlow<Option<Bytes>>> {
        use std::ops::ControlFlow::{Break, Continue};
        let (kind, payload, epoch, sequence) = tokio::select! {
            biased;
            _ = reset => return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "logical stream reset",
            )),
            _ = session.canceled.cancelled() => return Err(terminal_error_v3(session)),
            record = read_stream_record_progress_v3(session, &self.carrier, self.id, started, Some((self.recv_epoch.load(Ordering::Acquire) as u32, &self.recv_material))) => record?,
        };
        let prior = *self.prior_ack.lock().await;
        if kind == InnerRecordTypeV3::StreamKeyUpdateAck && prior == Some((epoch, sequence)) {
            *self.prior_ack.lock().await = None;
        } else {
            self.accept_normal_header(epoch, sequence)?;
        }
        match kind {
            InnerRecordTypeV3::Data => return Ok(Break(Some(Bytes::from(payload)))),
            InnerRecordTypeV3::Fin => {
                self.accept_remote_fin(session).await?;
                return Ok(Break(None));
            }
            InnerRecordTypeV3::StreamKeyUpdate => {
                self.handle_stream_update_locked(session, &payload).await?;
            }
            InnerRecordTypeV3::StreamKeyUpdateAck => {
                self.process_stream_update_ack(&payload).await?;
            }
            _ => return Err(invalid("unexpected logical stream record")),
        }
        Ok(Continue(()))
    }

    async fn accept_remote_fin(&self, session: &EncryptedSessionV3) -> io::Result<()> {
        let reset_changed = self.application_reset_changed.notified();
        tokio::pin!(reset_changed);
        reset_changed.as_mut().enable();
        if self.reset.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "logical stream reset",
            ));
        }
        let mut trailing = [0_u8; 1];
        let read = tokio::select! {
            biased;
            _ = &mut reset_changed => return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "logical stream reset",
            )),
            _ = session.canceled.cancelled() => return Err(terminal_error_v3(session)),
            read = self.carrier.read(&mut trailing) => read?,
        };
        if read != 0 {
            return Err(invalid("trailing carrier bytes after logical FIN"));
        }
        if self.reset.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "logical stream reset",
            ));
        }
        self.remote_fin.store(true, Ordering::Release);
        if self.reset.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "logical stream reset",
            ));
        }
        self.release_if_clean();
        Ok(())
    }

    fn accept_normal_header(&self, epoch: u32, sequence: u64) -> io::Result<()> {
        let expected_epoch = self.recv_epoch.load(Ordering::Acquire) as u32;
        let expected_sequence = self.recv_sequence.load(Ordering::Acquire);
        if epoch != expected_epoch || sequence != expected_sequence {
            return Err(invalid("logical stream epoch or sequence mismatch"));
        }
        self.recv_sequence
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .map_err(|_| invalid("logical stream receive sequence exhausted"))?;
        Ok(())
    }

    fn release_if_clean(&self) {
        if self.local_fin.load(Ordering::Acquire) && self.remote_fin.load(Ordering::Acquire) {
            self.release_capacity();
        }
    }

    fn release_capacity(&self) {
        self.retire_record_material();
        self._outbound_permit
            .lock()
            .expect("outbound permit lock poisoned")
            .take();
        self._inbound_permit
            .lock()
            .expect("inbound permit lock poisoned")
            .take();
    }

    async fn buffer_read_data(
        &self,
        session: &EncryptedSessionV3,
        mut data: Bytes,
    ) -> io::Result<()> {
        loop {
            let capacity_changed = self.buffered_reads.capacity_changed.notified();
            tokio::pin!(capacity_changed);
            capacity_changed.as_mut().enable();
            let reset_changed = self.reset_changed.notified();
            tokio::pin!(reset_changed);
            reset_changed.as_mut().enable();
            match self.buffered_reads.try_push_data(data) {
                BufferedReadPushV3::Pushed => return Ok(()),
                BufferedReadPushV3::Terminal => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "logical stream reset",
                    ));
                }
                BufferedReadPushV3::Full(pending) => data = pending,
            }
            tokio::select! {
                biased;
                _ = &mut reset_changed => return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "logical stream reset",
                )),
                _ = session.canceled.cancelled() => return Err(terminal_error_v3(session)),
                _ = &mut capacity_changed => {}
            }
        }
    }

    // After a KEY_UPDATE, only an ACK for the opposite direction may use
    // the old epoch. Wait without holding the writer needed by that ACK.
    async fn application_send_guard(&self) -> io::Result<tokio::sync::MutexGuard<'_, ()>> {
        let session = self.session.upgrade().ok_or_else(closed)?;
        loop {
            let ack = self.send_update_changed.notified();
            let reset = self.application_reset_changed.notified();
            tokio::pin!(ack, reset);
            ack.as_mut().enable();
            reset.as_mut().enable();
            let writer = self.send_lock.lock().await;
            if session.canceled.is_cancelled() {
                return Err(terminal_error_v3(&session));
            }
            if self.reset.load(Ordering::Acquire) {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            if self.send_update.lock().await.is_none() {
                return Ok(writer);
            }
            drop(writer);
            tokio::select! {
                _ = session.canceled.cancelled() => return Err(terminal_error_v3(&session)),
                _ = reset => return Err(io::ErrorKind::ConnectionReset.into()),
                _ = ack => {},
            }
        }
    }

    async fn send_stream_update(&self, transition: u64, next_epoch: u32) -> io::Result<bool> {
        let _writer = self.send_lock.lock().await;
        // FIN may have won the writer after the session selected this stream.
        if self.local_fin.load(Ordering::Acquire) {
            return Ok(false);
        }
        {
            let mut pending = self.send_update.lock().await;
            if pending.is_some() {
                return Err(invalid("stream rekey already pending"));
            }
            *pending = Some((transition, next_epoch));
            *self.send_update_ack.lock().await = None;
        }
        let mut payload = [0; 12];
        payload[..8].copy_from_slice(&transition.to_be_bytes());
        payload[8..].copy_from_slice(&next_epoch.to_be_bytes());
        if let Err(error) = self
            .write_record_locked_cancelable(InnerRecordTypeV3::StreamKeyUpdate, &payload)
            .await
        {
            *self.send_update.lock().await = None;
            return Err(error);
        }
        Ok(true)
    }

    async fn await_stream_update(
        self: &Arc<Self>,
        transition: u64,
        next_epoch: u32,
    ) -> io::Result<()> {
        let session = self.session.upgrade().ok_or_else(closed)?;
        loop {
            if *self.recv_update.lock().await == Some((transition, next_epoch)) {
                return Ok(());
            }
            let changed = self.recv_update_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            tokio::select! {
                () = &mut changed => continue,
                read = self.read_lock.lock() => {
                    let _read = read;
                    if *self.recv_update.lock().await == Some((transition, next_epoch)) {
                        return Ok(());
                    }
                    if self.remote_fin.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    let (kind, payload, epoch, sequence) =
                        read_stream_record_v3(&session, &self.carrier, self.id)
                            .await
                            .map_err(|error| self.fail_read(error))?;
                    self.accept_normal_header(epoch, sequence)
                        .map_err(|error| self.fail_read(error))?;
                    match kind {
                        InnerRecordTypeV3::Data => {
                            self.buffer_read_data(&session, Bytes::from(payload))
                                .await
                                .map_err(|error| self.fail_read(error))?
                        }
                        InnerRecordTypeV3::Fin => {
                            self.accept_remote_fin(&session)
                                .await
                                .map_err(|error| self.fail_read(error))?;
                            if !self.buffered_reads.push_fin() {
                                return Err(self.fail_read(io::Error::new(
                                    io::ErrorKind::ConnectionReset,
                                    "logical stream reset",
                                )));
                            }
                            return Ok(());
                        }
                        InnerRecordTypeV3::StreamKeyUpdate => {
                            self.handle_stream_update_locked(&session, &payload)
                                .await
                                .map_err(|error| self.fail_read(error))?;
                            if *self.recv_update.lock().await != Some((transition, next_epoch)) {
                                return Err(self.fail_read(invalid(
                                    "stream rekey transition mismatch",
                                )));
                            }
                            return Ok(());
                        }
                        _ => {
                            return Err(self.fail_read(invalid(
                                "unexpected record while awaiting stream rekey",
                            )));
                        }
                    }
                }
            }
        }
    }

    async fn handle_stream_update_locked(
        &self,
        session: &EncryptedSessionV3,
        payload: &[u8],
    ) -> io::Result<()> {
        if payload.len() != 12 {
            return Err(invalid("invalid STREAM_KEY_UPDATE"));
        }
        let transition = u64::from_be_bytes(payload[..8].try_into().unwrap());
        let next_epoch = u32::from_be_bytes(payload[8..12].try_into().unwrap());
        let current_epoch = self.recv_epoch.load(Ordering::Acquire) as u32;
        if transition == 0
            || next_epoch
                != current_epoch
                    .checked_add(1)
                    .ok_or_else(|| invalid("stream epoch exhausted"))?
        {
            return Err(invalid("invalid stream rekey transition"));
        }
        if self.recv_update.lock().await.is_some() {
            return Err(invalid("duplicate stream rekey transition"));
        }
        {
            let mut state = session.state.lock().await;
            if !state.recv_roots.contains_key(&next_epoch) {
                let roots = state
                    .recv_roots
                    .get(&current_epoch)
                    .ok_or_else(|| invalid("missing receive roots"))?;
                let next = derive_next_epoch_v3(
                    session.profile(),
                    roots.rekey_root(),
                    &session.h3,
                    session.recv_direction,
                    next_epoch,
                )
                .map_err(proto)?;
                state.recv_roots.insert(next_epoch, next);
            }
        }
        let prior_sequence = self.recv_sequence.load(Ordering::Acquire);
        *self.prior_ack.lock().await = Some((current_epoch, prior_sequence));
        self.recv_epoch
            .store(u64::from(next_epoch), Ordering::Release);
        self.recv_material.clear();
        self.recv_sequence.store(0, Ordering::Release);
        *self.recv_update.lock().await = Some((transition, next_epoch));
        self.recv_update_changed.notify_waiters();
        let ack = encode_stream_key_update_ack_v3(self.id, transition, next_epoch);
        self.write_record(InnerRecordTypeV3::StreamKeyUpdateAck, &ack)
            .await
    }

    async fn await_stream_update_ack(
        self: &Arc<Self>,
        transition: u64,
        next_epoch: u32,
    ) -> io::Result<()> {
        let session = self.session.upgrade().ok_or_else(closed)?;
        loop {
            if *self.send_update_ack.lock().await == Some((transition, next_epoch)) {
                return Ok(());
            }
            let changed = self.send_update_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            tokio::select! {
                () = &mut changed => continue,
                read = self.read_lock.lock() => {
                    let _read = read;
                    if *self.send_update_ack.lock().await == Some((transition, next_epoch)) {
                        return Ok(());
                    }
                    let (kind, payload, epoch, sequence) =
                        read_stream_record_v3(&session, &self.carrier, self.id)
                            .await
                            .map_err(|error| self.fail_read(error))?;
                    let prior = *self.prior_ack.lock().await;
                    if kind == InnerRecordTypeV3::StreamKeyUpdateAck
                        && prior == Some((epoch, sequence))
                    {
                        *self.prior_ack.lock().await = None;
                    } else {
                        self.accept_normal_header(epoch, sequence)
                            .map_err(|error| self.fail_read(error))?;
                    }
                    match kind {
                        InnerRecordTypeV3::StreamKeyUpdateAck => {
                            self.process_stream_update_ack(&payload)
                                .await
                                .map_err(|error| self.fail_read(error))?;
                        }
                        InnerRecordTypeV3::Data => {
                            self.buffer_read_data(&session, Bytes::from(payload))
                                .await
                                .map_err(|error| self.fail_read(error))?
                        }
                        InnerRecordTypeV3::Fin => {
                            self.accept_remote_fin(&session)
                                .await
                                .map_err(|error| self.fail_read(error))?;
                            if !self.buffered_reads.push_fin() {
                                return Err(self.fail_read(io::Error::new(
                                    io::ErrorKind::ConnectionReset,
                                    "logical stream reset",
                                )));
                            }
                        }
                        InnerRecordTypeV3::StreamKeyUpdate => {
                            self.handle_stream_update_locked(&session, &payload)
                                .await
                                .map_err(|error| self.fail_read(error))?;
                        }
                        _ => {
                            return Err(self.fail_read(invalid(
                                "unexpected record while awaiting stream rekey ACK",
                            )));
                        }
                    }
                }
            }
        }
    }

    async fn process_stream_update_ack(&self, payload: &[u8]) -> io::Result<()> {
        let (logical_id, transition, next_epoch) = decode_stream_key_update_ack_v3(payload)?;
        if logical_id != self.id {
            return Err(invalid("invalid STREAM_KEY_UPDATE_ACK"));
        }
        // Change epoch and reset its next sequence as one writer operation.
        let _writer = self.send_lock.lock().await;
        let pending = *self.send_update.lock().await;
        let last = *self.send_update_ack.lock().await;
        let received = (transition, next_epoch);
        match classify_ack_v3(pending.as_ref(), last.as_ref(), &received) {
            Ok(AckDispositionV3::Duplicate) => return Ok(()),
            Ok(AckDispositionV3::Pending) => {}
            Err(_) => return Err(invalid("unexpected STREAM_KEY_UPDATE_ACK")),
        }
        self.send_epoch
            .store(u64::from(next_epoch), Ordering::Release);
        self.send_material.clear();
        self.send_sequence.store(0, Ordering::Release);
        *self.send_update.lock().await = None;
        *self.send_update_ack.lock().await = Some((transition, next_epoch));
        self.send_update_changed.notify_waiters();
        Ok(())
    }
}

async fn accept_carrier_loop_v3(session: Arc<SelfSession>) {
    loop {
        tokio::select! {
            biased;
            _ = session.canceled.cancelled() => return,
            accepted = session.carrier.accept_stream() => match accepted {
                Ok(carrier) => {
                    let owner = session.clone();
                    session.io_tasks.spawn(async move {
                        if let Err(error) = accept_one_stream_v3(owner.clone(), carrier).await
                            && !owner.is_closed()
                        {
                            fail_session_v3(&owner, error);
                        }
                    });
                }
                Err(error) => { fail_session_v3(&session, error); return; }
            }
        }
    }
}

// A carrier that passed FSS5 admission belongs to the peer ledger even when
// its OPEN cannot be delivered.  Reset that carrier and commit its terminal
// ledger state without taking down otherwise healthy session carriers.
async fn reset_inbound_before_delivery_v3(
    session: &Arc<SelfSession>,
    carrier: &Arc<dyn CarrierStreamV3>,
    id: u64,
) {
    let _ = carrier.reset().await;
    let mut payload = [0; 10];
    payload[..8].copy_from_slice(&id.to_be_bytes());
    payload[8..].copy_from_slice(&3_u16.to_be_bytes());
    match send_control_cleanup_v3(session, InnerRecordTypeV3::StreamReset, &payload).await {
        Ok(()) => {
            if let Err(error) = session.peer_ledger.lock().await.mark_terminal(id) {
                fail_session_v3(session, error);
            }
        }
        Err(error) if !session.is_closed() => fail_session_v3(session, error),
        Err(_) => {}
    }
}

async fn reject_inbound_open_v3(
    session: &Arc<SelfSession>,
    carrier: &Arc<dyn CarrierStreamV3>,
    id: u64,
    open_raw: &[u8],
    reason: u16,
) {
    let open_hash = match compute_open_hash_v3(session.profile(), open_raw) {
        Ok(hash) => hash,
        Err(_) => {
            reset_inbound_before_delivery_v3(session, carrier, id).await;
            return;
        }
    };
    let send_epoch = session.state.lock().await.send_epoch;
    let mut payload = [0; 34];
    payload[..32].copy_from_slice(&open_hash);
    payload[32..].copy_from_slice(&reason.to_be_bytes());
    if write_stream_record_v3(
        session,
        carrier,
        id,
        (send_epoch, 0),
        None,
        InnerRecordTypeV3::OpenReject,
        &payload,
    )
    .await
    .is_err()
    {
        reset_inbound_before_delivery_v3(session, carrier, id).await;
        return;
    }
    let _ = carrier.close_write().await;
    if let Err(error) = session.peer_ledger.lock().await.mark_terminal(id) {
        fail_session_v3(session, error);
    }
}

async fn accept_one_stream_v3(
    session: Arc<SelfSession>,
    carrier: Arc<dyn CarrierStreamV3>,
) -> io::Result<()> {
    let responder = enter_inbound_responder_v3(&session).await?;
    let mut raw_preface = [0; SETUP_PREFACE_V3_SIZE];
    if read_exact_v3(&carrier, &mut raw_preface).await.is_err() {
        let _ = carrier.reset().await;
        return Ok(());
    }
    let preface = match SetupPrefaceV3::decode(session.profile(), &raw_preface) {
        Ok(preface) => preface,
        Err(_) => {
            let _ = carrier.reset().await;
            return Ok(());
        }
    };
    let peer_role = match session.config.role {
        SessionRole::Client => StreamOpenerRoleV3::Server,
        SessionRole::Server => StreamOpenerRoleV3::Client,
    };
    if preface.opener_role() != peer_role {
        let _ = carrier.reset().await;
        return Ok(());
    }
    let setup_root = {
        let state = session.state.lock().await;
        (preface.initial_epoch() == state.recv_epoch)
            .then(|| state.recv_roots.get(&state.recv_epoch))
            .flatten()
            .map(|roots| *roots.setup_root())
    };
    let Some(setup_root) = setup_root else {
        let _ = carrier.reset().await;
        return Ok(());
    };
    if !verify_setup_mac_v3(session.profile(), &setup_root, &session.h3, &preface) {
        let _ = carrier.reset().await;
        return Ok(());
    }
    let id = preface.logical_stream_id();
    if session.sent_goaway.load(Ordering::Acquire)
        && (session.sent_goaway_last.load(Ordering::Acquire) == 0
            || id > session.sent_goaway_last.load(Ordering::Acquire))
    {
        let _ = carrier.reset().await;
        return Ok(());
    }
    {
        let mut ledger = session.peer_ledger.lock().await;
        let index = match ledger.index(id) {
            Ok(index) => index,
            Err(_) => {
                drop(ledger);
                let _ = carrier.reset().await;
                return Ok(());
            }
        };
        if ledger.state(index) == LedgerStateV3::AbandonedNoFss3 {
            ledger.mark_late_fss3_for_abandoned(id)?;
            drop(ledger);
            let _ = carrier.reset().await;
            return Ok(());
        }
        ledger.mark_fss3(id)?;
    }
    let (kind, open_raw, epoch, sequence) =
        match read_stream_record_v3(&session, &carrier, id).await {
            Ok(value) => value,
            Err(_) => {
                reset_inbound_before_delivery_v3(&session, &carrier, id).await;
                return Ok(());
            }
        };
    if kind != InnerRecordTypeV3::Open || epoch != preface.initial_epoch() || sequence != 0 {
        reset_inbound_before_delivery_v3(&session, &carrier, id).await;
        return Ok(());
    }
    let open = match decode_open_payload_v3(&open_raw).map_err(proto) {
        Ok(open) => open,
        Err(_) => {
            reset_inbound_before_delivery_v3(&session, &carrier, id).await;
            return Ok(());
        }
    };
    let fss3_hash = match compute_fss3_hash_v3(session.profile(), &raw_preface).map_err(proto) {
        Ok(hash) => hash,
        Err(_) => {
            reset_inbound_before_delivery_v3(&session, &carrier, id).await;
            return Ok(());
        }
    };
    if open.logical_stream_id() != id || open.fss3_hash() != &fss3_hash {
        reset_inbound_before_delivery_v3(&session, &carrier, id).await;
        return Ok(());
    }
    let metadata: JsonObject = match serde_json::from_slice(open.metadata()).map_err(proto) {
        Ok(metadata) => metadata,
        Err(_) => {
            reset_inbound_before_delivery_v3(&session, &carrier, id).await;
            return Ok(());
        }
    };
    let reserved_rpc = open.kind() == RESERVED_RPC_KIND;
    if reserved_rpc && !metadata.is_empty() {
        reject_inbound_open_v3(
            &session,
            &carrier,
            id,
            &open_raw,
            OPEN_REJECT_INVALID_METADATA_V3,
        )
        .await;
        return Ok(());
    }
    let permit = if reserved_rpc {
        None
    } else {
        match tokio::select! {
            _ = session.canceled.cancelled() => Err(closed()),
            permit = session.inbound_permits.clone().acquire_owned() => {
                permit.map_err(|_| closed())
            }
        } {
            Ok(permit) => Some(permit),
            Err(_) => {
                reset_inbound_before_delivery_v3(&session, &carrier, id).await;
                return Ok(());
            }
        }
    };
    let ack = match compute_open_hash_v3(session.profile(), &open_raw).map_err(proto) {
        Ok(ack) => ack,
        Err(_) => {
            reset_inbound_before_delivery_v3(&session, &carrier, id).await;
            return Ok(());
        }
    };
    let send_epoch = session.state.lock().await.send_epoch;
    // Publish the peer ledger and stream before exposing OpenAck. An immediate
    // rekey may observe the ACK as soon as it is written and must include this
    // stream in its key-update barrier.
    session.peer_ledger.lock().await.mark_terminal(id)?;
    let reset = CancellationToken::new();
    let stream = Arc::new(EncryptedStreamV3 {
        incoming_reset: Some(reset.clone()),
        session: Arc::downgrade(&session),
        send_material: StreamMaterialSlot::default(),
        recv_material: StreamMaterialSlot::default(),
        carrier,
        id,
        kind: open.kind().to_owned(),
        send_epoch: AtomicU64::new(u64::from(send_epoch)),
        send_sequence: AtomicU64::new(1),
        recv_epoch: AtomicU64::new(u64::from(epoch)),
        recv_sequence: AtomicU64::new(1),
        prior_ack: Mutex::new(None),
        recv_update: Mutex::new(None),
        recv_update_changed: Notify::new(),
        send_update: Mutex::new(None),
        send_update_ack: Mutex::new(None),
        send_update_changed: Notify::new(),
        buffered_reads: BoundedReadQueueV3::default(),
        send_lock: Mutex::new(()),
        read_lock: Mutex::new(()),
        local_fin: AtomicBool::new(false),
        remote_fin: AtomicBool::new(false),
        reset: AtomicBool::new(false),
        application_reset_changed: Notify::new(),
        reset_changed: Notify::new(),
        reset_cleanup_done: AtomicBool::new(false),
        reset_cleanup_changed: Notify::new(),
        reset_cleanup_error: StdMutex::new(None),
        terminal: OnceLock::new(),
        _outbound_permit: StdMutex::new(None),
        _inbound_permit: StdMutex::new(permit),
    });
    session
        .streams
        .lock()
        .expect("stream registry poisoned")
        .insert(id, Arc::downgrade(&stream));
    let stream_carrier = stream.carrier.clone();
    if (write_stream_record_v3(
        &session,
        &stream_carrier,
        id,
        (send_epoch, 0),
        Some(&stream.send_material),
        InnerRecordTypeV3::OpenAck,
        &ack,
    )
    .await)
        .is_err()
    {
        reset_inbound_before_delivery_v3(&session, &stream_carrier, id).await;
        return Ok(());
    }
    if reserved_rpc {
        drop(responder);
        if session
            .inbound_rpc_opened
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            stream.begin_reset();
            return Ok(());
        }
        if (serve_rpc_stream_v3(&session, StreamHandleV3(stream)).await).is_err() {
            reset_inbound_before_delivery_v3(&session, &stream_carrier, id).await;
        }
        return Ok(());
    }
    let delivery = session.incoming_tx.send(
        IncomingStream::new(
            open.kind(),
            StreamMetadata::from_validated(metadata),
            Box::new(StreamHandleV3(stream)),
        )
        .with_handler_tasks(session.io_tasks.clone())
        .with_reset_signal(reset),
    );
    if tokio::select! {
        biased;
        _ = session.canceled.cancelled() => return Ok(()),
        result = delivery => result.is_err(),
    } {
        reset_inbound_before_delivery_v3(&session, &stream_carrier, id).await;
    }
    Ok(())
}

struct InboundResponderGuardV3 {
    session: Weak<SelfSession>,
}

impl Drop for InboundResponderGuardV3 {
    fn drop(&mut self) {
        let Some(session) = self.session.upgrade() else {
            return;
        };
        let mut state = session
            .inbound_responders
            .lock()
            .expect("inbound responder state poisoned");
        state.active = state.active.saturating_sub(1);
        drop(state);
        session.inbound_responders_changed.notify_waiters();
    }
}

struct InboundResponderFreezeGuardV3 {
    session: Weak<SelfSession>,
    peer: bool,
}

impl Drop for InboundResponderFreezeGuardV3 {
    fn drop(&mut self) {
        let Some(session) = self.session.upgrade() else {
            return;
        };
        let mut state = session
            .inbound_responders
            .lock()
            .expect("inbound responder state poisoned");
        if self.peer {
            state.peer_frozen = false;
        } else {
            state.local_frozen = false;
        }
        drop(state);
        session.inbound_responders_changed.notify_waiters();
    }
}

async fn enter_inbound_responder_v3(
    session: &Arc<SelfSession>,
) -> io::Result<InboundResponderGuardV3> {
    loop {
        let changed = session.inbound_responders_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        {
            let mut state = session
                .inbound_responders
                .lock()
                .expect("inbound responder state poisoned");
            if !state.local_frozen && !state.peer_frozen {
                state.active = state
                    .active
                    .checked_add(1)
                    .ok_or_else(|| invalid("inbound responder count exhausted"))?;
                return Ok(InboundResponderGuardV3 {
                    session: Arc::downgrade(session),
                });
            }
        }
        tokio::select! {
            _ = session.canceled.cancelled() => return Err(closed()),
            () = &mut changed => {}
        }
    }
}

async fn freeze_inbound_responders_v3(
    session: &EncryptedSessionV3,
    peer: bool,
) -> io::Result<InboundResponderFreezeGuardV3> {
    let weak = session.self_weak.get().cloned().ok_or_else(closed)?;
    {
        let mut state = session
            .inbound_responders
            .lock()
            .expect("inbound responder state poisoned");
        if peer {
            state.peer_frozen = true;
        } else {
            state.local_frozen = true;
        }
    }
    session.inbound_responders_changed.notify_waiters();
    let guard = InboundResponderFreezeGuardV3 {
        session: weak,
        peer,
    };
    loop {
        let changed = session.inbound_responders_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if session
            .inbound_responders
            .lock()
            .expect("inbound responder state poisoned")
            .active
            == 0
        {
            return Ok(guard);
        }
        tokio::select! {
            _ = session.canceled.cancelled() => return Err(closed()),
            () = &mut changed => {}
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RpcEnvelopeWireV3 {
    type_id: u32,
    request_id: u64,
    response_to: u64,
    payload: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<RpcErrorWireV3>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RpcErrorWireV3 {
    code: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

fn rpc_handler_error_to_wire_v3(error: RpcError) -> RpcErrorWireV3 {
    if error.code == 0
        || error
            .message
            .as_ref()
            .is_some_and(|message| message.len() > RpcError::MAX_MESSAGE_BYTES)
    {
        return RpcErrorWireV3 {
            code: 500,
            message: Some("internal error".into()),
        };
    }
    RpcErrorWireV3 {
        code: error.code,
        message: error.message,
    }
}

/// Maximum encoded JSON envelope size in either direction, excluding the
/// four-byte frame prefix. Both endpoints must opt in to larger envelopes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RpcFrameLimit(usize);

impl RpcFrameLimit {
    pub fn new(bytes: usize) -> Option<Self> {
        (1..=256 * 1024 * 1024)
            .contains(&bytes)
            .then_some(Self(bytes))
    }
}

impl Default for RpcFrameLimit {
    fn default() -> Self {
        Self(1024 * 1024)
    }
}
const MAX_PORTABLE_RPC_ID: u64 = (1_u64 << 53) - 1;
pub(crate) const MAX_CONCURRENT_RPC_REQUESTS: usize = 32;
pub(crate) const DEFAULT_RPC_CONCURRENCY: NonZeroU16 =
    NonZeroU16::new(MAX_CONCURRENT_RPC_REQUESTS as u16).unwrap();
pub(crate) const MAX_QUEUED_RPC_REQUESTS: usize = 128;
pub(crate) const MAX_QUEUED_RPC_NOTIFICATIONS: usize = 128;

async fn rpc_call_v3(
    peer: &SessionRpcPeerV3,
    type_id: u32,
    request: serde_json::Value,
) -> Result<serde_json::Value, RpcCallError> {
    let session = peer
        .session
        .get()
        .and_then(Weak::upgrade)
        .ok_or(SessionError::Closed)?;
    let _operation = session.io_tasks.token();
    let terminal = || SessionError::from_io(&terminal_error_v3(&session));
    if session.is_closed() {
        return Err(terminal().into());
    }
    let _slot = peer
        .in_flight
        .try_acquire()
        .map_err(|_| RpcCallError::Session(SessionError::ResourceExhausted))?;
    let serial = tokio::select! {
        biased;
        _ = session.canceled.cancelled() => return Err(terminal().into()),
        serial = peer.serial.clone().lock_owned() => serial,
    };
    if session.is_closed() {
        return Err(terminal().into());
    }
    let request_id = peer
        .next_request_id
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            (value <= MAX_PORTABLE_RPC_ID).then_some(value + 1)
        })
        .map_err(|_| RpcCallError::Session(SessionError::RpcRequestIdsExhausted))?;
    let envelope = RpcEnvelopeWireV3 {
        type_id,
        request_id,
        response_to: 0,
        payload: request,
        error: None,
    };
    let (sender, receiver) = oneshot::channel();
    peer.pending
        .lock()
        .expect("RPC pending registry poisoned")
        .insert(request_id, (type_id, sender));
    let _pending = PendingRpcGuardV3 {
        pending: peer.pending.clone(),
        id: request_id,
    };
    let write_session = session.clone();
    session.io_tasks.spawn(async move {
        let result = run_owned_rpc_write_v3(&write_session, serial, &envelope).await;
        if let Err(error) = result
            && let Some((_, sender)) = write_session
                .rpc
                .pending
                .lock()
                .expect("RPC pending registry poisoned")
                .remove(&request_id)
        {
            let _ = sender.send(Err(SessionError::from_io(&error)));
        }
    });
    let response = tokio::select! {
        biased;
        response = receiver => response.map_err(|_| terminal())??,
        _ = session.canceled.cancelled() => return Err(terminal().into()),
    };
    rpc_response_payload_v3(response, request_id)
}

async fn run_owned_rpc_write_v3(
    session: &Arc<SelfSession>,
    _serial: OwnedMutexGuard<()>,
    envelope: &RpcEnvelopeWireV3,
) -> io::Result<()> {
    let mut stream = session.rpc.stream.lock().await;
    if stream.is_none() {
        let opened: Arc<dyn ByteStream> = Arc::from(open_reserved_rpc_stream_v3(session).await?);
        *stream = Some(opened.clone());
        let owner = session.clone();
        session
            .io_tasks
            .spawn(async move { read_rpc_responses_v3(owner, opened).await });
    }
    write_rpc_frame_v3(
        stream.as_deref().ok_or_else(closed)?,
        envelope,
        session.rpc_frame_limit,
    )
    .await
}

async fn read_rpc_responses_v3(session: Arc<SelfSession>, stream: Arc<dyn ByteStream>) {
    let buffer = Mutex::new(VecDeque::new());
    loop {
        let result = tokio::select! {
            _ = session.canceled.cancelled() => break,
            response = read_rpc_frame_v3(stream.as_ref(), &buffer, session.rpc_frame_limit) => response,
        };
        let response = match result {
            Ok(response) if response.response_to != 0 => response,
            Ok(_) => {
                fail_session_v3(&session, invalid("invalid RPC response stream"));
                break;
            }
            Err(error) => {
                fail_session_v3(&session, error);
                break;
            }
        };
        let pending = session
            .rpc
            .pending
            .lock()
            .expect("RPC pending registry poisoned")
            .remove(&response.response_to);
        if let Some((type_id, sender)) = pending {
            if response.type_id != type_id {
                let _ = sender.send(Err(SessionError::OperationFailed));
                fail_session_v3(&session, invalid("RPC response type mismatch"));
                break;
            }
            let _ = sender.send(Ok(response));
        }
    }
    session
        .rpc
        .pending
        .lock()
        .expect("RPC pending registry poisoned")
        .clear();
}

#[cfg(test)]
async fn exchange_rpc_call_v3(
    stream: &dyn ByteStream,
    read_buffer: &Mutex<VecDeque<u8>>,
    envelope: &RpcEnvelopeWireV3,
    request_id: u64,
) -> Result<serde_json::Value, RpcCallError> {
    write_rpc_frame_v3(stream, envelope, RpcFrameLimit::default())
        .await
        .map_err(|error| RpcCallError::Session(SessionError::from_io(&error)))?;
    let response = read_rpc_frame_v3(stream, read_buffer, RpcFrameLimit::default())
        .await
        .map_err(|error| RpcCallError::Session(SessionError::from_io(&error)))?;
    rpc_response_payload_v3(response, request_id)
}

fn rpc_response_payload_v3(
    response: RpcEnvelopeWireV3,
    request_id: u64,
) -> Result<serde_json::Value, RpcCallError> {
    if response.response_to != request_id {
        return Err(RpcCallError::Session(SessionError::OperationFailed));
    }
    if let Some(error) = response.error {
        let error =
            RpcError::from_wire(error.code, error.message).map_err(RpcCallError::Session)?;
        return Err(RpcCallError::Application(error));
    }
    Ok(response.payload)
}

async fn rpc_notify_v3(
    peer: &SessionRpcPeerV3,
    type_id: u32,
    request: serde_json::Value,
) -> io::Result<()> {
    let session = peer
        .session
        .get()
        .and_then(Weak::upgrade)
        .ok_or_else(closed)?;
    let _operation = session.io_tasks.token();
    if session.is_closed() {
        return Err(terminal_error_v3(&session));
    }
    let slot = peer
        .notification_writes
        .clone()
        .try_acquire_owned()
        .map_err(|_| resource_exhausted("RPC notification queue full"))?;
    let serial = tokio::select! {
        biased;
        _ = session.canceled.cancelled() => return Err(terminal_error_v3(&session)),
        serial = peer.serial.clone().lock_owned() => serial,
    };
    if session.is_closed() {
        return Err(terminal_error_v3(&session));
    }
    let (sender, receiver) = oneshot::channel();
    let owner = session.clone();
    session.io_tasks.spawn(async move {
        let _slot = slot;
        let result = run_owned_rpc_write_v3(
            &owner,
            serial,
            &RpcEnvelopeWireV3 {
                type_id,
                request_id: 0,
                response_to: 0,
                payload: request,
                error: None,
            },
        )
        .await;
        let _ = sender.send(result);
    });
    tokio::select! {
        biased;
        result = receiver => result.map_err(|_| terminal_error_v3(&session))?,
        _ = session.canceled.cancelled() => Err(terminal_error_v3(&session)),
    }
}

fn rpc_inbound_byte_budget(limit: RpcFrameLimit, queue_capacity: usize) -> Arc<Semaphore> {
    Arc::new(Semaphore::new(
        limit.0.max(RpcFrameLimit::default().0 * queue_capacity),
    ))
}

async fn serve_rpc_stream_v3(session: &SelfSession, stream: StreamHandleV3) -> io::Result<()> {
    let limit = session.rpc_frame_limit;
    let read_buffer = Mutex::new(VecDeque::new());
    let stream = Arc::new(stream);
    let write_lock = Arc::new(Mutex::new(()));
    let concurrency = usize::from(session.rpc_concurrency.get());
    let permits = Arc::new(Semaphore::new(concurrency));
    let mut workers = tokio::task::JoinSet::new();
    let request_bytes = rpc_inbound_byte_budget(limit, MAX_QUEUED_RPC_REQUESTS);
    let notification_bytes = rpc_inbound_byte_budget(limit, MAX_QUEUED_RPC_NOTIFICATIONS);
    let (notifications, mut notification_rx) = mpsc::channel::<(
        RpcEnvelopeWireV3,
        tokio::sync::OwnedSemaphorePermit,
    )>(MAX_QUEUED_RPC_NOTIFICATIONS);
    let handler = session.config.rpc_handler.clone();
    let registry = session.rpc.notifications.clone();
    workers.spawn(async move {
        while let Some((request, _bytes)) = notification_rx.recv().await {
            registry.dispatch(request.type_id, request.payload.clone());
            if let Some(handler) = &handler {
                let _ =
                    std::panic::AssertUnwindSafe(handler.notify(request.type_id, request.payload))
                        .catch_unwind()
                        .await;
            }
        }
        Ok::<(), io::Error>(())
    });
    let result = async {
        loop {
            // Keep an in-progress frame read intact while completed handlers are
            // reaped; canceling that read would lose a partially consumed header.
            let reading = read_sized_rpc_frame_v3(stream.as_ref(), &read_buffer, limit);
            tokio::pin!(reading);
            let (request, frame_bytes) = loop {
                tokio::select! {
                    _ = session.canceled.cancelled() => return Err(closed()),
                    result = &mut reading => break result?,
                    completed = workers.join_next(), if !workers.is_empty() => {
                        completed.ok_or_else(closed)?.map_err(|_| invalid("RPC worker failed"))??;
                    }
                }
            };
            if request.response_to != 0 || request.error.is_some() {
                return Err(invalid("invalid RPC request envelope"));
            }
            if request.request_id == 0 {
                let bytes = notification_bytes
                    .clone()
                    .try_acquire_many_owned(frame_bytes)
                    .map_err(|_| invalid("RPC notification queue exhausted"))?;
                notifications
                    .try_send((request, bytes))
                    .map_err(|_| invalid("RPC notification queue exhausted"))?;
                continue;
            }
            let bytes = if workers.len() > concurrency + MAX_QUEUED_RPC_REQUESTS {
                None
            } else {
                request_bytes
                    .clone()
                    .try_acquire_many_owned(frame_bytes)
                    .ok()
            };
            let Some(bytes) = bytes else {
                let _write = write_lock.lock().await;
                write_rpc_frame_v3(
                    stream.as_ref(),
                    &RpcEnvelopeWireV3 {
                        type_id: request.type_id,
                        request_id: 0,
                        response_to: request.request_id,
                        payload: serde_json::Value::Null,
                        error: Some(RpcErrorWireV3 {
                            code: 429,
                            message: Some("server overloaded".into()),
                        }),
                    },
                    limit,
                )
                .await?;
                continue;
            };
            let handler = session.config.rpc_handler.clone();
            let stream = stream.clone();
            let write_lock = write_lock.clone();
            let permits = permits.clone();
            workers.spawn(async move {
                let _bytes = bytes;
                let _permit = permits.acquire_owned().await.map_err(|_| closed())?;
                let (payload, error) = match handler {
                    Some(handler) => {
                        match std::panic::AssertUnwindSafe(
                            handler.call(request.type_id, request.payload),
                        )
                        .catch_unwind()
                        .await
                        {
                            Ok(Ok(payload)) => (payload, None),
                            Ok(Err(error)) => (
                                serde_json::Value::Null,
                                Some(rpc_handler_error_to_wire_v3(error)),
                            ),
                            Err(_) => (
                                serde_json::Value::Null,
                                Some(RpcErrorWireV3 {
                                    code: 500,
                                    message: Some("internal error".into()),
                                }),
                            ),
                        }
                    }
                    None => (
                        serde_json::Value::Null,
                        Some(RpcErrorWireV3 {
                            code: 404,
                            message: Some("handler not found".into()),
                        }),
                    ),
                };
                let _write = write_lock.lock().await;
                write_rpc_frame_v3(
                    stream.as_ref(),
                    &RpcEnvelopeWireV3 {
                        type_id: request.type_id,
                        request_id: 0,
                        response_to: request.request_id,
                        payload,
                        error,
                    },
                    limit,
                )
                .await
            });
        }
    }
    .await;
    workers.abort_all();
    while workers.join_next().await.is_some() {}
    result
}

async fn write_rpc_frame_v3(
    stream: &dyn ByteStream,
    envelope: &RpcEnvelopeWireV3,
    limit: RpcFrameLimit,
) -> io::Result<()> {
    validate_rpc_envelope_v3(envelope)?;
    let mut writer = RpcFrameWriter {
        bytes: vec![0; 4],
        limit: limit.0 + 4,
    };
    if let Err(error) = serde_json::to_writer(&mut writer, envelope) {
        if envelope.response_to == 0 || error.io_error_kind() != Some(io::ErrorKind::FileTooLarge) {
            return Err(error.into());
        }
        writer.bytes.truncate(4);
        let refusal = RpcEnvelopeWireV3 {
            type_id: envelope.type_id,
            request_id: 0,
            response_to: envelope.response_to,
            payload: serde_json::Value::Null,
            error: Some(RpcErrorWireV3 {
                code: 413,
                message: Some("encoded RPC response exceeds write limit".into()),
            }),
        };
        serde_json::to_writer(&mut writer, &refusal)?;
    }
    let mut raw = writer.bytes;
    let length = raw.len() - 4;
    raw[..4].copy_from_slice(&(length as u32).to_be_bytes());
    let mut remaining = Bytes::from(raw);
    while !remaining.is_empty() {
        let written = stream.write(remaining.clone()).await?;
        if written == 0 || written > remaining.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "RPC stream accepted no bytes",
            ));
        }
        remaining = remaining.slice(written..);
    }
    Ok(())
}

async fn read_rpc_frame_v3(
    stream: &dyn ByteStream,
    buffer: &Mutex<VecDeque<u8>>,
    limit: RpcFrameLimit,
) -> io::Result<RpcEnvelopeWireV3> {
    Ok(read_sized_rpc_frame_v3(stream, buffer, limit).await?.0)
}

async fn read_sized_rpc_frame_v3(
    stream: &dyn ByteStream,
    buffer: &Mutex<VecDeque<u8>>,
    limit: RpcFrameLimit,
) -> io::Result<(RpcEnvelopeWireV3, u32)> {
    fill_rpc_bytes_v3(stream, buffer, 4).await?;
    let length = {
        let mut buffer = buffer.lock().await;
        let header = [
            buffer.pop_front().unwrap(),
            buffer.pop_front().unwrap(),
            buffer.pop_front().unwrap(),
            buffer.pop_front().unwrap(),
        ];
        u32::from_be_bytes(header) as usize
    };
    if length > limit.0 {
        return Err(invalid("RPC JSON frame too large"));
    }
    fill_rpc_bytes_v3(stream, buffer, length).await?;
    let mut buffer = buffer.lock().await;
    let envelope: RpcEnvelopeWireV3 =
        serde_json::from_slice(&buffer.make_contiguous()[..length]).map_err(proto)?;
    buffer.drain(..length);
    if buffer.capacity() > 64 * 1024 {
        buffer.shrink_to_fit();
    }
    validate_rpc_envelope_v3(&envelope)?;
    Ok((envelope, length as u32))
}

struct RpcFrameWriter {
    bytes: Vec<u8>,
    limit: usize,
}

impl io::Write for RpcFrameWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit - self.bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "RPC JSON frame too large",
            ));
        }
        self.bytes
            .try_reserve(data.len())
            .map_err(|_| resource_exhausted("RPC frame allocation failed"))?;
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn validate_rpc_envelope_v3(envelope: &RpcEnvelopeWireV3) -> io::Result<()> {
    if envelope.type_id == 0 {
        return Err(invalid("RPC type ID must be nonzero"));
    }
    if envelope.request_id > MAX_PORTABLE_RPC_ID || envelope.response_to > MAX_PORTABLE_RPC_ID {
        return Err(invalid("RPC request ID exceeds portable range"));
    }
    if envelope.request_id != 0 && envelope.response_to != 0 {
        return Err(invalid(
            "RPC request and response IDs are mutually exclusive",
        ));
    }
    if envelope.error.is_some() && envelope.response_to == 0 {
        return Err(invalid("RPC error is only valid on a response"));
    }
    if let Some(error) = &envelope.error {
        RpcError::from_wire(error.code, error.message.clone())
            .map_err(|_| invalid("invalid RPC application error"))?;
    }
    Ok(())
}

async fn fill_rpc_bytes_v3(
    stream: &dyn ByteStream,
    buffer: &Mutex<VecDeque<u8>>,
    needed: usize,
) -> io::Result<()> {
    while buffer.lock().await.len() < needed {
        let chunk = stream
            .read()
            .await?
            .ok_or_else(|| invalid("RPC stream truncated"))?;
        let mut buffer = buffer.lock().await;
        buffer
            .try_reserve(chunk.len())
            .map_err(|_| resource_exhausted("RPC frame allocation failed"))?;
        buffer.extend(chunk);
    }
    Ok(())
}

fn next_stream_send_sequence_v3(sequence: &AtomicU64) -> io::Result<u64> {
    sequence
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            value.checked_add(1)
        })
        .map_err(|_| invalid("logical stream send sequence exhausted"))
}

#[derive(Default)]
struct StreamMaterialSlot {
    cached: StdMutex<Option<(u32, Arc<RecordMaterialV3>)>>,
    retired: AtomicBool,
}

impl StreamMaterialSlot {
    fn clear(&self) {
        self.cached
            .lock()
            .expect("stream material lock poisoned")
            .take();
    }

    fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        self.clear();
    }
}

async fn stream_material_v3(
    session: &EncryptedSessionV3,
    id: u64,
    epoch: u32,
    direction: DirectionV3,
    slot: Option<&StreamMaterialSlot>,
) -> io::Result<Arc<RecordMaterialV3>> {
    if let Some(cached) = slot.and_then(|slot| {
        slot.cached
            .lock()
            .expect("stream material lock poisoned")
            .as_ref()
            .filter(|(cached_epoch, _)| *cached_epoch == epoch)
            .map(|(_, material)| material.clone())
    }) {
        return Ok(cached);
    }
    let root = {
        let state = session.state.lock().await;
        let roots = if direction == session.send_direction {
            &state.send_roots
        } else {
            &state.recv_roots
        };
        zeroize::Zeroizing::new(
            *roots
                .get(&epoch)
                .ok_or_else(|| invalid("missing stream roots"))?
                .stream_root(),
        )
    };
    let material = Arc::new(
        derive_stream_material_v3(session.profile(), &root, &session.h3, id, direction, epoch)
            .map_err(proto)?,
    );
    if let Some(slot) = slot {
        let mut cached = slot.cached.lock().expect("stream material lock poisoned");
        if !slot.retired.load(Ordering::Acquire) {
            *cached = Some((epoch, material.clone()));
        }
    }
    Ok(material)
}

async fn write_stream_record_v3(
    session: &EncryptedSessionV3,
    carrier: &Arc<dyn CarrierStreamV3>,
    id: u64,
    (epoch, sequence): (u32, u64),
    slot: Option<&StreamMaterialSlot>,
    kind: InnerRecordTypeV3,
    payload: &[u8],
) -> io::Result<()> {
    let inner = encode_inner_record_v3(kind, payload).map_err(proto)?;
    let material = stream_material_v3(session, id, epoch, session.send_direction, slot).await?;
    let header = RecordHeaderV3::new(
        epoch,
        sequence,
        (INNER_HEADER_V3_SIZE + payload.len() + AEAD_TAG_V3_SIZE) as u32,
    );
    let ciphertext = seal_record_v3(
        session.profile(),
        session.config.suite,
        material.record_key(),
        material.nonce_prefix(),
        &session.h3,
        id,
        session.send_direction,
        &header,
        &inner,
    )
    .map_err(proto)?;
    let raw_header = header.encode(session.profile()).map_err(proto)?;
    let mut wire = Vec::with_capacity(raw_header.len() + ciphertext.len());
    wire.extend_from_slice(&raw_header);
    wire.extend_from_slice(&ciphertext);
    write_all_v3(carrier, &wire).await?;
    touch_activity_v3(session);
    Ok(())
}

async fn read_stream_record_v3(
    session: &EncryptedSessionV3,
    carrier: &Arc<dyn CarrierStreamV3>,
    id: u64,
) -> io::Result<(InnerRecordTypeV3, Vec<u8>, u32, u64)> {
    read_stream_record_progress_v3(session, carrier, id, &mut false, None).await
}

async fn read_stream_record_progress_v3(
    session: &EncryptedSessionV3,
    carrier: &Arc<dyn CarrierStreamV3>,
    id: u64,
    started: &mut bool,
    current: Option<(u32, &StreamMaterialSlot)>,
) -> io::Result<(InnerRecordTypeV3, Vec<u8>, u32, u64)> {
    let mut raw = [0; RECORD_HEADER_V3_SIZE];
    read_exact_progress_v3(carrier, &mut raw, started).await?;
    let header = RecordHeaderV3::decode(session.profile(), &raw).map_err(proto)?;
    let mut ciphertext = vec![0; header.ciphertext_length() as usize];
    read_exact_v3(carrier, &mut ciphertext).await?;
    let slot = current.and_then(|(epoch, slot)| (epoch == header.epoch()).then_some(slot));
    let material =
        stream_material_v3(session, id, header.epoch(), session.recv_direction, slot).await?;
    let plaintext = open_record_v3(
        session.profile(),
        session.config.suite,
        material.record_key(),
        material.nonce_prefix(),
        &session.h3,
        id,
        session.recv_direction,
        &header,
        &ciphertext,
    )
    .map_err(proto)?;
    let (kind, payload) = decode_inner_record_v3(&plaintext).map_err(proto)?;
    touch_activity_v3(session);
    Ok((kind, payload.to_vec(), header.epoch(), header.sequence()))
}

/// Creates a deterministic in-process carrier pair for protocol tests.
#[cfg(test)]
pub fn memory_carrier_pair_v3() -> (Arc<dyn CarrierSessionV3>, Arc<dyn CarrierSessionV3>) {
    memory_carrier_pair_v3_with_capacity(6)
}

/// Creates a deterministic carrier pair with an explicit physical capacity.
#[cfg(test)]
pub fn memory_carrier_pair_v3_with_capacity(
    inbound_bidirectional_stream_capacity: u32,
) -> (Arc<dyn CarrierSessionV3>, Arc<dyn CarrierSessionV3>) {
    memory_carrier_pair_v3_with_capacities(inbound_bidirectional_stream_capacity, 256 * 1024)
}

/// Creates a deterministic carrier pair with explicit stream and byte capacities.
#[cfg(test)]
pub fn memory_carrier_pair_v3_with_capacities(
    inbound_bidirectional_stream_capacity: u32,
    stream_byte_capacity: usize,
) -> (Arc<dyn CarrierSessionV3>, Arc<dyn CarrierSessionV3>) {
    let (client_tx, client_rx) = mpsc::channel(64);
    let (server_tx, server_rx) = mpsc::channel(64);
    let client_end = Arc::new(MemoryCarrierEndV3::default());
    let server_end = Arc::new(MemoryCarrierEndV3::default());
    (
        Arc::new(MemoryCarrierSessionV3 {
            outgoing: server_tx,
            incoming: Mutex::new(client_rx),
            end: client_end.clone(),
            peer_end: server_end.clone(),
            inbound_bidirectional_stream_capacity,
            stream_byte_capacity,
        }),
        Arc::new(MemoryCarrierSessionV3 {
            outgoing: client_tx,
            incoming: Mutex::new(server_rx),
            end: server_end,
            peer_end: client_end,
            inbound_bidirectional_stream_capacity,
            stream_byte_capacity,
        }),
    )
}

#[cfg(test)]
#[derive(Default)]
struct MemoryCarrierEndV3 {
    canceled: CancellationToken,
    normal_release: OnceLock<bool>,
}

#[cfg(test)]
impl MemoryCarrierEndV3 {
    fn finish(&self, normal: bool) {
        self.normal_release.get_or_init(|| normal);
        self.canceled.cancel();
    }
}

#[cfg(test)]
struct MemoryCarrierSessionV3 {
    outgoing: mpsc::Sender<Arc<dyn CarrierStreamV3>>,
    incoming: Mutex<mpsc::Receiver<Arc<dyn CarrierStreamV3>>>,
    end: Arc<MemoryCarrierEndV3>,
    peer_end: Arc<MemoryCarrierEndV3>,
    inbound_bidirectional_stream_capacity: u32,
    stream_byte_capacity: usize,
}

#[cfg(test)]
impl std::fmt::Debug for MemoryCarrierSessionV3 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MemoryCarrierSessionV3(..)")
    }
}

#[cfg(test)]
#[async_trait]
impl CarrierSessionV3 for MemoryCarrierSessionV3 {
    fn kind(&self) -> CarrierKind {
        CarrierKind::RawQuic
    }
    fn inbound_bidirectional_stream_capacity(&self) -> u32 {
        self.inbound_bidirectional_stream_capacity
    }
    async fn open_stream(&self) -> io::Result<Arc<dyn CarrierStreamV3>> {
        if self.end.canceled.is_cancelled() {
            return Err(closed());
        }
        let (local, peer) = MemoryCarrierStreamV3::pair(
            self.stream_byte_capacity,
            self.end.canceled.child_token(),
            self.peer_end.canceled.child_token(),
        );
        self.outgoing
            .send(Arc::new(peer))
            .await
            .map_err(|_| closed())?;
        Ok(Arc::new(local))
    }
    async fn accept_stream(&self) -> io::Result<Arc<dyn CarrierStreamV3>> {
        let mut incoming = self.incoming.lock().await;
        tokio::select! {
            _ = self.end.canceled.cancelled() => Err(closed()),
            value = incoming.recv() => value.ok_or_else(closed),
        }
    }
    async fn close(&self) -> io::Result<()> {
        self.end.finish(false);
        Ok(())
    }
    fn abort(&self) {
        self.end.finish(false);
        self.peer_end.finish(false);
    }
    async fn close_tunnel(&self, normal: bool) -> io::Result<()> {
        self.end.finish(normal);
        Ok(())
    }
    async fn wait_tunnel_release(&self) -> io::Result<()> {
        self.peer_end.canceled.cancelled().await;
        if self.peer_end.normal_release.get() == Some(&true) {
            Ok(())
        } else {
            Err(io::ErrorKind::ConnectionReset.into())
        }
    }
    async fn wait_termination(&self) {
        tokio::select! {
            _ = self.end.canceled.cancelled() => {},
            _ = self.peer_end.canceled.cancelled() => {},
        }
    }
}

#[cfg(test)]
struct MemoryCarrierStreamV3 {
    read: Mutex<ReadHalf<tokio::io::DuplexStream>>,
    write: Mutex<WriteHalf<tokio::io::DuplexStream>>,
    canceled: CancellationToken,
    peer_canceled: CancellationToken,
    read_stopped: CancellationToken,
    finished: AtomicBool,
}

#[cfg(test)]
impl MemoryCarrierStreamV3 {
    fn pair(capacity: usize, local: CancellationToken, peer: CancellationToken) -> (Self, Self) {
        let (left, right) = tokio::io::duplex(capacity);
        (
            Self::new(left, local.clone(), peer.clone()),
            Self::new(right, peer, local),
        )
    }

    fn new(
        stream: tokio::io::DuplexStream,
        canceled: CancellationToken,
        peer_canceled: CancellationToken,
    ) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            read: Mutex::new(read),
            write: Mutex::new(write),
            canceled,
            peer_canceled,
            read_stopped: CancellationToken::new(),
            finished: AtomicBool::new(false),
        }
    }
}

#[cfg(test)]
impl std::fmt::Debug for MemoryCarrierStreamV3 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MemoryCarrierStreamV3(..)")
    }
}

#[cfg(test)]
#[async_trait]
impl CarrierStreamV3 for MemoryCarrierStreamV3 {
    async fn read(&self, payload: &mut [u8]) -> io::Result<usize> {
        let mut read = self.read.lock().await;
        tokio::select! {
            _ = self.canceled.cancelled() => Err(closed()),
            _ = self.read_stopped.cancelled() => Err(closed()),
            value = read.read(payload) => value,
        }
    }
    async fn write(&self, payload: &[u8]) -> io::Result<usize> {
        if self.finished.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "memory carrier FIN",
            ));
        }
        let mut write = self.write.lock().await;
        tokio::select! {
            _ = self.canceled.cancelled() => Err(closed()),
            value = write.write(payload) => value,
        }
    }
    async fn close_write(&self) -> io::Result<()> {
        if !self.finished.swap(true, Ordering::AcqRel) {
            self.write.lock().await.shutdown().await?;
        }
        Ok(())
    }
    async fn stop_sending(&self) -> io::Result<()> {
        self.read_stopped.cancel();
        Ok(())
    }
    async fn reset(&self) -> io::Result<()> {
        self.canceled.cancel();
        self.peer_canceled.cancel();
        Ok(())
    }
    async fn close(&self) -> io::Result<()> {
        self.close_write().await
    }
}

async fn read_exact_v3(stream: &Arc<dyn CarrierStreamV3>, payload: &mut [u8]) -> io::Result<()> {
    read_exact_progress_v3(stream, payload, &mut false).await
}

async fn read_exact_progress_v3(
    stream: &Arc<dyn CarrierStreamV3>,
    mut payload: &mut [u8],
    started: &mut bool,
) -> io::Result<()> {
    while !payload.is_empty() {
        let read = stream.read(payload).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "carrier stream truncated",
            ));
        }
        *started = true;
        payload = &mut payload[read..];
    }
    Ok(())
}

async fn write_all_v3(stream: &Arc<dyn CarrierStreamV3>, mut payload: &[u8]) -> io::Result<()> {
    while !payload.is_empty() {
        let written = stream.write(payload).await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "carrier accepted no bytes",
            ));
        }
        payload = &payload[written..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[test]
    fn inbound_rpc_byte_budget_bounds_large_frames_and_recovers_capacity() {
        for frame in [16u32 << 20, 256u32 << 20] {
            let budget = rpc_inbound_byte_budget(
                RpcFrameLimit::new(frame as usize).unwrap(),
                MAX_QUEUED_RPC_REQUESTS,
            );
            let count = budget.available_permits() / frame as usize;
            assert_eq!(count, if frame == 16 << 20 { 8 } else { 1 });
            let permits: Vec<_> = (0..count)
                .map(|_| budget.clone().try_acquire_many_owned(frame).unwrap())
                .collect();
            assert!(budget.clone().try_acquire_owned().is_err());
            drop(permits);
            assert!(budget.try_acquire_many_owned(frame).is_ok());
        }
    }

    #[test]
    fn notification_resources_are_destroyed_outside_the_registry_lock() {
        struct Resource {
            registry: Weak<NotificationRegistryV3>,
            observations: Arc<StdMutex<Vec<bool>>>,
        }

        impl Drop for Resource {
            fn drop(&mut self) {
                let registry = self.registry.upgrade().unwrap();
                let unlocked = registry.handlers.try_lock().is_ok();
                self.observations.lock().unwrap().push(unlocked);
            }
        }

        let registry = Arc::new(NotificationRegistryV3::default());
        let observations = Arc::new(StdMutex::new(Vec::new()));
        let register = || {
            let resource = Resource {
                registry: Arc::downgrade(&registry),
                observations: observations.clone(),
            };
            registry
                .subscribe(
                    17,
                    Arc::new(move |_| {
                        let _ = &resource;
                    }),
                )
                .unwrap()
        };
        let canceled = register();
        let dropped = register();
        let closed = register();
        canceled.cancel();
        canceled.cancel();
        drop(dropped);
        registry.clear();
        closed.cancel();
        registry.clear();
        assert_eq!(*observations.lock().unwrap(), [true, true, true]);
    }

    const STREAM_FAULT_NONE: u8 = 0;
    const STREAM_FAULT_CORRUPT_WRITE: u8 = 1;
    const STREAM_FAULT_TRAILING_BYTE: u8 = 2;
    const STREAM_FAULT_DELAY_NATIVE_FIN: u8 = 3;
    const STREAM_FAULT_CORRUPT_READ: u8 = 4;
    const STREAM_FAULT_CORRUPT_READ_PAYLOAD: u8 = 5;
    const STREAM_FAULT_TRUNCATE_OPEN: u8 = 6;
    const STREAM_FAULT_FAIL_WRITE: u8 = 7;
    const STREAM_FAULT_BLOCK_WRITE: u8 = 8;
    const STREAM_FAULT_RESET_BEFORE_FIN: u8 = 9;

    struct ObservedCarrierSessionV3 {
        inner: Arc<dyn CarrierSessionV3>,
        streams: Arc<StdMutex<Vec<Arc<ObservedCarrierStreamV3>>>>,
        resets: Arc<AtomicUsize>,
        next_fault: AtomicU8,
    }

    impl std::fmt::Debug for ObservedCarrierSessionV3 {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("ObservedCarrierSessionV3(..)")
        }
    }

    impl ObservedCarrierSessionV3 {
        fn wrap(&self, inner: Arc<dyn CarrierStreamV3>) -> Arc<dyn CarrierStreamV3> {
            let mut streams = self.streams.lock().unwrap();
            let fault = if streams.is_empty() {
                STREAM_FAULT_NONE
            } else {
                self.next_fault.swap(STREAM_FAULT_NONE, Ordering::AcqRel)
            };
            let stream = Arc::new(ObservedCarrierStreamV3 {
                inner,
                fault: AtomicU8::new(fault),
                write_calls: AtomicUsize::new(0),
                resets: self.resets.clone(),
                close_entered: Semaphore::new(0),
                close_release: Semaphore::new(0),
            });
            streams.push(stream.clone());
            stream
        }
    }

    #[async_trait]
    impl CarrierSessionV3 for ObservedCarrierSessionV3 {
        fn kind(&self) -> CarrierKind {
            self.inner.kind()
        }

        fn set_multiplexer_client(&self, client: bool) -> io::Result<()> {
            self.inner.set_multiplexer_client(client)
        }

        fn inbound_bidirectional_stream_capacity(&self) -> u32 {
            self.inner.inbound_bidirectional_stream_capacity()
        }

        async fn open_stream(&self) -> io::Result<Arc<dyn CarrierStreamV3>> {
            Ok(self.wrap(self.inner.open_stream().await?))
        }

        async fn accept_stream(&self) -> io::Result<Arc<dyn CarrierStreamV3>> {
            Ok(self.wrap(self.inner.accept_stream().await?))
        }

        async fn close(&self) -> io::Result<()> {
            self.inner.close().await
        }

        fn abort(&self) {
            self.inner.abort();
        }
    }

    struct ObservedCarrierStreamV3 {
        inner: Arc<dyn CarrierStreamV3>,
        fault: AtomicU8,
        write_calls: AtomicUsize,
        resets: Arc<AtomicUsize>,
        close_entered: Semaphore,
        close_release: Semaphore,
    }

    impl std::fmt::Debug for ObservedCarrierStreamV3 {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("ObservedCarrierStreamV3(..)")
        }
    }

    impl ObservedCarrierStreamV3 {
        async fn before_native_fin(&self) -> io::Result<()> {
            match self
                .fault
                .compare_exchange(
                    STREAM_FAULT_TRAILING_BYTE,
                    STREAM_FAULT_NONE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .unwrap_or_else(|fault| fault)
            {
                STREAM_FAULT_TRAILING_BYTE => {
                    write_all_v3(&self.inner, &[0xa5]).await?;
                }
                STREAM_FAULT_DELAY_NATIVE_FIN => {
                    self.close_entered.add_permits(1);
                    self.close_release.acquire().await.unwrap().forget();
                    self.fault.store(STREAM_FAULT_NONE, Ordering::Release);
                }
                STREAM_FAULT_RESET_BEFORE_FIN => {
                    self.inner.reset().await?;
                    return Err(io::ErrorKind::ConnectionReset.into());
                }
                _ => {}
            }
            Ok(())
        }

        async fn truncate(&self) -> io::Result<()> {
            self.inner.close_write().await
        }
    }

    #[async_trait]
    impl CarrierStreamV3 for ObservedCarrierStreamV3 {
        async fn read(&self, payload: &mut [u8]) -> io::Result<usize> {
            let read = self.inner.read(payload).await?;
            if read != 0 {
                match self
                    .fault
                    .compare_exchange(
                        STREAM_FAULT_CORRUPT_READ,
                        STREAM_FAULT_CORRUPT_READ_PAYLOAD,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .unwrap_or_else(|fault| fault)
                {
                    STREAM_FAULT_CORRUPT_READ => {}
                    STREAM_FAULT_CORRUPT_READ_PAYLOAD => {
                        payload[read - 1] ^= 0x80;
                        self.fault.store(STREAM_FAULT_NONE, Ordering::Release);
                    }
                    _ => {}
                }
            }
            Ok(read)
        }

        async fn write(&self, payload: &[u8]) -> io::Result<usize> {
            let write_call = self.write_calls.fetch_add(1, Ordering::AcqRel);
            if self
                .fault
                .compare_exchange(
                    STREAM_FAULT_FAIL_WRITE,
                    STREAM_FAULT_NONE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected control write failure",
                ));
            }
            if self
                .fault
                .compare_exchange(
                    STREAM_FAULT_BLOCK_WRITE,
                    STREAM_FAULT_NONE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                self.close_entered.add_permits(1);
                self.close_release.acquire().await.unwrap().forget();
            }
            if write_call > 0
                && payload.len() > SETUP_PREFACE_V3_SIZE
                && self
                    .fault
                    .compare_exchange(
                        STREAM_FAULT_TRUNCATE_OPEN,
                        STREAM_FAULT_NONE,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
            {
                self.inner.write(&payload[..1]).await?;
                self.inner.close_write().await?;
                return Ok(payload.len());
            }
            if self
                .fault
                .compare_exchange(
                    STREAM_FAULT_CORRUPT_WRITE,
                    STREAM_FAULT_NONE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                let mut corrupted = payload.to_vec();
                if let Some(last) = corrupted.last_mut() {
                    *last ^= 0x80;
                }
                return self.inner.write(&corrupted).await;
            }
            self.inner.write(payload).await
        }

        async fn close_write(&self) -> io::Result<()> {
            self.before_native_fin().await?;
            self.inner.close_write().await
        }

        async fn close_write_delivered(&self) -> io::Result<()> {
            self.before_native_fin().await?;
            self.inner.close_write_delivered().await
        }

        async fn stop_sending(&self) -> io::Result<()> {
            self.inner.stop_sending().await
        }

        async fn reset(&self) -> io::Result<()> {
            let result = self.inner.reset().await;
            self.resets.fetch_add(1, Ordering::SeqCst);
            result
        }

        async fn close(&self) -> io::Result<()> {
            self.inner.close().await
        }
    }

    fn stream_lifecycle_config(role: SessionRole) -> SessionConfigV3 {
        SessionConfigV3 {
            role,
            path: PathKind::Direct,
            channel_id: "rust-stream-lifecycle".into(),
            session_contract_hash: [0x24; 32],
            suite: CipherSuiteV3::ChaCha20Poly1305,
            authentication: [0x42; 32].into(),
            max_inbound_streams: 1,
            idle_timeout: Duration::ZERO,
            local_admission_binding: match role {
                SessionRole::Client => [1; 32],
                SessionRole::Server => [2; 32],
            },
            peer_admission_binding: Some(match role {
                SessionRole::Client => [2; 32],
                SessionRole::Server => [1; 32],
            }),
            local_endpoint_instance_id: None,
            expected_peer_endpoint_instance_id: None,
            rpc_handler: None,
            deadlines: SessionDeadlinesV3::default(),
        }
    }

    #[test]
    fn endpoint_transcript_through_first_record() {
        use crate::tunnel_auth::AuthMode;
        let vectors: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../testdata/tunnel_auth_v1/transcript.json"
        ))
        .unwrap();
        let keys: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../testdata/tunnel_auth_v1/hpke.json")).unwrap();
        let profile = WireProfile::EndpointAuth;
        assert_eq!(vectors.len(), 6);
        for vector in &vectors {
            let key = keys
                .iter()
                .find(|key| key["mode"] == vector["mode"])
                .unwrap();
            let local =
                crate::EndpointIdentity::import_private(&vector_hex(key, "recipient_private"))
                    .unwrap();
            let (mode, peer) = match key["mode"].as_str().unwrap() {
                "responder" => (AuthMode::Responder, None),
                "mutual" => (
                    AuthMode::Mutual,
                    Some(
                        crate::EndpointIdentity::import_private(&vector_hex(key, "sender_private"))
                            .unwrap()
                            .public_key(),
                    ),
                ),
                _ => panic!("invalid vector"),
            };
            let init_raw = vector_hex(vector, "init_hex");
            let server_raw = vector_hex(vector, "server_hex");
            let client_raw = vector_hex(vector, "client_hex");
            let init: ClientInitWire = canonical_handshake_v3(&init_raw[12..]).unwrap();
            let server: ServerFinishedWire = canonical_handshake_v3(&server_raw[12..]).unwrap();
            let client: ClientFinishedWire = canonical_handshake_v3(&client_raw[12..]).unwrap();
            assert_eq!(handshake_frame(profile, 1, &init).unwrap(), init_raw);
            assert_eq!(handshake_frame(profile, 2, &server).unwrap(), server_raw);
            assert_eq!(handshake_frame(profile, 3, &client).unwrap(), client_raw);
            let binding = Binding {
                mode,
                suite: init.suite,
                channel: &init.channel_id,
                group: "group",
                audience: "relay",
                client: &init.client_endpoint_instance_id,
                server: &server.server_endpoint_instance_id,
                contract: decode_fixed_32(&init.session_contract_hash_b64u).unwrap(),
            };
            assert_eq!(binding.info().unwrap(), vector_hex(vector, "info_hex"));
            let enc = decode_fixed_32(init.hpke_enc_b64u.as_ref().unwrap()).unwrap();
            let secret = binding.respond(&enc, &local, peer.as_ref()).unwrap();
            assert_eq!(secret.as_slice(), vector_hex(vector, "secret_hex"));
            let prk = hkdf_extract_v3(secret.as_slice(), &vector_hex(vector, "shared_hex"));
            let h0 = hash_parts(&[
                profile.handshake_domain(),
                &control_preface(profile),
                &length_prefix(&init_raw),
            ]);
            let server_core = handshake_frame(profile, 2, &ServerCoreWire::from(&server)).unwrap();
            let h1 = hash_parts(&[&h0, &length_prefix(&server_core)]);
            let client_core = handshake_frame(
                profile,
                3,
                &ClientCoreWire {
                    handshake_id: client.handshake_id,
                },
            )
            .unwrap();
            let h2 = hash_parts(&[
                &h1,
                &length_prefix(&server_raw),
                &length_prefix(&client_core),
            ]);
            let h3 = hash_parts(&[&h2, &length_prefix(&client_raw)]);
            for (actual, field) in [
                (h0, "h0_hex"),
                (h1, "h1_hex"),
                (h2, "h2_hex"),
                (h3, "h3_hex"),
            ] {
                assert_eq!(actual.as_slice(), vector_hex(vector, field));
            }
            assert_eq!(
                b64(&confirm_v3(&prk, profile.server_finished(), &h1).unwrap()),
                server.server_confirm_b64u
            );
            assert_eq!(
                b64(&confirm_v3(&prk, profile.client_finished(), &h2).unwrap()),
                client.client_confirm_b64u
            );
            let session = hkdf_extract_v3(&h3, &prk);
            assert_eq!(session.as_slice(), vector_hex(vector, "session_prk_hex"));
            let direction = DirectionV3::ClientToServer;
            let roots = derive_epoch_zero_v3(profile, &session, direction).unwrap();
            let material =
                derive_control_material_v3(profile, roots.control_root(), &h3, direction, 0)
                    .unwrap();
            let inner = encode_inner_record_v3(InnerRecordTypeV3::SessionReady, &[]).unwrap();
            let header = RecordHeaderV3::new(0, 0, (inner.len() + AEAD_TAG_V3_SIZE) as u32);
            let suite = match init.suite {
                1 => CipherSuiteV3::ChaCha20Poly1305,
                2 => CipherSuiteV3::Aes256Gcm,
                3 => CipherSuiteV3::XWing,
                _ => panic!("invalid suite"),
            };
            let ciphertext = seal_record_v3(
                profile,
                suite,
                material.record_key(),
                material.nonce_prefix(),
                &h3,
                0,
                direction,
                &header,
                &inner,
            )
            .unwrap();
            let mut record = header.encode(profile).unwrap().to_vec();
            record.extend_from_slice(&ciphertext);
            assert_eq!(record, vector_hex(vector, "first_record_hex"));
        }
    }

    #[tokio::test]
    async fn endpoint_handshake_uses_application_identities() {
        for mutual in [false, true] {
            for suite in [
                CipherSuiteV3::ChaCha20Poly1305,
                CipherSuiteV3::Aes256Gcm,
                CipherSuiteV3::XWing,
            ] {
                let client_key = crate::EndpointIdentity::generate();
                let server_key = crate::EndpointIdentity::generate();
                let client_public = client_key.public_key();
                let client_auth = if mutual {
                    TunnelAuth::mutual_initiator(client_key, server_key.public_key()).unwrap()
                } else {
                    TunnelAuth::initiator(server_key.public_key())
                };
                let server_auth = if mutual {
                    TunnelAuth::mutual_responder(server_key, client_public).unwrap()
                } else {
                    TunnelAuth::responder(server_key)
                };
                let config = |auth: TunnelAuth, local: &str, peer: &str| SessionConfigV3 {
                    suite,
                    path: PathKind::Tunnel,
                    local_endpoint_instance_id: Some(local.into()),
                    expected_peer_endpoint_instance_id: Some(peer.into()),
                    authentication: SessionAuthentication::Endpoint {
                        auth: auth.clone(),
                        group: "group".into(),
                        audience: "relay".into(),
                    },
                    peer_admission_binding: None,
                    ..stream_lifecycle_config(auth.role())
                };
                let first = config(client_auth, "left", "right");
                let second = config(server_auth, "right", "left");
                let (left, right) = memory_carrier_pair_v3_with_capacity(3);
                let (left, right) =
                    tokio::try_join!(left.open_stream(), right.accept_stream()).unwrap();
                let (sent, received) = tokio::try_join!(
                    client_handshake_v3(&left, &first, 0),
                    server_handshake_v3(&right, &second, 0, true)
                )
                .unwrap();
                assert_eq!(sent.h3, received.h3);
                assert_eq!(sent.session_prk, received.session_prk);
                let (left, right) = memory_carrier_pair_v3_with_capacity(3);
                let (client, server) = tokio::try_join!(
                    establish_session_with_limit(
                        left,
                        first,
                        RpcFrameLimit::default(),
                        DEFAULT_RPC_CONCURRENCY,
                        None,
                        true
                    ),
                    establish_session_with_limit(
                        right,
                        second,
                        RpcFrameLimit::default(),
                        DEFAULT_RPC_CONCURRENCY,
                        None,
                        true
                    )
                )
                .unwrap();
                let (sending, receiving) = tokio::try_join!(
                    client.open_stream("endpoint", StreamMetadata::empty()),
                    server.accept_stream()
                )
                .unwrap();
                client.rekey().await.unwrap();
                let request = Bytes::from_static(b"request");
                sending.write(request.clone()).await.unwrap();
                assert_eq!(receiving.stream().read().await.unwrap(), Some(request));
                server.rekey().await.unwrap();
                let reply = Bytes::from_static(b"response");
                receiving.stream().write(reply.clone()).await.unwrap();
                assert_eq!(sending.read().await.unwrap(), Some(reply));
                tokio::try_join!(client.close(), server.close()).unwrap();
            }
        }
    }

    #[tokio::test]
    async fn tunnel_server_join_rejects_trailing_bytes_and_reset_after_close_record() {
        for fault in [STREAM_FAULT_TRAILING_BYTE, STREAM_FAULT_RESET_BEFORE_FIN] {
            let config = |role, local: &str, peer: &str| SessionConfigV3 {
                path: PathKind::Tunnel,
                local_endpoint_instance_id: Some(local.into()),
                expected_peer_endpoint_instance_id: Some(peer.into()),
                ..stream_lifecycle_config(role)
            };
            let (left, right) = memory_carrier_pair_v3_with_capacity(3);
            let streams = Arc::new(StdMutex::new(Vec::new()));
            let client_carrier = Arc::new(ObservedCarrierSessionV3 {
                inner: left,
                streams: streams.clone(),
                resets: Arc::new(AtomicUsize::new(0)),
                next_fault: AtomicU8::new(STREAM_FAULT_NONE),
            });
            let (client, server) = tokio::join!(
                establish_session_v3_inner(
                    client_carrier,
                    config(SessionRole::Client, "client", "server")
                ),
                establish_session_v3_inner(right, config(SessionRole::Server, "server", "client"))
            );
            let client = client.unwrap();
            let server = server.unwrap();
            streams.lock().unwrap()[0]
                .fault
                .store(fault, Ordering::Release);
            let (client_close, server_close) = tokio::join!(client.close(), server.close());
            assert!(
                client
                    .received_session_close
                    .get()
                    .is_some_and(Result::is_ok)
            );
            assert!(
                server
                    .received_session_close
                    .get()
                    .is_some_and(Result::is_ok)
            );
            assert!(client_close.is_err());
            let first = server_close.unwrap_err();
            if fault == STREAM_FAULT_TRAILING_BYTE {
                assert_eq!(first, SessionError::OperationFailed);
            }
            assert_eq!(server.close().await, Err(first));
            assert_eq!(server.wait_termination().await.error, first);
        }
    }

    async fn observed_session_pair_v3() -> (
        Arc<dyn Session>,
        Arc<dyn Session>,
        Arc<StdMutex<Vec<Arc<ObservedCarrierStreamV3>>>>,
        Arc<AtomicUsize>,
    ) {
        observed_session_pair_v3_with_fault(STREAM_FAULT_NONE).await
    }

    #[tokio::test]
    async fn rotation_budget_tracks_only_locally_allocated_streams() {
        let (client, server, _, _) = observed_session_pair_v3().await;
        assert_eq!(client.remaining_stream_ids(), Some(MAX_LEDGER_SLOTS));
        let (opened, accepted, ()) = tokio::join!(
            client.open_stream("rotation", StreamMetadata::empty()),
            server.accept_stream(),
            client.wait_for_stream_budget(MAX_LEDGER_SLOTS - 1)
        );
        let stream = opened.unwrap();
        let _inbound = accepted.unwrap();
        assert_eq!(client.remaining_stream_ids(), Some(MAX_LEDGER_SLOTS - 1));
        assert_eq!(server.remaining_stream_ids(), Some(MAX_LEDGER_SLOTS));
        stream.reset().await.unwrap();
        let _ = tokio::join!(client.close(), server.close());
    }

    async fn observed_session_pair_v3_with_fault(
        client_next_fault: u8,
    ) -> (
        Arc<dyn Session>,
        Arc<dyn Session>,
        Arc<StdMutex<Vec<Arc<ObservedCarrierStreamV3>>>>,
        Arc<AtomicUsize>,
    ) {
        let (client_inner, server_inner) = memory_carrier_pair_v3_with_capacity(3);
        let client_streams = Arc::new(StdMutex::new(Vec::new()));
        let server_resets = Arc::new(AtomicUsize::new(0));
        let client_carrier: Arc<dyn CarrierSessionV3> = Arc::new(ObservedCarrierSessionV3 {
            inner: client_inner,
            streams: client_streams.clone(),
            resets: Arc::new(AtomicUsize::new(0)),
            next_fault: AtomicU8::new(client_next_fault),
        });
        let server_carrier: Arc<dyn CarrierSessionV3> = Arc::new(ObservedCarrierSessionV3 {
            inner: server_inner,
            streams: Arc::new(StdMutex::new(Vec::new())),
            resets: server_resets.clone(),
            next_fault: AtomicU8::new(STREAM_FAULT_NONE),
        });
        let (client, server) = tokio::join!(
            establish_session_v3(client_carrier, stream_lifecycle_config(SessionRole::Client)),
            establish_session_v3(server_carrier, stream_lifecycle_config(SessionRole::Server)),
        );
        (
            client.expect("client session"),
            server.expect("server session"),
            client_streams,
            server_resets,
        )
    }

    async fn observed_inner_session_pair_v3(
        client_config: SessionConfigV3,
    ) -> (
        Arc<SelfSession>,
        Arc<SelfSession>,
        Arc<StdMutex<Vec<Arc<ObservedCarrierStreamV3>>>>,
    ) {
        let (client_inner, server_carrier) = memory_carrier_pair_v3_with_capacity(3);
        let client_streams = Arc::new(StdMutex::new(Vec::new()));
        let client_carrier: Arc<dyn CarrierSessionV3> = Arc::new(ObservedCarrierSessionV3 {
            inner: client_inner,
            streams: client_streams.clone(),
            resets: Arc::new(AtomicUsize::new(0)),
            next_fault: AtomicU8::new(STREAM_FAULT_NONE),
        });
        let (client, server) = tokio::join!(
            establish_session_v3_inner(client_carrier, client_config),
            establish_session_v3_inner(
                server_carrier,
                stream_lifecycle_config(SessionRole::Server)
            ),
        );
        (
            client.expect("client session"),
            server.expect("server session"),
            client_streams,
        )
    }

    #[tokio::test]
    async fn probe_deadline_includes_control_write_admission() {
        let (client, server, _) =
            observed_inner_session_pair_v3(stream_lifecycle_config(SessionRole::Client)).await;
        let writer = client.control_write.lock().await;
        let error = tokio::time::timeout(
            Duration::from_secs(1),
            probe_with_timeout_v3(&client, Duration::from_millis(20)),
        )
        .await
        .expect("probe deadline")
        .expect_err("blocked writer");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(client.pings.len(), 0);
        drop(writer);
        client.probe_liveness().await.unwrap();
        client.close().await.unwrap();
        server.close().await.unwrap();
    }

    async fn open_observed_stream_v3(
        client: &Arc<dyn Session>,
        server: &Arc<dyn Session>,
        client_streams: &Arc<StdMutex<Vec<Arc<ObservedCarrierStreamV3>>>>,
    ) -> (
        Box<dyn ByteStream>,
        IncomingStream,
        Arc<ObservedCarrierStreamV3>,
    ) {
        let previous = client_streams.lock().unwrap().len();
        let (outgoing, incoming) = tokio::join!(
            client.open_stream("test", StreamMetadata::empty()),
            server.accept_stream(),
        );
        let carrier = client_streams
            .lock()
            .unwrap()
            .get(previous)
            .expect("logical carrier stream")
            .clone();
        (
            outgoing.expect("outgoing stream"),
            incoming.expect("incoming stream"),
            carrier,
        )
    }

    async fn await_stream_reset_cleanup_v3(
        stream: &dyn ByteStream,
        resets: &AtomicUsize,
        expected: SessionError,
    ) {
        let completed = tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                if resets.load(Ordering::Acquire) == 1 && stream.terminal_error() == Some(expected)
                {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            completed.is_ok(),
            "stream reset cleanup did not complete: resets={} terminal={:?}",
            resets.load(Ordering::Acquire),
            stream.terminal_error()
        );
    }

    async fn await_authenticated_stream_reset_v3(stream: &dyn ByteStream, resets: &AtomicUsize) {
        await_stream_reset_cleanup_v3(stream, resets, SessionError::StreamReset).await;
    }

    #[tokio::test]
    async fn truncated_initial_open_resets_one_carrier_and_keeps_session_live() {
        let (client, server, client_streams, server_resets) =
            observed_session_pair_v3_with_fault(STREAM_FAULT_TRUNCATE_OPEN).await;
        let malformed_client = client.clone();
        let malformed = tokio::spawn(async move {
            malformed_client
                .open_stream("malformed", StreamMetadata::empty())
                .await
        });

        tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                if server_resets.load(Ordering::Acquire) == 1 {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("malformed carrier was not reset");
        malformed.abort();
        let _ = malformed.await;

        let (outgoing, incoming, _) =
            open_observed_stream_v3(&client, &server, &client_streams).await;
        assert_eq!(outgoing.kind(), "test");
        assert_eq!(incoming.stream().kind(), "test");
        let _ = tokio::join!(outgoing.reset(), incoming.stream().reset());
        let _ = tokio::join!(client.close(), server.close());
    }

    #[tokio::test]
    async fn reserved_rpc_metadata_is_rejected_without_consuming_rpc_slot() {
        let (client_carrier, server_carrier) = memory_carrier_pair_v3_with_capacity(3);
        let (client, server) = tokio::join!(
            establish_session_v3_inner(
                client_carrier,
                stream_lifecycle_config(SessionRole::Client),
            ),
            establish_session_v3_inner(
                server_carrier,
                stream_lifecycle_config(SessionRole::Server),
            ),
        );
        let client = client.expect("client session");
        let server = server.expect("server session");

        let mut metadata = JsonObject::new();
        metadata.insert("unexpected".into(), serde_json::Value::Bool(true));
        let rejected = open_stream_with_capacity_v3(&client, RESERVED_RPC_KIND, metadata, false)
            .await
            .expect_err("reserved RPC metadata must be rejected");
        assert_eq!(rejected.kind(), io::ErrorKind::PermissionDenied);
        assert!(!server.inbound_rpc_opened.load(Ordering::Acquire));

        let stream = open_reserved_rpc_stream_v3(&client)
            .await
            .expect("valid reserved RPC stream after metadata rejection");
        assert!(server.inbound_rpc_opened.load(Ordering::Acquire));
        stream.reset().await.expect("reset RPC stream");
        let _ = tokio::join!(client.close(), server.close());
    }

    #[tokio::test]
    async fn stream_read_authentication_failure_preserves_first_error_and_resets_both_peers() {
        let (client, server, client_streams, server_resets) = observed_session_pair_v3().await;
        let (outgoing, incoming, carrier) =
            open_observed_stream_v3(&client, &server, &client_streams).await;
        carrier
            .fault
            .store(STREAM_FAULT_CORRUPT_WRITE, Ordering::Release);

        assert_eq!(outgoing.write(Bytes::from_static(b"payload")).await, Ok(7));
        let error = incoming
            .stream()
            .read()
            .await
            .expect_err("corrupted authenticated record was accepted");
        assert_eq!(error, SessionError::OperationFailed);
        assert_eq!(incoming.stream().terminal_error(), Some(error));
        await_authenticated_stream_reset_v3(outgoing.as_ref(), &server_resets).await;
        assert_eq!(incoming.stream().terminal_error(), Some(error));

        let (replacement_outgoing, replacement_incoming, _) = tokio::time::timeout(
            Duration::from_millis(250),
            open_observed_stream_v3(&client, &server, &client_streams),
        )
        .await
        .expect("stream reset did not release logical stream capacity");
        let _ = tokio::join!(
            replacement_outgoing.reset(),
            replacement_incoming.stream().reset(),
        );
        let _ = tokio::join!(client.close(), server.close());
    }

    #[tokio::test]
    async fn truncated_stream_read_preserves_first_error_and_runs_reset_cleanup() {
        let (client, server, client_streams, server_resets) = observed_session_pair_v3().await;
        let (outgoing, incoming, carrier) =
            open_observed_stream_v3(&client, &server, &client_streams).await;
        carrier.truncate().await.expect("truncate native stream");

        let error = incoming
            .stream()
            .read()
            .await
            .expect_err("truncated carrier stream was accepted");
        assert_eq!(error, SessionError::Closed);
        assert_eq!(incoming.stream().terminal_error(), Some(error));
        await_authenticated_stream_reset_v3(outgoing.as_ref(), &server_resets).await;
        assert_eq!(incoming.stream().terminal_error(), Some(error));
        let _ = tokio::join!(client.close(), server.close());
    }

    #[tokio::test]
    async fn rekey_stream_update_authentication_failure_preserves_error_and_resets_stream() {
        let (client, server, client_streams, server_resets) = observed_session_pair_v3().await;
        let (_outgoing, incoming, carrier) =
            open_observed_stream_v3(&client, &server, &client_streams).await;
        carrier
            .fault
            .store(STREAM_FAULT_CORRUPT_WRITE, Ordering::Release);

        let rekey_client = client.clone();
        let rekey = tokio::spawn(async move { rekey_client.rekey().await });
        await_stream_reset_cleanup_v3(
            incoming.stream(),
            &server_resets,
            SessionError::OperationFailed,
        )
        .await;
        assert_eq!(
            incoming.stream().terminal_error(),
            Some(SessionError::OperationFailed)
        );
        let _ = tokio::join!(client.close(), server.close());
        assert!(
            tokio::time::timeout(Duration::from_millis(250), rekey)
                .await
                .expect("rekey did not stop after stream update failure")
                .expect("rekey task panicked")
                .is_err()
        );
    }

    #[tokio::test]
    async fn rekey_stream_update_ack_authentication_failure_preserves_error_and_resets_stream() {
        let (client, server, client_streams, _server_resets) = observed_session_pair_v3().await;
        let (outgoing, _incoming, carrier) =
            open_observed_stream_v3(&client, &server, &client_streams).await;
        carrier
            .fault
            .store(STREAM_FAULT_CORRUPT_READ, Ordering::Release);

        let rekey_client = client.clone();
        let rekey = tokio::spawn(async move { rekey_client.rekey().await });
        await_stream_reset_cleanup_v3(
            outgoing.as_ref(),
            carrier.resets.as_ref(),
            SessionError::OperationFailed,
        )
        .await;
        assert_eq!(
            outgoing.terminal_error(),
            Some(SessionError::OperationFailed)
        );
        let _ = tokio::join!(client.close(), server.close());
        assert!(
            tokio::time::timeout(Duration::from_millis(250), rekey)
                .await
                .expect("rekey did not stop after stream update ACK failure")
                .expect("rekey task panicked")
                .is_err()
        );
    }

    #[tokio::test]
    async fn encrypted_fin_is_not_published_before_native_eof() {
        let (client, server, client_streams, server_resets) = observed_session_pair_v3().await;
        let (outgoing, incoming, carrier) =
            open_observed_stream_v3(&client, &server, &client_streams).await;
        incoming
            .stream()
            .close_write()
            .await
            .expect("receiver local FIN");
        carrier
            .fault
            .store(STREAM_FAULT_DELAY_NATIVE_FIN, Ordering::Release);
        let close_write = outgoing.close_write();
        tokio::pin!(close_write);
        tokio::select! {
            permit = carrier.close_entered.acquire() => permit.unwrap().forget(),
            result = &mut close_write => panic!("close_write completed before native FIN gate: {result:?}"),
        }

        let read = incoming.stream().read();
        tokio::pin!(read);
        tokio::select! {
            biased;
            result = &mut read => panic!("encrypted FIN was published before native EOF: {result:?}"),
            _ = tokio::task::yield_now() => {}
        }
        assert_eq!(server.internal_test_inbound_available_permits(), 0);

        carrier.close_release.add_permits(1);
        close_write.await.expect("deliver native FIN");
        assert_eq!(read.await.expect("read clean FIN"), None);
        assert_eq!(server.internal_test_inbound_available_permits(), 1);
        assert_eq!(server_resets.load(Ordering::Acquire), 0);
        let _ = tokio::join!(client.close(), server.close());
    }

    #[tokio::test]
    async fn reset_wins_race_with_native_eof_gate_and_never_publishes_clean_fin() {
        let (client, server, client_streams, server_resets) = observed_session_pair_v3().await;
        let (outgoing, incoming, carrier) =
            open_observed_stream_v3(&client, &server, &client_streams).await;
        incoming
            .stream()
            .close_write()
            .await
            .expect("receiver local FIN");
        carrier
            .fault
            .store(STREAM_FAULT_DELAY_NATIVE_FIN, Ordering::Release);

        let close_write = outgoing.close_write();
        tokio::pin!(close_write);
        tokio::select! {
            permit = carrier.close_entered.acquire() => permit.unwrap().forget(),
            result = &mut close_write => panic!("close_write completed before native FIN gate: {result:?}"),
        }
        let read = incoming.stream().read();
        tokio::pin!(read);
        tokio::select! {
            biased;
            result = &mut read => panic!("logical FIN did not wait for native EOF: {result:?}"),
            _ = tokio::task::yield_now() => {}
        }

        incoming
            .stream()
            .reset()
            .await
            .expect("reset receiver during EOF gate");
        assert_eq!(read.await, Err(SessionError::StreamReset));
        assert_eq!(server.internal_test_inbound_available_permits(), 1);
        assert_eq!(server_resets.load(Ordering::Acquire), 1);

        carrier.close_release.add_permits(1);
        assert!(close_write.await.is_err());
        let _ = tokio::join!(client.close(), server.close());
    }

    #[tokio::test]
    async fn encrypted_fin_with_trailing_carrier_bytes_fails_closed() {
        let (client, server, client_streams, server_resets) = observed_session_pair_v3().await;
        let (outgoing, incoming, carrier) =
            open_observed_stream_v3(&client, &server, &client_streams).await;
        carrier
            .fault
            .store(STREAM_FAULT_TRAILING_BYTE, Ordering::Release);

        outgoing.close_write().await.expect("write encrypted FIN");
        let error = incoming
            .stream()
            .read()
            .await
            .expect_err("trailing carrier bytes after encrypted FIN were accepted");
        assert_eq!(error, SessionError::OperationFailed);
        assert_eq!(incoming.stream().terminal_error(), Some(error));
        await_authenticated_stream_reset_v3(outgoing.as_ref(), &server_resets).await;
        assert_eq!(incoming.stream().terminal_error(), Some(error));
        let _ = tokio::join!(client.close(), server.close());
    }

    #[derive(Debug)]
    struct RpcReadTestStream {
        chunks: StdMutex<VecDeque<Bytes>>,
        written: StdMutex<Vec<u8>>,
    }

    impl RpcReadTestStream {
        fn new(payload: Vec<u8>) -> Self {
            let mut frame = Vec::with_capacity(4 + payload.len());
            frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            frame.extend_from_slice(&payload);
            Self {
                chunks: StdMutex::new(VecDeque::from([Bytes::from(frame)])),
                written: StdMutex::default(),
            }
        }
    }

    #[async_trait]
    impl ByteStream for RpcReadTestStream {
        fn internal_test_id(&self) -> u64 {
            0
        }

        fn kind(&self) -> &str {
            RESERVED_RPC_KIND
        }

        fn terminal_error(&self) -> Option<SessionError> {
            None
        }

        async fn read(&self) -> Result<Option<Bytes>, SessionError> {
            Ok(self.chunks.lock().unwrap().pop_front())
        }

        async fn write(&self, payload: Bytes) -> Result<usize, SessionError> {
            self.written.lock().unwrap().extend_from_slice(&payload);
            Ok(payload.len())
        }

        async fn close_write(&self) -> Result<(), SessionError> {
            Ok(())
        }

        async fn reset(&self) -> Result<(), SessionError> {
            Ok(())
        }

        async fn close(&self) -> Result<(), SessionError> {
            Ok(())
        }
    }

    async fn exchange_rpc_error_for_test(payload: Vec<u8>) -> Result<RpcError, SessionError> {
        let stream = RpcReadTestStream::new(payload);
        let request = RpcEnvelopeWireV3 {
            type_id: 1,
            request_id: 1,
            response_to: 0,
            payload: serde_json::Value::Null,
            error: None,
        };
        match exchange_rpc_call_v3(&stream, &Mutex::new(VecDeque::new()), &request, 1).await {
            Err(RpcCallError::Application(error)) => Ok(error),
            Err(RpcCallError::Session(error)) => Err(error),
            Ok(_) => Err(SessionError::OperationFailed),
        }
    }

    #[tokio::test]
    async fn oversized_rpc_response_is_replaced_before_transport_io() {
        let stream = RpcReadTestStream::new(Vec::new());
        let mut response = RpcEnvelopeWireV3 {
            type_id: 1,
            request_id: 0,
            response_to: 7,
            payload: serde_json::Value::String("x".repeat(512)),
            error: None,
        };
        assert!(
            write_rpc_frame_v3(&stream, &response, RpcFrameLimit(8))
                .await
                .is_err()
        );
        assert!(stream.written.lock().unwrap().is_empty());
        write_rpc_frame_v3(&stream, &response, RpcFrameLimit(256))
            .await
            .unwrap();
        let written = std::mem::take(&mut *stream.written.lock().unwrap());
        assert_eq!(
            u32::from_be_bytes(written[..4].try_into().unwrap()) as usize,
            written.len() - 4
        );
        let refusal: RpcEnvelopeWireV3 = serde_json::from_slice(&written[4..]).unwrap();
        assert_eq!(refusal.response_to, 7);
        assert_eq!(refusal.error.unwrap().code, 413);
        response.payload = serde_json::Value::Null;
        write_rpc_frame_v3(&stream, &response, RpcFrameLimit(256))
            .await
            .unwrap();
    }

    fn rpc_error_payload(error: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "type_id": 1,
            "request_id": 0,
            "response_to": 1,
            "payload": null,
            "error": error,
        }))
        .unwrap()
    }

    #[derive(Deserialize)]
    struct RpcErrorVectors {
        maximum_message_bytes: usize,
        cases: Vec<RpcErrorVector>,
        raw_cases: Vec<RawRpcErrorVector>,
    }

    #[derive(Deserialize)]
    struct RpcErrorVector {
        id: String,
        code: u32,
        message: RpcErrorVectorMessage,
        extra_field: bool,
        valid: bool,
    }

    #[derive(Deserialize)]
    struct RpcErrorVectorMessage {
        presence: String,
        unit: String,
        repeat: usize,
        suffix: String,
    }

    #[derive(Deserialize)]
    struct RawRpcErrorVector {
        id: String,
        code: u32,
        message_hex: String,
        valid: bool,
    }

    #[derive(Deserialize)]
    struct RpcMalformedEnvelopeVectors {
        version: u8,
        vectors: Vec<RpcMalformedEnvelopeVector>,
    }

    #[derive(Deserialize)]
    struct RpcMalformedEnvelopeVector {
        id: String,
        valid: bool,
        envelope: serde_json::Value,
    }

    #[tokio::test]
    async fn rpc_receive_boundary_matches_shared_malformed_envelope_vectors() {
        let fixture: RpcMalformedEnvelopeVectors = serde_json::from_str(include_str!(
            "../../testdata/transport_v5/rpc_malformed_envelopes.json"
        ))
        .expect("parse RPC malformed-envelope vectors");
        assert_eq!(fixture.version, 1);
        for vector in fixture.vectors {
            let stream = RpcReadTestStream::new(
                serde_json::to_vec(&vector.envelope).expect("encode RPC envelope vector"),
            );
            let result = read_rpc_frame_v3(
                &stream,
                &Mutex::new(VecDeque::new()),
                RpcFrameLimit::default(),
            )
            .await;
            assert_eq!(result.is_ok(), vector.valid, "{}: {result:?}", vector.id);
        }
    }

    #[tokio::test]
    async fn rpc_receive_boundary_enforces_application_error_invariant() {
        let fixture: RpcErrorVectors = serde_json::from_str(include_str!(
            "../../testdata/transport_v5/rpc_error_vectors.json"
        ))
        .unwrap();
        assert_eq!(fixture.maximum_message_bytes, RpcError::MAX_MESSAGE_BYTES);
        for vector in fixture.cases {
            let message = format!(
                "{}{}",
                vector.message.unit.repeat(vector.message.repeat),
                vector.message.suffix
            );
            let mut error =
                serde_json::Map::from_iter([("code".into(), serde_json::Value::from(vector.code))]);
            if vector.message.presence == "present" {
                error.insert("message".into(), message.clone().into());
            }
            if vector.extra_field {
                error.insert("internal".into(), "secret".into());
            }
            let result = exchange_rpc_error_for_test(rpc_error_payload(error.into())).await;
            if vector.valid {
                let error = result.unwrap_or_else(|failure| panic!("{}: {failure:?}", vector.id));
                assert_eq!(error.code(), vector.code, "{}", vector.id);
                let expected = (vector.message.presence == "present").then_some(message.as_str());
                assert_eq!(error.message(), expected, "{}", vector.id);
            } else {
                assert_eq!(result, Err(SessionError::OperationFailed), "{}", vector.id);
            }
        }

        for vector in fixture.raw_cases {
            let message = vector
                .message_hex
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>();
            let mut malformed = format!(
                r#"{{"type_id":1,"request_id":0,"response_to":1,"payload":null,"error":{{"code":{},"message":""#,
                vector.code
            )
            .into_bytes();
            malformed.extend_from_slice(&message);
            malformed.extend_from_slice(br#""}}"#);
            let result = exchange_rpc_error_for_test(malformed).await;
            if vector.valid {
                result.unwrap_or_else(|failure| panic!("{}: {failure:?}", vector.id));
            } else {
                assert_eq!(result, Err(SessionError::OperationFailed), "{}", vector.id);
            }
        }
    }

    #[test]
    fn sparse_two_bit_ledger_advances_only_across_contiguous_terminal_slots() {
        let mut ledger = StreamLedgerV3::new(StreamOpenerRoleV3::Client);
        assert!(ledger.pages.is_empty());
        ledger.mark_fss3(1).unwrap();
        ledger.mark_fss3(3).unwrap();
        ledger.mark_terminal(3).unwrap();
        assert_eq!(ledger.frontier(), 0);
        ledger.mark_terminal(1).unwrap();
        assert_eq!(ledger.frontier(), 3);
        assert!(ledger.mark_fss3(1).is_err());
        assert!(ledger.mark_fss3(2).is_err());
        assert!(ledger.mark_fss3(2 * MAX_LEDGER_SLOTS + 1).is_err());
    }

    #[test]
    fn peer_ledger_commits_before_open_ack_visibility() {
        let mut ledger = StreamLedgerV3::new(StreamOpenerRoleV3::Client);
        ledger.mark_fss3(1).unwrap();
        assert_eq!(ledger.frontier(), 0);

        ledger.mark_terminal(1).unwrap();
        assert_eq!(ledger.frontier(), 1);
    }

    #[test]
    fn stream_send_sequence_exhaustion_fails_closed_without_wrap() {
        let sequence = AtomicU64::new(u64::MAX - 1);

        assert_eq!(
            next_stream_send_sequence_v3(&sequence).expect("last safe stream sequence"),
            u64::MAX - 1
        );
        let error = next_stream_send_sequence_v3(&sequence)
            .expect_err("exhausted stream sequence must fail closed");

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(sequence.load(Ordering::Acquire), u64::MAX);
    }

    #[test]
    fn reset_before_fss3_advances_frontier_and_rejects_duplicate_late_setup() {
        let mut ledger = StreamLedgerV3::new(StreamOpenerRoleV3::Client);
        ledger.mark_peer_reset(3).unwrap();
        assert_eq!(ledger.frontier(), 0);
        assert_eq!(
            ledger.state(ledger.index(3).unwrap()),
            LedgerStateV3::AbandonedNoFss3
        );
        ledger.mark_fss3(1).unwrap();
        ledger.mark_terminal(1).unwrap();
        assert_eq!(ledger.frontier(), 3);
        ledger.mark_late_fss3_for_abandoned(3).unwrap();
        assert!(ledger.mark_late_fss3_for_abandoned(3).is_err());
    }

    #[test]
    fn send_epoch_root_cleanup_retains_only_the_current_epoch() {
        let roots = derive_epoch_zero_v3(
            WireProfile::TransportV5,
            &[7; 32],
            DirectionV3::ClientToServer,
        )
        .unwrap();
        let mut epochs = HashMap::from([(0, roots.clone()), (1, roots.clone()), (2, roots)]);
        retain_current_epoch_roots_v3(&mut epochs, 2);
        assert_eq!(epochs.len(), 1);
        assert!(epochs.contains_key(&2));
    }

    #[test]
    fn receive_epoch_root_cleanup_preserves_control_current_and_pending_epochs() {
        let roots = derive_epoch_zero_v3(
            WireProfile::TransportV5,
            &[7; 32],
            DirectionV3::ClientToServer,
        )
        .unwrap();
        let mut epochs = HashMap::from([
            (0, roots.clone()),
            (1, roots.clone()),
            (2, roots.clone()),
            (3, roots.clone()),
            (4, roots.clone()),
        ]);
        retain_receive_epoch_roots_v3(&mut epochs, 2, 1);
        assert_eq!(epochs.len(), 4);
        assert!(epochs.contains_key(&1));
        assert!(epochs.contains_key(&2));
        assert!(epochs.contains_key(&3));
        assert!(epochs.contains_key(&4));

        let mut caught_up = HashMap::from([(1, roots.clone()), (2, roots.clone()), (3, roots)]);
        retain_receive_epoch_roots_v3(&mut caught_up, 3, 3);
        assert_eq!(caught_up.len(), 1);
        assert!(caught_up.contains_key(&3));
    }

    #[test]
    fn stream_key_update_ack_matches_the_shared_wire_vector() {
        use std::fmt::Write as _;

        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../testdata/transport_v5/session_wire_vectors.json"
        ))
        .unwrap();
        let vector = &fixture["stream_key_update_ack"][0];
        let logical_id =
            u64::from_str_radix(vector["logical_id_hex"].as_str().unwrap(), 16).unwrap();
        let transition =
            u64::from_str_radix(vector["transition_id_hex"].as_str().unwrap(), 16).unwrap();
        let next_epoch =
            u32::from_str_radix(vector["next_epoch_hex"].as_str().unwrap(), 16).unwrap();
        let payload = encode_stream_key_update_ack_v3(logical_id, transition, next_epoch);
        let mut encoded = String::with_capacity(payload.len() * 2);
        for byte in payload {
            write!(&mut encoded, "{byte:02x}").unwrap();
        }
        assert_eq!(encoded, vector["payload_hex"].as_str().unwrap());
        assert_eq!(
            decode_stream_key_update_ack_v3(&payload).unwrap(),
            (logical_id, transition, next_epoch)
        );
        let mut zero_epoch = payload;
        zero_epoch[16..].fill(0);
        assert!(decode_stream_key_update_ack_v3(&zero_epoch).is_err());

        let boundary = &fixture["transition_boundary"];
        let maximum =
            u64::from_str_radix(boundary["maximum_transition_id_hex"].as_str().unwrap(), 16)
                .unwrap();
        let next_after_maximum =
            u64::from_str_radix(boundary["next_after_maximum_hex"].as_str().unwrap(), 16).unwrap();
        assert_eq!(maximum, u64::MAX);
        assert_eq!(next_after_maximum, 0);
        assert_eq!(
            next_session_transition_v3(maximum),
            Some(next_after_maximum)
        );
        assert_eq!(next_session_transition_v3(next_after_maximum), None);
        assert_eq!(expected_session_transition_v3(maximum), None);
        assert_eq!(boundary["maximum_is_usable_once"], true);
        assert_eq!(boundary["exhaustion_error"], "resource_exhausted");
        assert_eq!(boundary["exhaustion_goaway_reason"], 5);
        assert_eq!(boundary["receive_after_maximum"], "protocol_failure");
        assert_eq!(boundary["goaway_delivery_failure"], "session_failure");
        let epoch = &fixture["epoch_boundary"];
        assert_eq!(
            u32::from_str_radix(epoch["maximum_epoch_hex"].as_str().unwrap(), 16).unwrap(),
            u32::MAX
        );
        assert_eq!(epoch["maximum_is_usable"], true);
        assert_eq!(epoch["rekey_after_maximum"], "resource_exhausted");
        assert_eq!(epoch["exhaustion_goaway_reason"], 5);
        assert_eq!(epoch["receive_after_maximum"], "protocol_failure");
        assert_eq!(epoch["goaway_delivery_failure"], "session_failure");
    }

    #[tokio::test]
    async fn maximum_session_transition_is_used_once_then_exhausts_with_goaway() {
        let (client_carrier, server_carrier) = memory_carrier_pair_v3_with_capacity(3);
        let (client, server) = tokio::join!(
            establish_session_v3_inner(
                client_carrier,
                stream_lifecycle_config(SessionRole::Client)
            ),
            establish_session_v3_inner(
                server_carrier,
                stream_lifecycle_config(SessionRole::Server)
            ),
        );
        let client = client.expect("client session");
        let server = server.expect("server session");
        client.next_transition.store(u64::MAX, Ordering::Release);
        server
            .recv_transition
            .store(u64::MAX - 1, Ordering::Release);

        assert_eq!(client.rekey().await, Ok(()));
        assert_eq!(client.next_transition.load(Ordering::Acquire), 0);
        assert_eq!(client.rekey().await, Err(SessionError::ResourceExhausted));
        tokio::time::timeout(Duration::from_secs(1), async {
            while !server.received_goaway.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("peer did not receive transition-exhaustion GOAWAY");
        assert_eq!(
            server
                .open_stream("after-transition-exhaustion", StreamMetadata::empty())
                .await
                .err(),
            Some(SessionError::GoingAway),
        );

        let _ = tokio::join!(client.close(), server.close());
    }

    #[tokio::test]
    async fn session_epoch_exhaustion_returns_resource_exhausted_with_goaway() {
        let (client_carrier, server_carrier) = memory_carrier_pair_v3_with_capacity(3);
        let (client, server) = tokio::join!(
            establish_session_v3_inner(
                client_carrier,
                stream_lifecycle_config(SessionRole::Client)
            ),
            establish_session_v3_inner(
                server_carrier,
                stream_lifecycle_config(SessionRole::Server)
            ),
        );
        let client = client.expect("client session");
        let server = server.expect("server session");
        {
            let mut state = client.state.lock().await;
            let roots = state
                .send_roots
                .get(&0)
                .expect("client epoch zero roots")
                .clone();
            state.send_roots.insert(u32::MAX, roots);
            state.send_epoch = u32::MAX;
            state.control_send_sequence = 0;
        }
        {
            let mut state = server.state.lock().await;
            let roots = state
                .recv_roots
                .get(&0)
                .expect("server epoch zero roots")
                .clone();
            state.recv_roots.insert(u32::MAX, roots);
            state.recv_epoch = u32::MAX;
            state.control_recv_epoch = u32::MAX;
            state.control_recv_sequence = 0;
        }

        assert_eq!(client.rekey().await, Err(SessionError::ResourceExhausted));
        tokio::time::timeout(Duration::from_secs(1), async {
            while !server.received_goaway.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("peer did not receive epoch-exhaustion GOAWAY");
        assert_eq!(
            server
                .open_stream("after-epoch-exhaustion", StreamMetadata::empty())
                .await
                .err(),
            Some(SessionError::GoingAway),
        );

        let _ = tokio::join!(client.close(), server.close());
    }

    #[tokio::test]
    async fn exhaustion_goaway_write_failure_terminates_the_session() {
        let (client, server, streams) =
            observed_inner_session_pair_v3(stream_lifecycle_config(SessionRole::Client)).await;
        client.next_transition.store(0, Ordering::Release);
        streams.lock().unwrap()[0]
            .fault
            .store(STREAM_FAULT_FAIL_WRITE, Ordering::Release);

        assert_eq!(client.rekey().await, Err(SessionError::ResourceExhausted));
        assert_eq!(
            client.wait_termination().await.error,
            SessionError::OperationFailed
        );

        let _ = tokio::join!(client.close(), server.close());
    }

    #[tokio::test]
    async fn exhaustion_goaway_is_bounded_by_the_prepare_deadline() {
        let mut config = stream_lifecycle_config(SessionRole::Client);
        config.deadlines.rekey_prepare = Duration::from_millis(25);
        let (client, server, streams) = observed_inner_session_pair_v3(config).await;
        client.next_transition.store(0, Ordering::Release);
        let control = streams.lock().unwrap()[0].clone();
        control
            .fault
            .store(STREAM_FAULT_BLOCK_WRITE, Ordering::Release);

        assert_eq!(client.rekey().await, Err(SessionError::RekeyFailed));
        assert_eq!(client.wait_termination().await.error, SessionError::Timeout);
        control.close_release.add_permits(1);

        let _ = tokio::join!(client.close(), server.close());
    }

    #[tokio::test]
    async fn post_maximum_rekey_is_rejected_before_responder_drain() {
        let (client_carrier, server_carrier) = memory_carrier_pair_v3_with_capacity(3);
        let (client, server) = tokio::join!(
            establish_session_v3_inner(
                client_carrier,
                stream_lifecycle_config(SessionRole::Client)
            ),
            establish_session_v3_inner(
                server_carrier,
                stream_lifecycle_config(SessionRole::Server)
            ),
        );
        let client = client.expect("client session");
        let server = server.expect("server session");
        client
            .inbound_responders
            .lock()
            .expect("inbound responder state")
            .active = 1;
        let mut payload = [0; 20];
        payload[..8].copy_from_slice(&1_u64.to_be_bytes());
        payload[8..12].copy_from_slice(&1_u32.to_be_bytes());

        client.recv_transition.store(u64::MAX, Ordering::Release);
        let transition_error = tokio::time::timeout(
            Duration::from_millis(100),
            receive_rekey_v3(&client, &payload),
        )
        .await
        .expect("post-maximum transition validation blocked")
        .expect_err("post-maximum transition was accepted");
        assert_eq!(transition_error.kind(), io::ErrorKind::InvalidData);
        assert!(
            !client
                .inbound_responders
                .lock()
                .expect("inbound responder state")
                .peer_frozen
        );

        client.recv_transition.store(0, Ordering::Release);
        client.state.lock().await.recv_epoch = u32::MAX;
        let epoch_error = tokio::time::timeout(
            Duration::from_millis(100),
            receive_rekey_v3(&client, &payload),
        )
        .await
        .expect("post-maximum epoch validation blocked")
        .expect_err("post-maximum epoch was accepted");
        assert_eq!(epoch_error.kind(), io::ErrorKind::InvalidData);
        {
            let mut responders = client
                .inbound_responders
                .lock()
                .expect("inbound responder state");
            assert!(!responders.peer_frozen);
            responders.active = 0;
        }
        client.inbound_responders_changed.notify_waiters();

        let _ = tokio::join!(client.close(), server.close());
    }

    #[test]
    fn handshake_codec_and_kdf_match_the_shared_wire_vectors() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../testdata/transport_v5/handshake_vectors.json"
        ))
        .expect("parse handshake vectors");
        assert_eq!(fixture["version"], 1);
        assert_eq!(fixture["profile"], SESSION_PROFILE_V3);

        for vector in fixture["vectors"].as_array().expect("handshake vectors") {
            let id = vector["id"].as_str().expect("vector id");
            let suite = match vector["suite"].as_u64().expect("suite") {
                1 => CipherSuiteV3::ChaCha20Poly1305,
                2 => CipherSuiteV3::Aes256Gcm,
                3 => CipherSuiteV3::XWing,
                other => panic!("{id}: unknown suite {other}"),
            };
            let fsc3 = vector_hex(vector, "fsc5_hex");
            assert_eq!(control_preface_v3().as_slice(), fsc3, "{id}: FSC5");

            let client_raw = vector_hex(vector, "client_init_hex");
            let client: ClientInitWire = canonical_handshake_v3(
                client_raw
                    .get(HANDSHAKE_HEADER_BYTES..)
                    .expect("CLIENT_INIT payload"),
            )
            .unwrap_or_else(|error| panic!("{id}: decode CLIENT_INIT: {error}"));
            assert_eq!(
                handshake_frame_v3(1, &client).expect("encode CLIENT_INIT"),
                client_raw,
                "{id}: CLIENT_INIT"
            );

            let server_core_raw = vector_hex(vector, "server_core_hex");
            let server_core: ServerCoreWire =
                canonical_handshake_v3(&server_core_raw[HANDSHAKE_HEADER_BYTES..])
                    .unwrap_or_else(|error| panic!("{id}: decode SERVER core: {error}"));
            assert_eq!(
                handshake_frame_v3(2, &server_core).expect("encode SERVER core"),
                server_core_raw,
                "{id}: SERVER core"
            );

            let server_raw = vector_hex(vector, "server_finished_hex");
            let server: ServerFinishedWire =
                canonical_handshake_v3(&server_raw[HANDSHAKE_HEADER_BYTES..])
                    .unwrap_or_else(|error| panic!("{id}: decode SERVER_FINISHED: {error}"));
            assert_eq!(
                handshake_frame_v3(2, &server).expect("encode SERVER_FINISHED"),
                server_raw,
                "{id}: SERVER_FINISHED"
            );

            let client_core_raw = vector_hex(vector, "client_core_hex");
            let client_core: ClientCoreWire =
                canonical_handshake_v3(&client_core_raw[HANDSHAKE_HEADER_BYTES..])
                    .unwrap_or_else(|error| panic!("{id}: decode CLIENT core: {error}"));
            assert_eq!(
                handshake_frame_v3(3, &client_core).expect("encode CLIENT core"),
                client_core_raw,
                "{id}: CLIENT core"
            );

            let client_finished_raw = vector_hex(vector, "client_finished_hex");
            let client_finished: ClientFinishedWire =
                canonical_handshake_v3(&client_finished_raw[HANDSHAKE_HEADER_BYTES..])
                    .unwrap_or_else(|error| panic!("{id}: decode CLIENT_FINISHED: {error}"));
            assert_eq!(
                handshake_frame_v3(3, &client_finished).expect("encode CLIENT_FINISHED"),
                client_finished_raw,
                "{id}: CLIENT_FINISHED"
            );

            let client_private = vector_hex(vector, "client_private_hex");
            let server_private = vector_hex(vector, "server_private_hex");
            let client_public = decode_b64(&client.client_eph_pub_b64u).expect("client public");
            let server_public = decode_b64(&server.server_eph_pub_b64u).expect("server public");
            assert_eq!(
                client.client_eph_pub_b64u, vector["client_public_b64u"],
                "{id}: client public"
            );
            assert_eq!(
                server.server_eph_pub_b64u, vector["server_public_b64u"],
                "{id}: server public"
            );
            let client_shared = crate::crypto_v3::derive_shared_secret(
                handshake_suite(suite),
                &client_private,
                &server_public,
            )
            .unwrap_or_else(|error| panic!("{id}: client ECDH: {error}"));
            if suite != CipherSuiteV3::XWing {
                let server_shared = crate::crypto_v3::derive_shared_secret(
                    handshake_suite(suite),
                    &server_private,
                    &client_public,
                )
                .unwrap_or_else(|error| panic!("{id}: server ECDH: {error}"));
                assert_eq!(client_shared.expose(), server_shared.expose(), "{id}: ECDH");
            }
            assert_eq!(
                client_shared.expose().as_slice(),
                vector_hex(vector, "shared_secret_hex"),
                "{id}: shared secret"
            );

            let psk = vector_hex(vector, "psk_hex");
            let handshake_prk = hkdf_extract_v3(&psk, client_shared.expose());
            assert_vector_hex(
                id,
                "handshake PRK",
                &handshake_prk,
                vector,
                "handshake_prk_hex",
            );
            let h0 = hash_parts(&[HANDSHAKE_DOMAIN_V3, &fsc3, &length_prefix(&client_raw)]);
            assert_vector_hex(id, "h0", &h0, vector, "h0_hex");
            let h1 = hash_parts(&[&h0, &length_prefix(&server_core_raw)]);
            assert_vector_hex(id, "h1", &h1, vector, "h1_hex");
            let server_confirm = confirm_v3(&handshake_prk, SERVER_FINISHED_LABEL_V3, &h1)
                .expect("server confirmation");
            assert_vector_hex(
                id,
                "server confirmation",
                &server_confirm,
                vector,
                "server_confirm_hex",
            );
            assert_eq!(
                decode_fixed_32(&server.server_confirm_b64u).expect("server confirmation wire"),
                server_confirm,
                "{id}: server confirmation wire"
            );

            let h2 = hash_parts(&[
                &h1,
                &length_prefix(&server_raw),
                &length_prefix(&client_core_raw),
            ]);
            assert_vector_hex(id, "h2", &h2, vector, "h2_hex");
            let client_confirm = confirm_v3(&handshake_prk, CLIENT_FINISHED_LABEL_V3, &h2)
                .expect("client confirmation");
            assert_vector_hex(
                id,
                "client confirmation",
                &client_confirm,
                vector,
                "client_confirm_hex",
            );
            assert_eq!(
                decode_fixed_32(&client_finished.client_confirm_b64u)
                    .expect("client confirmation wire"),
                client_confirm,
                "{id}: client confirmation wire"
            );
            let h3 = hash_parts(&[&h2, &length_prefix(&client_finished_raw)]);
            assert_vector_hex(id, "h3", &h3, vector, "h3_hex");
            let session_prk = hkdf_extract_v3(&h3, &handshake_prk);
            assert_vector_hex(id, "session PRK", &session_prk, vector, "session_prk_hex");

            let mut noncanonical = client_raw[HANDSHAKE_HEADER_BYTES..].to_vec();
            noncanonical.push(b' ');
            assert!(canonical_handshake_v3::<ClientInitWire>(&noncanonical).is_err());
        }
    }

    #[tokio::test]
    async fn version_isolation_handshake_frames_reject_v2_mutations_and_inherit_codecs() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../testdata/transport_v5/version_isolation_vectors.json"
        ))
        .unwrap();
        let frames = fixture["frames"].as_array().unwrap();
        let fsc3 = vector_hex(
            frames.iter().find(|frame| frame["id"] == "fsc5").unwrap(),
            "v5_hex",
        );
        assert_eq!(fsc3, control_preface_v3());
        for field in ["v2_magic_hex", "v2_version_hex"] {
            let mutated = vector_hex(
                frames.iter().find(|frame| frame["id"] == "fsc5").unwrap(),
                field,
            );
            assert_ne!(mutated, control_preface_v3());
        }

        async fn read_frame(raw: Vec<u8>) -> io::Result<Vec<u8>> {
            let (reader, writer) = MemoryCarrierStreamV3::pair(
                4096,
                CancellationToken::new(),
                CancellationToken::new(),
            );
            let reader: Arc<dyn CarrierStreamV3> = Arc::new(reader);
            writer.write(&raw).await?;
            writer.close_write().await?;
            read_handshake_frame(WireProfile::TransportV5, &reader, 1).await
        }
        let fsh3 = frames.iter().find(|frame| frame["id"] == "fsh5").unwrap();
        let valid = vector_hex(fsh3, "v5_hex");
        let parsed = read_frame(valid.clone()).await.unwrap();
        let client: ClientInitWire =
            canonical_handshake_v3(&parsed[HANDSHAKE_HEADER_BYTES..]).unwrap();
        assert_eq!(client.profile, SESSION_PROFILE_V3);
        for field in ["v2_magic_hex", "v2_version_hex"] {
            assert!(read_frame(vector_hex(fsh3, field)).await.is_err());
        }

        let fsd3 = frames.iter().find(|frame| frame["id"] == "fsd5").unwrap();
        assert!(!is_previous_version_unreliable_datagram_v3(&vector_hex(
            fsd3, "v5_hex"
        )));
        for field in ["v2_magic_hex", "v2_version_hex"] {
            assert!(is_previous_version_unreliable_datagram_v3(&vector_hex(
                fsd3, field
            )));
        }

        let open_fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../testdata/transport_v5/open_unicode_vectors.json"
        ))
        .unwrap();
        let open_id = fixture["application_codecs"]["open"]["vector_id"]
            .as_str()
            .unwrap();
        let open = open_fixture["positive"]
            .as_array()
            .unwrap()
            .iter()
            .find(|vector| vector["id"] == open_id)
            .unwrap();
        let payload = OpenPayloadV3::new(
            1,
            [0; 32],
            open["kind"].as_str().unwrap().to_owned(),
            open["metadata_json"].as_str().unwrap().as_bytes().to_vec(),
        );
        let encoded = encode_open_payload_v3(&payload).unwrap();
        let decoded = decode_open_payload_v3(&encoded).unwrap();
        assert_eq!(decoded.kind(), payload.kind());
        assert_eq!(decoded.metadata(), payload.metadata());

        let envelope: RpcEnvelopeWireV3 = serde_json::from_str(
            fixture["application_codecs"]["rpc"]["envelope_json"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        validate_rpc_envelope_v3(&envelope).unwrap();
        assert_eq!(envelope.payload["ratio"].as_f64(), Some(1.5));
    }

    fn vector_hex(vector: &serde_json::Value, field: &str) -> Vec<u8> {
        let value = vector[field]
            .as_str()
            .unwrap_or_else(|| panic!("missing {field}"));
        assert_eq!(value.len() % 2, 0, "{field}: even hex length");
        value
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let digits = std::str::from_utf8(pair).expect("ASCII hex");
                u8::from_str_radix(digits, 16).expect("valid hex")
            })
            .collect()
    }

    fn assert_vector_hex(
        id: &str,
        label: &str,
        actual: &[u8],
        vector: &serde_json::Value,
        field: &str,
    ) {
        assert_eq!(actual, vector_hex(vector, field), "{id}: {label}");
    }

    #[test]
    fn identical_rekey_ack_is_idempotent_but_mismatches_fail() {
        let ack = (7_u64, 3_u32);
        assert_eq!(
            classify_ack_v3(Some(&ack), None, &ack).unwrap(),
            AckDispositionV3::Pending
        );
        assert_eq!(
            classify_ack_v3(None, Some(&ack), &ack).unwrap(),
            AckDispositionV3::Duplicate
        );
        assert!(classify_ack_v3(Some(&ack), None, &(8, 3)).is_err());
        assert!(classify_ack_v3(None, Some(&ack), &(7, 4)).is_err());
    }

    #[test]
    fn stream_rekey_duplicate_ack_precedes_later_pending_transition() {
        let prior = (7_u64, 3_u32);
        let later = (8_u64, 4_u32);
        assert_eq!(
            classify_ack_v3(Some(&later), Some(&prior), &prior).unwrap(),
            AckDispositionV3::Duplicate
        );
        assert_eq!(
            classify_ack_v3(Some(&later), Some(&prior), &later).unwrap(),
            AckDispositionV3::Pending
        );
        assert!(classify_ack_v3(Some(&later), Some(&prior), &(7, 4)).is_err());
    }

    #[test]
    fn goaway_boundary_uses_zero_sentinel_parity_and_high_watermark() {
        assert!(valid_goaway_boundary_v3(SessionRole::Client, 0, 0));
        assert!(valid_goaway_boundary_v3(SessionRole::Client, 3, 5));
        assert!(!valid_goaway_boundary_v3(SessionRole::Client, 4, 5));
        assert!(!valid_goaway_boundary_v3(SessionRole::Client, 7, 5));
        assert!(valid_goaway_boundary_v3(SessionRole::Server, 4, 6));
        assert!(!valid_goaway_boundary_v3(SessionRole::Server, 3, 6));
    }

    #[test]
    fn session_close_requires_a_nonzero_reason() {
        assert!(validate_session_close_payload_v3(&1_u16.to_be_bytes()).is_ok());
        assert!(validate_session_close_payload_v3(&0_u16.to_be_bytes()).is_err());
        assert!(validate_session_close_payload_v3(&[]).is_err());
        assert!(validate_session_close_payload_v3(&[0, 1, 2]).is_err());
    }

    #[test]
    fn stream_reset_requires_a_nonzero_reason() {
        let mut payload = [0_u8; 10];
        payload[..8].copy_from_slice(&1_u64.to_be_bytes());
        payload[8..].copy_from_slice(&1_u16.to_be_bytes());
        assert_eq!(validate_stream_reset_payload_v3(&payload).unwrap(), 1);

        payload[8..].copy_from_slice(&0_u16.to_be_bytes());
        assert!(validate_stream_reset_payload_v3(&payload).is_err());
        assert!(validate_stream_reset_payload_v3(&payload[..9]).is_err());
    }

    #[test]
    fn unreliable_replay_window_tracks_out_of_order_and_rejects_duplicates() {
        let mut window = ReplayWindowV3::default();
        assert!(!window.contains(7));
        window.insert(7);
        assert!(window.contains(7));
        assert!(!window.contains(9));
        window.insert(9);
        assert!(window.contains(9));
        assert!(!window.contains(8));
        window.insert(8);
        assert!(window.contains(8));
        window.insert(140);
        assert!(window.contains(7), "sequences outside the window are stale");
        assert!(window.contains(140));
    }

    #[test]
    fn unreliable_replay_state_rejects_future_epochs_and_keeps_two_windows() {
        assert!(unreliable_receive_epoch_is_committed_v3(2, 2));
        assert!(unreliable_receive_epoch_is_committed_v3(2, 1));
        assert!(!unreliable_receive_epoch_is_committed_v3(2, 0));
        assert!(!unreliable_receive_epoch_is_committed_v3(2, 3));
        assert!(unreliable_receive_epoch_is_committed_v3(
            u32::MAX,
            u32::MAX - 1
        ));
        assert!(!unreliable_receive_epoch_is_committed_v3(u32::MAX, 0));

        let mut replay = HashMap::new();
        for epoch in 0..4 {
            record_unreliable_sequence_v3(&mut replay, epoch, 1);
        }
        assert_eq!(replay.len(), 2);
        assert!(replay.contains_key(&2));
        assert!(replay.contains_key(&3));
    }

    #[tokio::test]
    async fn pending_ping_guard_cleans_error_timeout_and_cancellation_paths() {
        let pings = Arc::new(PendingPingsV3::default());

        let (sender, _receiver) = oneshot::channel();
        let failed: io::Result<()> = async {
            let _pending = pings.register(1, sender)?;
            Err(io::Error::other("injected ping send failure"))
        }
        .await;
        assert!(failed.is_err());
        assert_eq!(pings.len(), 0);

        let (sender, _receiver) = oneshot::channel();
        let timed_out = tokio::time::timeout(Duration::from_millis(1), async {
            let _pending = pings.register(2, sender).unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        assert!(timed_out.is_err());
        assert_eq!(pings.len(), 0);
    }

    #[tokio::test]
    async fn rekey_close_barrier_respects_the_close_deadline() {
        let rekey_lock = Mutex::new(());
        let _rekey_operation = rekey_lock.lock().await;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(10);
        let error = acquire_rekey_for_close(&rekey_lock, deadline)
            .await
            .expect_err("close must not wait indefinitely for an owned rekey operation");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "Flowersec v5 rekey close timeout");
    }

    #[test]
    fn open_reject_requires_the_expected_hash_and_a_nonzero_reason() {
        let expected = [7_u8; 32];
        let mut payload = Vec::from(expected);
        payload.extend_from_slice(&2_u16.to_be_bytes());
        assert_eq!(
            validate_open_reject_payload_v3(&payload, &expected).unwrap(),
            2
        );

        let mut zero_reason = Vec::from(expected);
        zero_reason.extend_from_slice(&0_u16.to_be_bytes());
        assert!(validate_open_reject_payload_v3(&zero_reason, &expected).is_err());

        payload[0] ^= 1;
        assert!(validate_open_reject_payload_v3(&payload, &expected).is_err());
    }
}
