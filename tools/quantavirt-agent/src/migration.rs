// ===========================================================================
// QuantaVirt Host Agent — Post-Quantum Live Migration Tunnel
// File: tools/quantavirt-agent/src/migration.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// QEMU's migration stream (guest RAM and device state) never touches the
// network in clear. QEMU only ever migrates to / from a local endpoint owned
// by the agent, and the agents carry the stream between hosts over TLS 1.3
// with the hybrid X25519MLKEM768 key exchange (no classical fallback),
// mutually authenticated with the agents' own certificates, each side
// pinning the other's SHA-256 fingerprint.
//
//   source host                                   destination host
//   QEMU --migrate unix:migrate-out.sock-->  agent ==TLS(X25519MLKEM768)==> agent
//                                                         --> unix:migrate-in.sock QEMU -incoming
//
// Flow (driven by QuantaCenter, see `docs/specifications/migration_spec.md`):
//   1. Destination: POST /api/v1/vms/:id/migrate/incoming {source_cert_sha256}
//      starts QEMU with `-incoming unix:<vm_dir>/migrate-in.sock`, binds a
//      listener in [migration] port_min..=port_max, and returns the port and
//      its own certificate fingerprint.
//   2. Source: POST /api/v1/vms/:id/migrate {dest_host, dest_port,
//      dest_cert_sha256} connects to the destination and completes the
//      handshake; the destination connects to its QEMU and answers with a
//      READY marker. Only then does the source issue QMP `migrate` to its
//      local socket and pipe it through the tunnel.
//
// On hosts without Unix sockets (Windows), the local endpoint is a TCP port
// on 127.0.0.1 instead.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quantavirt_tls::hybrid::{self, Identity};
use quantavirt_tls::Fingerprint;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::controller::VmState;
use crate::offload::blocking;
use crate::state::AgentState;

/// Sent by the destination once it has authenticated the source and
/// connected to its waiting QEMU. In TLS 1.3 the client finishes its side of
/// the handshake before the server has checked the client certificate, so
/// the source waits for this marker before it lets QEMU send anything.
const READY: &[u8; 8] = b"QVMIG-OK";

/// Upper bound on a single inbound handshake, so one stalled connection
/// cannot hold the destination's listener until the deadline.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// How long to wait for QEMU to open / connect to the local endpoint.
const QEMU_LOCAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Client-side TLS stream to the destination agent.
pub type ClientTls = tokio_rustls::client::TlsStream<TcpStream>;
/// Server-side TLS stream from the source agent.
pub type ServerTls = tokio_rustls::server::TlsStream<TcpStream>;

// ---------------------------------------------------------------------------
// Request validation
// ---------------------------------------------------------------------------

/// Parse a peer certificate fingerprint from an API request and, if the
/// operator configured `[migration] trusted_peers`, require it to be listed.
pub fn parse_peer_pin(value: &str, trusted_peers: &[String]) -> Result<Fingerprint, String> {
    let pin = quantavirt_tls::parse_fingerprint(value)?;
    if !trusted_peers.is_empty() {
        let mut allowed = false;
        for t in trusted_peers {
            let t = quantavirt_tls::parse_fingerprint(t)
                .map_err(|e| format!("[migration] trusted_peers: {e}"))?;
            allowed |= t == pin;
        }
        if !allowed {
            return Err(format!(
                "peer certificate {} is not in [migration] trusted_peers",
                quantavirt_tls::format_fingerprint(&pin)
            ));
        }
    }
    Ok(pin)
}

/// Destination host name or IP address (brackets around IPv6 allowed).
pub fn validate_dest_host(host: &str) -> Result<&str, String> {
    let h = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_' | '%'));
    if ok {
        Ok(h)
    } else {
        Err(format!("invalid destination host {:?}", host))
    }
}

// ---------------------------------------------------------------------------
// Tunnel primitives (generic, tested below)
// ---------------------------------------------------------------------------

/// Connect to a destination agent: TCP, then the hybrid-only mutual TLS
/// handshake, pinning `dest_pin`. Returns the stream and the negotiated
/// key-exchange group (always X25519MLKEM768; anything else is an error).
pub async fn connect_tunnel(
    host: &str,
    port: u16,
    identity: &Identity,
    dest_pin: Fingerprint,
    timeout: Duration,
) -> Result<(ClientTls, &'static str), String> {
    let config = hybrid::mutual_client_config(identity, vec![dest_pin])?;
    let connector = TlsConnector::from(Arc::new(config));
    let attempt = async {
        let tcp = TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("cannot connect to {host}:{port}: {e}"))?;
        let _ = tcp.set_nodelay(true);
        let tls = connector
            .connect(hybrid::peer_server_name(), tcp)
            .await
            .map_err(|e| format!("TLS handshake with {host}:{port} failed: {e}"))?;
        let group = hybrid::require_hybrid(tls.get_ref().1)?;
        Ok((tls, group))
    };
    tokio::time::timeout(timeout, attempt)
        .await
        .map_err(|_| format!("timed out connecting to {host}:{port}"))?
}

/// Complete the server side of the handshake on one accepted connection.
pub async fn accept_one(
    acceptor: &TlsAcceptor,
    tcp: TcpStream,
) -> Result<(ServerTls, &'static str), String> {
    let _ = tcp.set_nodelay(true);
    let tls = acceptor
        .accept(tcp)
        .await
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    let group = hybrid::require_hybrid(tls.get_ref().1)?;
    Ok((tls, group))
}

/// Accept connections until one completes the authenticated hybrid
/// handshake or `deadline` passes. Refused peers (wrong certificate,
/// classical-only key exchange, scanners) are logged and skipped so they
/// cannot cancel the migration.
pub async fn accept_tunnel(
    listener: &TcpListener,
    acceptor: &TlsAcceptor,
    deadline: Instant,
) -> Result<(ServerTls, &'static str, SocketAddr), String> {
    loop {
        let (tcp, addr) = tokio::time::timeout_at(deadline, listener.accept())
            .await
            .map_err(|_| "no authenticated source agent connected before the deadline".to_string())?
            .map_err(|e| format!("accept failed: {e}"))?;
        let handshake_deadline = deadline.min(Instant::now() + HANDSHAKE_TIMEOUT);
        match tokio::time::timeout_at(handshake_deadline, accept_one(acceptor, tcp)).await {
            Ok(Ok((tls, group))) => return Ok((tls, group, addr)),
            Ok(Err(e)) => tracing::warn!("migration listener: refused {}: {}", addr, e),
            Err(_) => tracing::warn!("migration listener: handshake from {} timed out", addr),
        }
    }
}

/// Destination: tell the source it is authenticated and QEMU is attached.
pub async fn send_ready<S: AsyncWrite + Unpin>(stream: &mut S) -> Result<(), String> {
    stream
        .write_all(READY)
        .await
        .map_err(|e| format!("send READY: {e}"))?;
    stream.flush().await.map_err(|e| format!("send READY: {e}"))
}

/// Source: wait for the destination's READY marker. Fails if the
/// destination refused our certificate (it closes the connection instead).
pub async fn await_ready<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: Duration,
) -> Result<(), String> {
    let mut buf = [0u8; READY.len()];
    match tokio::time::timeout(timeout, stream.read_exact(&mut buf)).await {
        Err(_) => Err("destination did not confirm the migration channel in time".into()),
        Ok(Err(e)) => Err(format!(
            "destination closed the migration channel before confirming it \
             (it may not trust this agent's certificate): {e}"
        )),
        Ok(Ok(_)) if &buf == READY => Ok(()),
        Ok(Ok(_)) => Err("destination sent an unexpected migration channel marker".into()),
    }
}

/// Copy bytes both ways until both directions reach EOF. Returns
/// (bytes a→b, bytes b→a).
pub async fn pipe<A, B>(a: &mut A, b: &mut B) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    tokio::io::copy_bidirectional(a, b).await
}

/// Bind the first free port in `min..=max` on `host`.
pub async fn bind_in_range(host: &str, min: u16, max: u16) -> Result<TcpListener, String> {
    if min == 0 || min > max {
        return Err(format!("invalid [migration] port range {min}-{max}"));
    }
    for port in min..=max {
        match TcpListener::bind((host, port)).await {
            Ok(l) => return Ok(l),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            // Windows reports a port held by another socket as access denied.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => continue,
            Err(e) => return Err(format!("cannot listen on {host}:{port}: {e}")),
        }
    }
    Err(format!(
        "no free migration port in {min}-{max} on {host}; too many migrations in flight?"
    ))
}

// ---------------------------------------------------------------------------
// Local endpoint between the agent and QEMU
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod local {
    use std::path::{Path, PathBuf};

    pub type Stream = tokio::net::UnixStream;

    /// Socket the source QEMU migrates into (QMP `migrate unix:...`).
    pub struct OutListener {
        inner: tokio::net::UnixListener,
        path: PathBuf,
        pub uri: String,
    }

    pub async fn bind_out(vm_dir: &Path) -> Result<OutListener, String> {
        use std::os::unix::fs::PermissionsExt;
        let path = vm_dir.join("migrate-out.sock");
        let _ = std::fs::remove_file(&path);
        let inner = tokio::net::UnixListener::bind(&path)
            .map_err(|e| format!("cannot bind {}: {e}", path.display()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot restrict {}: {e}", path.display()))?;
        let uri = format!("unix:{}", path.display());
        Ok(OutListener { inner, path, uri })
    }

    impl OutListener {
        pub async fn accept(&self) -> std::io::Result<Stream> {
            self.inner.accept().await.map(|(s, _)| s)
        }
    }

    impl Drop for OutListener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// Socket the destination QEMU listens on (`-incoming unix:...`).
    pub struct InEndpoint {
        path: PathBuf,
        pub uri: String,
    }

    pub async fn incoming_endpoint(vm_dir: &Path) -> Result<InEndpoint, String> {
        let path = vm_dir.join("migrate-in.sock");
        let _ = std::fs::remove_file(&path);
        let uri = format!("unix:{}", path.display());
        Ok(InEndpoint { path, uri })
    }

    impl InEndpoint {
        pub async fn connect(&self) -> std::io::Result<Stream> {
            Stream::connect(&self.path).await
        }
    }

    impl Drop for InEndpoint {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(not(unix))]
mod local {
    use std::path::Path;

    pub type Stream = tokio::net::TcpStream;

    /// Loopback port the source QEMU migrates into.
    pub struct OutListener {
        inner: tokio::net::TcpListener,
        pub uri: String,
    }

    pub async fn bind_out(_vm_dir: &Path) -> Result<OutListener, String> {
        let inner = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| format!("cannot bind loopback migration port: {e}"))?;
        let port = inner.local_addr().map_err(|e| e.to_string())?.port();
        Ok(OutListener {
            inner,
            uri: format!("tcp:127.0.0.1:{port}"),
        })
    }

    impl OutListener {
        pub async fn accept(&self) -> std::io::Result<Stream> {
            loop {
                let (s, addr) = self.inner.accept().await?;
                if addr.ip().is_loopback() {
                    return Ok(s);
                }
            }
        }
    }

    /// Loopback port the destination QEMU listens on.
    pub struct InEndpoint {
        port: u16,
        pub uri: String,
    }

    pub async fn incoming_endpoint(_vm_dir: &Path) -> Result<InEndpoint, String> {
        // Reserve a free port, then hand it to QEMU.
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))
            .and_then(|l| l.local_addr())
            .map_err(|e| format!("cannot pick a loopback migration port: {e}"))?
            .port();
        Ok(InEndpoint {
            port,
            uri: format!("tcp:127.0.0.1:{port}"),
        })
    }

    impl InEndpoint {
        pub async fn connect(&self) -> std::io::Result<Stream> {
            Stream::connect(("127.0.0.1", self.port)).await
        }
    }
}

/// Connect to QEMU's `-incoming` endpoint, retrying while QEMU starts.
async fn connect_qemu_incoming(endpoint: &local::InEndpoint) -> Result<local::Stream, String> {
    let deadline = Instant::now() + QEMU_LOCAL_TIMEOUT;
    loop {
        match endpoint.connect().await {
            Ok(s) => return Ok(s),
            Err(e) if Instant::now() >= deadline => {
                return Err(format!("QEMU is not listening on {}: {e}", endpoint.uri))
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

// ---------------------------------------------------------------------------
// Orchestration (destination and source agents)
// ---------------------------------------------------------------------------

/// What the destination returns to the caller.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IncomingPrepared {
    /// Port the source agent must connect to (on the destination's address).
    pub port: u16,
    /// This agent's certificate fingerprint; the source pins it.
    pub cert_sha256: String,
    /// Key exchange the channel will use.
    pub kex_group: &'static str,
    /// Seconds the destination waits for the source.
    pub expires_in_secs: u64,
}

/// What the source returns to the caller.
#[derive(Debug, Clone, serde::Serialize)]
pub struct OutgoingStarted {
    pub dest: String,
    pub kex_group: &'static str,
}

fn identity(state: &AgentState) -> Result<Arc<Identity>, String> {
    state.migration_identity.clone().ok_or_else(|| {
        "live migration is unavailable: this agent has no TLS certificate \
         (configure [tls] cert_path/key_path or enable auto_generate)"
            .to_string()
    })
}

/// This agent's migration certificate fingerprint, for the caller to hand to
/// the peer agent.
pub fn local_fingerprint(state: &AgentState) -> Result<String, String> {
    Ok(quantavirt_tls::format_fingerprint(
        &identity(state)?.fingerprint(),
    ))
}

/// Destination: start the VM's QEMU waiting for an incoming migration and
/// listen for the source agent (identified by `source_cert_sha256`).
pub async fn prepare_incoming(
    state: Arc<AgentState>,
    vm_id: &str,
    source_cert_sha256: &str,
) -> Result<IncomingPrepared, String> {
    let identity = identity(&state)?;
    let cfg = &state.config.migration;
    let source_pin = parse_peer_pin(source_cert_sha256, &cfg.trusted_peers)?;

    let vm = blocking(|| state.vm_controller.get_vm(vm_id))?;
    if vm.state == VmState::Running {
        return Err(format!(
            "VM {vm_id} is already running on this host; register it stopped to receive a migration"
        ));
    }

    let server_config = hybrid::mutual_server_config(&identity, vec![source_pin])?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let listener = bind_in_range(&cfg.listen_host, cfg.port_min, cfg.port_max).await?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();

    let vm_dir = blocking(|| state.vm_controller.vm_dir(vm_id))?;
    let endpoint = local::incoming_endpoint(&vm_dir).await?;
    blocking(|| state.vm_controller.start_vm_incoming(vm_id, &endpoint.uri))?;

    let deadline = Instant::now() + Duration::from_secs(cfg.incoming_timeout_secs);
    tracing::info!(
        "VM {}: waiting for incoming migration on {}:{} from agent {} (until {}s)",
        vm_id,
        cfg.listen_host,
        port,
        quantavirt_tls::format_fingerprint(&source_pin),
        cfg.incoming_timeout_secs
    );
    tokio::spawn(run_incoming(
        state.clone(),
        vm_id.to_string(),
        listener,
        acceptor,
        endpoint,
        deadline,
    ));

    Ok(IncomingPrepared {
        port,
        cert_sha256: quantavirt_tls::format_fingerprint(&identity.fingerprint()),
        kex_group: hybrid::REQUIRED_GROUP_NAME,
        expires_in_secs: cfg.incoming_timeout_secs,
    })
}

async fn run_incoming(
    state: Arc<AgentState>,
    vm_id: String,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    endpoint: local::InEndpoint,
    deadline: Instant,
) {
    let result: Result<(u64, u64), String> = async {
        let (mut tls, group, addr) = accept_tunnel(&listener, &acceptor, deadline).await?;
        drop(listener);
        tracing::info!(
            "VM {}: incoming migration from {} over TLS 1.3, key exchange {}",
            vm_id,
            addr,
            group
        );
        let mut qemu = connect_qemu_incoming(&endpoint).await?;
        send_ready(&mut tls).await?;
        pipe(&mut tls, &mut qemu)
            .await
            .map_err(|e| format!("migration stream interrupted: {e}"))
    }
    .await;

    match result {
        Ok((received, sent)) => tracing::info!(
            "VM {}: incoming migration stream finished ({} bytes received, {} sent back)",
            vm_id,
            received,
            sent
        ),
        Err(e) => {
            tracing::error!("VM {}: incoming migration failed: {}", vm_id, e);
            // Don't leave a paused QEMU waiting for a stream that won't come.
            let st = state.clone();
            let id = vm_id.clone();
            let _ =
                tokio::task::spawn_blocking(move || st.vm_controller.vm_manager.stop_vm(&id)).await;
        }
    }
}

/// Source: authenticate the destination, then migrate the VM's QEMU into a
/// local socket and carry the stream over the hybrid PQC tunnel.
pub async fn start_outgoing(
    state: Arc<AgentState>,
    vm_id: &str,
    dest_host: &str,
    dest_port: u16,
    dest_cert_sha256: &str,
    tuning: crate::vm_launcher::MigrationTuning,
) -> Result<OutgoingStarted, String> {
    let identity = identity(&state)?;
    let cfg = &state.config.migration;
    let dest_pin = parse_peer_pin(dest_cert_sha256, &cfg.trusted_peers)?;
    let host = validate_dest_host(dest_host)?.to_string();
    if dest_port == 0 {
        return Err("invalid destination port 0".into());
    }

    let vm = blocking(|| state.vm_controller.get_vm(vm_id))?;
    if vm.state != VmState::Running {
        return Err(format!("VM {vm_id} is not running (state: {})", vm.state));
    }
    let vm_dir = blocking(|| state.vm_controller.vm_dir(vm_id))?;
    let timeout = Duration::from_secs(cfg.connect_timeout_secs);

    // 1. Nothing leaves this host until the destination has proved its
    //    identity, accepted ours, and attached its QEMU.
    let (mut tls, group) = connect_tunnel(&host, dest_port, &identity, dest_pin, timeout).await?;
    await_ready(&mut tls, timeout).await?;
    let dest = format!("{host}:{dest_port}");
    tracing::info!(
        "VM {}: migration channel to {} established over TLS 1.3, key exchange {}",
        vm_id,
        dest,
        group
    );

    // 2. Convergence and bandwidth settings, then point QEMU at the local
    //    end of the tunnel.
    {
        let st = state.clone();
        let id = vm_id.to_string();
        tokio::task::spawn_blocking(move || {
            st.vm_controller
                .vm_manager
                .set_migration_tuning(&id, &tuning)
        })
        .await
        .map_err(|e| e.to_string())??;
    }
    let out = local::bind_out(&vm_dir).await?;
    blocking(|| state.vm_controller.migrate_vm_local(vm_id, &out.uri))?;

    // 3. Carry the stream in the background; progress via migrate/status.
    let id = vm_id.to_string();
    let dest_log = dest.clone();
    tokio::spawn(async move {
        let result: Result<(u64, u64), String> = async {
            let mut qemu = tokio::time::timeout(QEMU_LOCAL_TIMEOUT, out.accept())
                .await
                .map_err(|_| "QEMU did not connect to the migration socket".to_string())?
                .map_err(|e| format!("accept from QEMU failed: {e}"))?;
            drop(out);
            pipe(&mut qemu, &mut tls)
                .await
                .map_err(|e| format!("migration stream interrupted: {e}"))
        }
        .await;
        match result {
            Ok((sent, received)) => tracing::info!(
                "VM {}: migration stream to {} finished ({} bytes sent, {} received)",
                id,
                dest_log,
                sent,
                received
            ),
            Err(e) => tracing::error!("VM {}: migration to {} failed: {}", id, dest_log, e),
        }
    });

    Ok(OutgoingStarted {
        dest,
        kex_group: group,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> Identity {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Identity::from_pem(&cert.pem(), &key.serialize_pem()).unwrap()
    }

    async fn listener_for(
        dest: &Identity,
        trusted_source: Fingerprint,
    ) -> (TcpListener, TlsAcceptor, u16) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = hybrid::mutual_server_config(dest, vec![trusted_source]).unwrap();
        (listener, TlsAcceptor::from(Arc::new(cfg)), port)
    }

    /// Bytes written by the "source QEMU" arrive intact at the "destination
    /// QEMU" (and the return path works), through both agents' tunnel code.
    #[tokio::test]
    async fn tunnel_round_trips_bytes_between_endpoints() {
        let (src, dst) = (identity(), identity());
        let (listener, acceptor, port) = listener_for(&dst, src.fingerprint()).await;

        let dest_agent = tokio::spawn(async move {
            let deadline = Instant::now() + Duration::from_secs(10);
            let (mut tls, group, _) = accept_tunnel(&listener, &acceptor, deadline).await.unwrap();
            // Stand-in for the destination QEMU's -incoming socket.
            let (mut qemu, mut agent_end) = tokio::io::duplex(16 * 1024);
            send_ready(&mut tls).await.unwrap();
            let carry = tokio::spawn(async move { pipe(&mut tls, &mut agent_end).await });
            let mut received = Vec::new();
            qemu.read_to_end(&mut received).await.unwrap();
            qemu.write_all(b"loaded").await.unwrap();
            qemu.shutdown().await.unwrap();
            drop(qemu);
            let _ = carry.await.unwrap();
            (group, received)
        });

        let (mut tls, group) = connect_tunnel(
            "127.0.0.1",
            port,
            &src,
            dst.fingerprint(),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        await_ready(&mut tls, Duration::from_secs(10))
            .await
            .unwrap();

        // Stand-in for the source QEMU writing its migration stream.
        let (mut qemu, mut agent_end) = tokio::io::duplex(16 * 1024);
        let carry = tokio::spawn(async move { pipe(&mut agent_end, &mut tls).await });
        let payload: Vec<u8> = (0..(3 * 1024 * 1024 + 17))
            .map(|i: u32| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        qemu.write_all(&payload).await.unwrap();
        qemu.shutdown().await.unwrap();
        let mut reply = Vec::new();
        qemu.read_to_end(&mut reply).await.unwrap();
        drop(qemu);
        let _ = carry.await.unwrap();

        let (dest_group, received) = dest_agent.await.unwrap();
        assert_eq!(received.len(), payload.len());
        assert!(received == payload, "payload corrupted in transit");
        assert_eq!(reply, b"loaded");
        assert_eq!(group, "X25519MLKEM768");
        assert_eq!(dest_group, "X25519MLKEM768");
    }

    /// Both ends report the hybrid ML-KEM group, and the TLS session agrees.
    #[tokio::test]
    async fn tunnel_negotiates_hybrid_mlkem_group() {
        let (src, dst) = (identity(), identity());
        let (listener, acceptor, port) = listener_for(&dst, src.fingerprint()).await;
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let (tls, group) = accept_one(&acceptor, tcp).await.unwrap();
            let session_group = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name();
            (group, session_group)
        });
        let (tls, group) = connect_tunnel(
            "127.0.0.1",
            port,
            &src,
            dst.fingerprint(),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        let client_group = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name();
        let (server_group, server_session_group) = server.await.unwrap();

        assert_eq!(group, hybrid::REQUIRED_GROUP_NAME);
        assert_eq!(server_group, hybrid::REQUIRED_GROUP_NAME);
        assert_eq!(client_group, rustls::NamedGroup::X25519MLKEM768);
        assert_eq!(server_session_group, rustls::NamedGroup::X25519MLKEM768);
    }

    /// A source agent whose certificate the destination was not told to
    /// expect is refused, and never receives READY.
    #[tokio::test]
    async fn destination_refuses_untrusted_source() {
        let (src, dst, stranger) = (identity(), identity(), identity());
        let (listener, acceptor, port) = listener_for(&dst, src.fingerprint()).await;
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            accept_one(&acceptor, tcp).await.map(|_| ())
        });

        // The stranger trusts the destination, so its own side of the TLS
        // 1.3 handshake may "complete"; the destination still refuses it.
        let client = connect_tunnel(
            "127.0.0.1",
            port,
            &stranger,
            dst.fingerprint(),
            Duration::from_secs(10),
        )
        .await;
        let server_err = server
            .await
            .unwrap()
            .expect_err("untrusted source accepted");
        assert!(
            server_err.contains(&quantavirt_tls::format_fingerprint(&stranger.fingerprint())),
            "{server_err}"
        );
        if let Ok((mut tls, _)) = client {
            assert!(await_ready(&mut tls, Duration::from_secs(5)).await.is_err());
        }
    }

    /// A destination presenting a certificate other than the pinned one is
    /// refused by the source before any migration data is sent.
    #[tokio::test]
    async fn source_refuses_untrusted_destination() {
        let (src, dst, impostor) = (identity(), identity(), identity());
        let (listener, acceptor, port) = listener_for(&impostor, src.fingerprint()).await;
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            accept_one(&acceptor, tcp).await.map(|_| ())
        });
        let err = connect_tunnel(
            "127.0.0.1",
            port,
            &src,
            dst.fingerprint(),
            Duration::from_secs(10),
        )
        .await
        .map(|_| ())
        .expect_err("impostor destination accepted");
        assert!(err.contains("pinned"), "{err}");
        assert!(server.await.unwrap().is_err());
    }

    /// A refused connection does not end the wait: the real source can still
    /// connect afterwards.
    #[tokio::test]
    async fn accept_tunnel_skips_refused_peers() {
        let (src, dst, stranger) = (identity(), identity(), identity());
        let (listener, acceptor, port) = listener_for(&dst, src.fingerprint()).await;
        let server = tokio::spawn(async move {
            let deadline = Instant::now() + Duration::from_secs(20);
            accept_tunnel(&listener, &acceptor, deadline)
                .await
                .map(|(_, g, _)| g)
        });
        let _ = connect_tunnel(
            "127.0.0.1",
            port,
            &stranger,
            dst.fingerprint(),
            Duration::from_secs(10),
        )
        .await;
        // Plain TCP junk (a port scanner) is skipped too.
        drop(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
        let (mut tls, _) = connect_tunnel(
            "127.0.0.1",
            port,
            &src,
            dst.fingerprint(),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert_eq!(server.await.unwrap().unwrap(), "X25519MLKEM768");
        tls.shutdown().await.ok();
    }

    #[tokio::test]
    async fn accept_tunnel_gives_up_at_deadline() {
        let (src, dst) = (identity(), identity());
        let (listener, acceptor, _) = listener_for(&dst, src.fingerprint()).await;
        let deadline = Instant::now() + Duration::from_millis(200);
        let err = accept_tunnel(&listener, &acceptor, deadline)
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(err.contains("deadline"), "{err}");
    }

    #[tokio::test]
    async fn bind_in_range_skips_busy_ports() {
        let first = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let busy = first.local_addr().unwrap().port();
        if busy == u16::MAX {
            return;
        }
        match bind_in_range("127.0.0.1", busy, busy.saturating_add(20)).await {
            Ok(l) => assert_ne!(l.local_addr().unwrap().port(), busy),
            // Every port in the window happened to be taken; not a failure
            // of the code under test.
            Err(e) => assert!(e.contains("no free migration port"), "{e}"),
        }
        assert!(bind_in_range("127.0.0.1", 10, 9).await.is_err());
        assert!(bind_in_range("127.0.0.1", 0, 9).await.is_err());
    }

    #[test]
    fn peer_pin_parsing_and_allow_list() {
        let a = identity().fingerprint();
        let b = identity().fingerprint();
        let a_txt = quantavirt_tls::format_fingerprint(&a);
        let b_txt = quantavirt_tls::format_fingerprint(&b);
        assert_eq!(parse_peer_pin(&a_txt, &[]).unwrap(), a);
        assert!(parse_peer_pin("tcp:10.0.0.1:4444", &[]).is_err());
        assert_eq!(
            parse_peer_pin(&a_txt, std::slice::from_ref(&a_txt)).unwrap(),
            a
        );
        let err = parse_peer_pin(&b_txt, std::slice::from_ref(&a_txt)).unwrap_err();
        assert!(err.contains("trusted_peers"), "{err}");
        assert!(parse_peer_pin(&a_txt, &["garbage".into()]).is_err());
    }

    #[test]
    fn dest_host_validation() {
        assert_eq!(validate_dest_host("10.0.0.2").unwrap(), "10.0.0.2");
        assert_eq!(
            validate_dest_host("node-2.example.com").unwrap(),
            "node-2.example.com"
        );
        assert_eq!(validate_dest_host("[2001:db8::1]").unwrap(), "2001:db8::1");
        for bad in ["", "a b", "host/path", "tcp:x;y", "a\nb", "[]"] {
            assert!(validate_dest_host(bad).is_err(), "{bad:?}");
        }
    }
}
