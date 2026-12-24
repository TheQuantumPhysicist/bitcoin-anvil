//! How the connection's bytes move: plaintext TCP or TLS, with the
//! certificate policy the user chose.
//!
//! - One sum for the legal connect states: [`ConnectMode::Plain`] or TLS
//!   with one of three certificate policies. No flag pairs.
//! - TLS is rustls over std TCP (synchronous, no async runtime); the ring
//!   crypto provider is passed explicitly, so no global install is needed
//!   (tests build many configs in one process).
//! - TOFU (trust on first use): the store's pin is read BEFORE the
//!   handshake; the verifier matches the leaf fingerprint against it, or
//!   accepts-and-records on first use. A first-use fingerprint also
//!   attempts the public-CA check, and the outcome is announced. A pin
//!   mismatch refuses the handshake loudly; the caller records the new
//!   pin only after the handshake completes.

use crate::clock::Clock;
use crate::error::{ElectrumError, Phase, PinSource};
use crate::pins::{Fingerprint, KnownHosts, server_key};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, StreamOwned};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// One connect's transport and certificate policy: the sum of the legal
/// states, chosen once by the caller.
#[derive(Debug, Clone)]
pub enum ConnectMode {
    /// Plaintext TCP: no TLS, nothing to verify.
    Plain,
    /// TLS with a certificate policy.
    Tls(CertCheck),
}

/// The TLS certificate policy (meaningful only under TLS).
#[derive(Debug, Clone)]
pub enum CertCheck {
    /// Trust on first use: the store's pin must match, and a first connect
    /// records the presented fingerprint.
    Tofu {
        /// The known-hosts file backing the store.
        known_hosts: PathBuf,
    },
    /// The presented certificate must match this fingerprint (an explicit
    /// `--cert` file); the store is neither read nor written.
    Pinned {
        /// The pinned fingerprint.
        fingerprint: Fingerprint,
        /// The pin's source, named in a mismatch refusal.
        source: PinSource,
    },
    /// No certificate verification: the session is encrypted, the server
    /// is not authenticated (the honest `--no-verify`).
    Unverified,
}

/// A first-use pin worth announcing: the fingerprint observed, and whether
/// it also passed the public-CA check (a self-signed server did not).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstUsePin {
    /// The SHA-256 fingerprint of the server certificate's DER bytes.
    pub fingerprint: Fingerprint,
    /// Whether the same certificate verified against the public roots.
    pub publicly_verified: bool,
}

/// The connection's bytes: plaintext TCP or a rustls stream over it.
pub enum Wire {
    /// The plaintext stream.
    Plain(TcpStream),
    /// The TLS stream (client connection over TCP), boxed so the two
    /// variants stay close in size.
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl core::fmt::Debug for Wire {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The streams are not dumped: a Debug of the connection names the
        // variant, nothing else.
        match self {
            Wire::Plain(_) => f.write_str("Wire::Plain"),
            Wire::Tls(_) => f.write_str("Wire::Tls"),
        }
    }
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Wire::Plain(stream) => stream.read(buf),
            Wire::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Wire::Plain(stream) => stream.write(buf),
            Wire::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Wire::Plain(stream) => stream.flush(),
            Wire::Tls(tls) => tls.flush(),
        }
    }
}

/// What the certificate verifier observed during one handshake. The
/// verifier returns placeholder rustls errors (the real cause is typed
/// here); the connect flow prefers this observation when it classifies a
/// handshake failure.
#[derive(Debug)]
enum Observation {
    /// The certificate was accepted: pin matched, or first use.
    Accepted {
        /// Set only on a TOFU first use.
        first_use: Option<FirstUsePin>,
    },
    /// The certificate did not match the pin.
    Mismatch {
        /// The pinned fingerprint.
        expected: Fingerprint,
        /// The fingerprint the server presented.
        actual: Fingerprint,
    },
}

/// Connects to `host:port` and returns the secured wire plus the
/// first-use pin notice (a TOFU first connect that recorded a pin).
pub fn connect(
    host: &str,
    port: u16,
    mode: &ConnectMode,
    timeout: Duration,
    clock: &impl Clock,
) -> Result<(Wire, Option<FirstUsePin>), ElectrumError> {
    let server = server_key(host, port);
    let deadline = deadline(timeout, clock, &server, Phase::Setup)?;
    let stream = tcp_connect(host, port, &server, deadline, clock)?;
    stream
        .set_nodelay(true)
        .map_err(|source| ElectrumError::Io {
            server: server.clone(),
            phase: Phase::Connect,
            source,
        })?;
    match mode {
        ConnectMode::Plain => Ok((Wire::Plain(stream), None)),
        ConnectMode::Tls(check) => tls_connect(host, &server, check, stream, deadline, clock),
    }
}

/// The deadline for one operation: now plus the timeout budget.
pub fn deadline(
    timeout: Duration,
    clock: &impl Clock,
    server: &str,
    phase: Phase,
) -> Result<Instant, ElectrumError> {
    clock
        .monotonic_now()
        .checked_add(timeout)
        .ok_or(ElectrumError::Timeout {
            server: server.to_owned(),
            phase,
        })
}

/// The time left to a deadline; an expired deadline is a timeout.
pub fn remaining(
    deadline: Instant,
    clock: &impl Clock,
    server: &str,
    phase: Phase,
) -> Result<Duration, ElectrumError> {
    deadline
        .checked_duration_since(clock.monotonic_now())
        .filter(|left| !left.is_zero())
        .ok_or(ElectrumError::Timeout {
            server: server.to_owned(),
            phase,
        })
}

/// Maps one I/O failure in a named phase: an expired budget to timeout, a
/// closed peer to PeerClosed, everything else to Io.
pub fn io_error(server: &str, phase: Phase, error: std::io::Error) -> ElectrumError {
    match error.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => ElectrumError::Timeout {
            server: server.to_owned(),
            phase,
        },
        ErrorKind::UnexpectedEof
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe => ElectrumError::PeerClosed {
            server: server.to_owned(),
            phase,
        },
        _ => ElectrumError::Io {
            server: server.to_owned(),
            phase,
            source: error,
        },
    }
}

/// Sets both socket timeouts to the time left before the deadline.
fn apply_deadline(
    stream: &TcpStream,
    deadline: Instant,
    clock: &impl Clock,
    server: &str,
    phase: Phase,
) -> Result<(), ElectrumError> {
    let left = remaining(deadline, clock, server, phase)?;
    stream
        .set_read_timeout(Some(left))
        .and_then(|()| stream.set_write_timeout(Some(left)))
        .map_err(|source| ElectrumError::Io {
            server: server.to_owned(),
            phase,
            source,
        })
}

impl Wire {
    /// Sets both timeouts of the stream underneath, plain or TLS.
    pub fn set_timeouts(
        &mut self,
        deadline: Instant,
        clock: &impl Clock,
        server: &str,
        phase: Phase,
    ) -> Result<(), ElectrumError> {
        match self {
            Wire::Plain(stream) => apply_deadline(stream, deadline, clock, server, phase),
            // StreamOwned's fields are public: the timeouts ride the inner
            // TCP stream, the TLS layer reads through it.
            Wire::Tls(tls) => apply_deadline(&tls.sock, deadline, clock, server, phase),
        }
    }
}

/// One TCP connect attempt per resolved address, within the deadline.
fn tcp_connect(
    host: &str,
    port: u16,
    server: &str,
    deadline: Instant,
    clock: &impl Clock,
) -> Result<TcpStream, ElectrumError> {
    let addrs: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(resolved) => resolved.collect(),
        Err(_) => {
            return Err(ElectrumError::HostUnresolved {
                server: server.to_owned(),
            });
        }
    };
    if addrs.is_empty() {
        return Err(ElectrumError::HostUnresolved {
            server: server.to_owned(),
        });
    }
    for addr in addrs {
        let left = remaining(deadline, clock, server, Phase::Connect)?;
        match TcpStream::connect_timeout(&addr, left) {
            Ok(stream) => return Ok(stream),
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => continue,
            Err(error) => return Err(io_error(server, Phase::Connect, error)),
        }
    }
    Err(ElectrumError::ConnectRefused {
        server: server.to_owned(),
    })
}

/// The TLS connect: name, config, handshake, pin bookkeeping.
fn tls_connect(
    host: &str,
    server: &str,
    check: &CertCheck,
    mut stream: TcpStream,
    deadline: Instant,
    clock: &impl Clock,
) -> Result<(Wire, Option<FirstUsePin>), ElectrumError> {
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|_| ElectrumError::InvalidServerName {
            host: host.to_owned(),
        })?;
    // The pin is prefetched (or fixed) before the handshake, so the
    // verifier callback never touches the filesystem: a store that cannot
    // be read fails the connect directly, refusing closed.
    let (expected, pin_source, store) = match check {
        CertCheck::Tofu { known_hosts } => {
            let known = KnownHosts::at(known_hosts.clone());
            let expected = known.pin_for(server)?;
            (
                expected,
                Some(PinSource::KnownHosts(known_hosts.clone())),
                Some(known),
            )
        }
        CertCheck::Pinned {
            fingerprint,
            source,
        } => (Some(*fingerprint), Some(source.clone()), None),
        CertCheck::Unverified => (None, None, None),
    };
    let (config, observation) = tls_config(check, server, expected)?;
    let mut connection =
        ClientConnection::new(Arc::new(config), server_name).map_err(|source| {
            ElectrumError::TlsSetup {
                source: Box::new(source),
            }
        })?;
    while connection.is_handshaking() {
        apply_deadline(&stream, deadline, clock, server, Phase::TlsHandshake)?;
        match connection.complete_io(&mut stream) {
            Ok(_) => {}
            Err(error) => {
                return Err(handshake_failure(
                    server,
                    error,
                    pin_source.as_ref(),
                    &observation,
                ));
            }
        }
    }
    finish_tls(connection, stream, store, server, observation)
}

/// Classifies one handshake I/O failure: a recorded pin rejection is the
/// typed mismatch, an expired budget a timeout, a closed peer a close,
/// otherwise the rustls error (or the I/O error) rides as the source.
fn handshake_failure(
    server: &str,
    error: std::io::Error,
    pin_source: Option<&PinSource>,
    observation: &Mutex<Observation>,
) -> ElectrumError {
    {
        let observed = observation.lock().expect(
            "verifier observation mutex poisoned mid-handshake: the verifier must not panic",
        );
        if let Observation::Mismatch { expected, actual } = &*observed {
            // A mismatch is only observed by a pin-governed verifier, and
            // that verifier always carries a pin source.
            let pin = pin_source
                .expect("pin mismatch without a pin source")
                .clone();
            return ElectrumError::CertMismatch {
                server: server.to_owned(),
                expected: *expected,
                actual: *actual,
                pin,
            };
        }
    }
    match error.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => ElectrumError::Timeout {
            server: server.to_owned(),
            phase: Phase::TlsHandshake,
        },
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted => {
            ElectrumError::PeerClosed {
                server: server.to_owned(),
                phase: Phase::TlsHandshake,
            }
        }
        _ => match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            Some(rustls_error) => ElectrumError::TlsHandshake {
                server: server.to_owned(),
                source: rustls_error.clone(),
            },
            None => ElectrumError::Io {
                server: server.to_owned(),
                phase: Phase::TlsHandshake,
                source: error,
            },
        },
    }
}

/// The handshake succeeded: record a TOFU first use into the store (a
/// store that cannot take the pin fails the connect, or every later
/// connect would silently re-run first use), then wrap the stream.
fn finish_tls(
    connection: ClientConnection,
    stream: TcpStream,
    store: Option<KnownHosts>,
    server: &str,
    observation: Arc<Mutex<Observation>>,
) -> Result<(Wire, Option<FirstUsePin>), ElectrumError> {
    let mut pin = None;
    {
        let observed = observation.lock().expect(
            "verifier observation mutex poisoned mid-handshake: the verifier must not panic",
        );
        if let (
            Observation::Accepted {
                first_use: Some(first_use),
            },
            Some(store),
        ) = (&*observed, store)
        {
            store.record(server, &first_use.fingerprint)?;
            pin = Some(first_use.clone());
        }
    }
    Ok((
        Wire::Tls(Box::new(StreamOwned::new(connection, stream))),
        pin,
    ))
}

/// The two certificate-matching verifiers' shared shape: the pinned
/// fingerprint (or first use) decides the identity, the standard verifier
/// still checks handshake signatures.
struct PinVerifier {
    /// The standard verifier over the public roots: handshake-signature
    /// checks and the first-use CA check.
    standard: Arc<WebPkiServerVerifier>,
    /// The normalized `host:port`, for the mismatch sentence.
    server: String,
    /// The prefetched pin, or none on first use.
    expected: Option<Fingerprint>,
    /// The cell the verifier reports its decision into.
    observation: Arc<Mutex<Observation>>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = Fingerprint::of(end_entity.as_ref());
        match self.expected {
            // Pin governs: identity is the fingerprint, no CA walk.
            Some(expected) if expected == actual => {
                self.observe(Observation::Accepted { first_use: None });
                Ok(ServerCertVerified::assertion())
            }
            Some(expected) => {
                self.observe(Observation::Mismatch { expected, actual });
                Err(mismatch_placeholder())
            }
            // First use: attempt the public-CA check for the record, then
            // accept either way (trust on first use).
            None => {
                let publicly_verified = self
                    .standard
                    .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                    .is_ok();
                self.observe(Observation::Accepted {
                    first_use: Some(FirstUsePin {
                        fingerprint: actual,
                        publicly_verified,
                    }),
                });
                Ok(ServerCertVerified::assertion())
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.standard.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.standard.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.standard.supported_verify_schemes()
    }
}

impl core::fmt::Debug for PinVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PinVerifier")
            .field("server", &self.server)
            .field("pinned", &self.expected.is_some())
            .finish_non_exhaustive()
    }
}

impl PinVerifier {
    /// Records the decision for the connect flow to classify with.
    fn observe(&self, observation: Observation) {
        let mut observed = self.observation.lock().expect(
            "verifier observation mutex poisoned mid-handshake: the verifier must not panic",
        );
        *observed = observation;
    }
}

/// The `--no-verify` verifier: any certificate is accepted, handshake
/// signatures are still checked by the standard verifier (session
/// integrity), and nothing is authenticated.
struct AcceptAnyVerifier {
    /// The standard verifier: signature checks and schemes only.
    standard: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for AcceptAnyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.standard.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.standard.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.standard.supported_verify_schemes()
    }
}

impl core::fmt::Debug for AcceptAnyVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AcceptAnyVerifier")
    }
}

/// The placeholder rustls error a pin mismatch returns: never displayed,
/// the typed mismatch in the observation cell is what the user sees.
fn mismatch_placeholder() -> rustls::Error {
    rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName)
}

/// The public roots the first-use CA check runs against.
fn public_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// Builds the TLS client configuration for one certificate policy, plus
/// the observation cell the verifier reports into.
fn tls_config(
    check: &CertCheck,
    server: &str,
    expected: Option<Fingerprint>,
) -> Result<(ClientConfig, Arc<Mutex<Observation>>), ElectrumError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let standard =
        WebPkiServerVerifier::builder_with_provider(Arc::new(public_roots()), provider.clone())
            .build()
            .map_err(|source| ElectrumError::TlsSetup {
                source: Box::new(source),
            })?;
    let observation = Arc::new(Mutex::new(Observation::Accepted { first_use: None }));
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|source| ElectrumError::TlsSetup {
            source: Box::new(source),
        })?;
    let config = match check {
        CertCheck::Tofu { known_hosts: _ }
        | CertCheck::Pinned {
            fingerprint: _,
            source: _,
        } => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier {
                standard,
                server: server.to_owned(),
                expected,
                observation: observation.clone(),
            }))
            .with_no_client_auth(),
        CertCheck::Unverified => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyVerifier { standard }))
            .with_no_client_auth(),
    };
    Ok((config, observation))
}
