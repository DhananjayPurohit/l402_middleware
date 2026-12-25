use std::{error::Error, sync::{Arc, Weak}, future::Future, pin::Pin, str::FromStr};
use tokio::sync::Mutex;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{timeout, Duration};
use tokio_socks::tcp::Socks5Stream;
use tokio_openssl::SslStream;
use tonic::transport::{Endpoint, Channel};
use tonic::metadata::MetadataValue;
use tonic::{Request, service::interceptor::InterceptedService};
use hyper_util::rt::TokioIo;
use openssl::ssl::{Ssl, SslContext, SslMethod, SslVerifyMode};
use openssl::x509::{X509, X509VerifyResult};
use hex;


use crate::lndrpc::lnrpc;
use crate::lnclient;
use crate::lnc;

/// Budget for the whole direct handshake — TCP connect and TLS together.
/// Neither gives up on its own before the OS does, minutes away, and a request
/// waits on both. One budget rather than one each, so the total stays
/// predictable for whatever guard the caller has around the request.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// How long a call waits while another one is starting the LNC session. Longer than one
/// attempt takes, but short enough that calls don't pile up while a node is offline.
const LNC_SETUP_WAIT: Duration = Duration::from_secs(90);

// ---- TLS stream wrappers for custom connectors -----------------------------------------

trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}

struct TlsStreamWrapper(SslStream<tokio::net::TcpStream>);

impl AsyncRead for TlsStreamWrapper {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsStreamWrapper {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }
    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }
    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

// Macaroon interceptor: injects the macaroon header into every request.
#[derive(Clone)]
struct MacaroonInterceptor {
    macaroon: MetadataValue<tonic::metadata::Ascii>,
}

impl tonic::service::Interceptor for MacaroonInterceptor {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, tonic::Status> {
        req.metadata_mut().insert("macaroon", self.macaroon.clone());
        Ok(req)
    }
}

// ---- Convenience type alias for the intercepted client ---------------------------------

type LndLightningClient =
    lnrpc::lightning_client::LightningClient<InterceptedService<Channel, MacaroonInterceptor>>;

// ---- LND connection types --------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct LNDOptions {
    /// LND address (required for traditional, not used for LNC)
    pub address: Option<String>,
    /// Macaroon file path (required for traditional, not needed for LNC)
    pub macaroon_file: Option<String>,
    /// Cert file path (required for traditional, not needed for LNC)
    pub cert_file: Option<String>,
    /// SOCKS5 proxy (optional, for traditional connection only)
    /// Format: "host:port" (e.g., "127.0.0.1:9050" for Tor)
    /// REQUIRED for Tor .onion addresses (DNS resolution needs Tor)
    /// Optional for regular addresses (useful for privacy, bypassing restrictions, or testing)
    pub socks5_proxy: Option<String>,
    /// LNC pairing phrase (base64-encoded JSON or mnemonic) - use this for LNC connection
    pub lnc_pairing_phrase: Option<String>,
    /// Override default mailbox server (optional, for LNC only)
    pub lnc_mailbox_server: Option<String>,
}

enum LNDConnectionType {
    /// Standard direct TLS or SOCKS5 connection — fully initialised LightningClient
    Traditional(Arc<Mutex<LndLightningClient>>),
    /// LNC mailbox connection — started by the first call, and again after it was lost
    LNC {
        mailbox: Arc<Mutex<lnc::LNCMailbox>>,
        session: Arc<Mutex<Option<LncSession>>>,
        pairing_phrase: String,
        mailbox_server: String,
    },
}

/// An LNC session and the gRPC client that runs on it.
struct LncSession {
    client: LndLightningClient,
    /// The gRPC transport holds the only strong reference, and drops it when the session ends.
    connection: Weak<Mutex<lnc::MailboxConnection>>,
}

impl LncSession {
    fn has_ended(&self) -> bool {
        self.connection.strong_count() == 0
    }
}

pub struct LNDWrapper {
    connection: LNDConnectionType,
}

// ---- Clone for LNDConnectionType -------------------------------------------------------

// Implement Clone for LNDConnectionType
impl Clone for LNDConnectionType {
    fn clone(&self) -> Self {
        match self {
            LNDConnectionType::Traditional(c) => LNDConnectionType::Traditional(Arc::clone(c)),
            LNDConnectionType::LNC { mailbox, session, pairing_phrase, mailbox_server } => {
                LNDConnectionType::LNC {
                    mailbox: Arc::clone(mailbox),
                    session: Arc::clone(session),
                    pairing_phrase: pairing_phrase.clone(),
                    mailbox_server: mailbox_server.clone(),
                }
            }
        }
    }
}

// ---- Helper: TLS settings from a PEM cert file -----------------------------------------

/// Verify errors from openssl/x509_vfy.h that the openssl crate has no names for.
const X509_V_ERR_HOSTNAME_MISMATCH: i32 = 62;
const X509_V_ERR_IP_ADDRESS_MISMATCH: i32 = 64;

/// How to recognize the node: by the certificate the operator configured.
struct NodeTls {
    context: SslContext,
    certificate: X509,
}

impl NodeTls {
    fn load(cert_file: &str) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let cert_data = std::fs::read(cert_file)
            .map_err(|e| format!("Failed to read cert file: {}", e))?;
        let certificate = X509::from_pem(&cert_data)
            .map_err(|e| format!("Failed to parse cert: {}", e))?;
        Self::new(certificate)
    }

    fn new(certificate: X509) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let mut context = SslContext::builder(SslMethod::tls_client())
            .map_err(|e| format!("Failed to create SSL context: {}", e))?;
        let mut store = openssl::x509::store::X509StoreBuilder::new()
            .map_err(|e| format!("Failed to create cert store: {}", e))?;
        store.add_cert(certificate.clone())
            .map_err(|e| format!("Failed to add cert: {}", e))?;
        context.set_verify_cert_store(store.build())
            .map_err(|e| format!("Failed to set cert store: {}", e))?;
        Ok(Self { context: context.build(), certificate })
    }

    /// TLS for one connection to `host`, which the node's certificate has to be issued for.
    ///
    /// The configured certificate itself is accepted for any host. lnd signs its own, and it
    /// is often reached at an address that isn't in there, such as an onion address.
    fn session(&self, host: &str) -> Result<Ssl, openssl::error::ErrorStack> {
        let mut ssl = Ssl::new(&self.context)?;
        ssl.set_hostname(host)?;
        match host.parse() {
            Ok(ip) => ssl.param_mut().set_ip(ip)?,
            Err(_) => ssl.param_mut().set_host(host)?,
        }
        let configured = self.certificate.clone();
        ssl.set_verify_callback(SslVerifyMode::PEER, move |valid, check| {
            let wrong_host = matches!(
                check.error().as_raw(),
                X509_V_ERR_HOSTNAME_MISMATCH | X509_V_ERR_IP_ADDRESS_MISMATCH
            );
            let accepted = wrong_host
                && check.current_cert().is_some_and(|cert| *cert == *configured);
            if accepted {
                check.set_error(X509VerifyResult::OK);
            }
            valid || accepted
        });
        Ok(ssl)
    }

    /// The TLS handshake over `stream` with the node at `host`.
    async fn connect<S>(&self, host: &str, stream: S) -> std::io::Result<SslStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut tls = SslStream::new(self.session(host)?, stream)?;
        let done = Pin::new(&mut tls).connect().await;
        done.map_err(|error| match tls.ssl().verify_result() {
            X509VerifyResult::OK => std::io::Error::other(error),
            // OpenSSL's own error doesn't say why.
            reason => std::io::Error::other(format!("node certificate refused: {}", reason)),
        })?;
        Ok(tls)
    }
}

/// What led to `error`. tonic's own text is just "transport error".
fn root_cause(error: &dyn Error) -> String {
    let mut cause = error.to_string();
    let mut next = error.source();
    while let Some(error) = next {
        cause = error.to_string();
        next = error.source();
    }
    cause
}

// ---- Helper: build LightningClient from a Channel + macaroon ---------------------------

fn make_lightning_client(
    channel: Channel,
    macaroon_hex: String,
) -> Result<LndLightningClient, Box<dyn Error + Send + Sync>> {
    let macaroon_value = MetadataValue::from_str(&macaroon_hex)
        .map_err(|e| format!("Invalid macaroon metadata: {}", e))?;
    Ok(lnrpc::lightning_client::LightningClient::with_interceptor(
        channel,
        MacaroonInterceptor { macaroon: macaroon_value },
    ))
}

// ---- LNDWrapper implementation ---------------------------------------------------------

impl LNDWrapper {
    pub async fn new_client(
        ln_client_config: &lnclient::LNClientConfig,
    ) -> Result<Arc<Mutex<dyn lnclient::LNClient>>, Box<dyn Error + Send + Sync>> {
        let lnd_options = ln_client_config
            .lnd_config
            .clone()
            .ok_or("LN_CLIENT_TYPE is LND but lnd_config is missing")?;
        
        // Check if LNC pairing phrase is provided. A variable that is set but empty isn't one.
        let pairing_phrase = lnd_options.lnc_pairing_phrase.as_deref()
            .filter(|phrase| !phrase.trim().is_empty());
        let connection = if let Some(pairing_phrase) = pairing_phrase {
            // Use LNC connection
            Self::connect_lnc(pairing_phrase, &lnd_options).await?
        } else {
            // Use traditional connection
            Self::connect_traditional(&lnd_options).await?
        };
        Ok(Arc::new(Mutex::new(LNDWrapper { connection })))
    }

    // ------ Traditional (direct TLS or SOCKS5) ------------------------------------------

    async fn connect_traditional(
        lnd_options: &LNDOptions,
    ) -> Result<LNDConnectionType, Box<dyn Error + Send + Sync>> {
        // Validate required fields for traditional connection
        let address = lnd_options.address.as_ref()
            .ok_or("LND_ADDRESS is required for traditional connection")?;
        let cert = lnd_options.cert_file.as_ref()
            .ok_or("CERT_FILE_PATH is required for traditional connection")?;
        let macaroon = lnd_options.macaroon_file.as_ref()
            .ok_or("MACAROON_FILE_PATH is required for traditional connection")?;
        
        // Parse the port from the LNDOptions address, assuming the format is "host:port"
        let parts: Vec<&str> = address.split(':').collect();
        if parts.len() != 2 {
            return Err(format!(
                "Invalid address format. Expected 'host:port', but got '{}'. \
                For Tor .onion addresses, use format like 'youronionaddress.onion:10009'",
                address
            ).into());
        }
        let host = parts[0].to_string();
        let port: u32 = parts[1].parse()
            .map_err(|_| "Port is not a valid u32")?;

        let channel = if let Some(proxy_addr) = &lnd_options.socks5_proxy {
            println!("Connecting to LND via SOCKS5 proxy {} -> {}:{}", proxy_addr, host, port);
            Self::connect_channel_socks5(host.clone(), port, cert.clone(), proxy_addr.clone()).await?
        } else {
            println!("Connecting to LND directly at {}:{}", host, port);
            Self::connect_channel_direct(host.clone(), port, cert.clone()).await?
        };

        let macaroon_data = std::fs::read(macaroon)
            .map_err(|e| format!("Failed to read macaroon file: {}", e))?;
        let macaroon_hex = hex::encode(&macaroon_data);
        let client = make_lightning_client(channel, macaroon_hex)?;
        println!("\u{2713} LND gRPC channel ready");
        Ok(LNDConnectionType::Traditional(Arc::new(Mutex::new(client))))
    }

    /// Direct TLS connection using OpenSSL (no proxy).
    async fn connect_channel_direct(
        host: String,
        port: u32,
        cert_file: String,
    ) -> Result<Channel, Box<dyn Error + Send + Sync>> {
        let node_tls = Arc::new(NodeTls::load(&cert_file)?);
        let target_host = host.clone();
        let connector = tower::service_fn(move |_uri: http::Uri| {
            let host = target_host.clone();
            let port = port;
            let node_tls = Arc::clone(&node_tls);
            async move {
                let target = format!("{}:{}", host, port);
                timeout(CONNECT_TIMEOUT, async {
                    let tcp = tokio::net::TcpStream::connect(&target)
                        .await
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
                    let tls = node_tls.connect(&host, tcp).await?;
                    Ok::<_, std::io::Error>(TokioIo::new(Box::pin(TlsStreamWrapper(tls)) as Pin<Box<dyn AsyncReadWrite + Send>>))
                })
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("handshake with {} timed out", target),
                    )
                })?
            }
        });
        let channel = Endpoint::from_str(&format!("https://{}:{}", host, port))
            .map_err(|e| format!("Invalid endpoint: {}", e))?
            .connect_with_connector(connector)
            .await
            .map_err(|e| format!("Failed to connect to LND: {}", root_cause(&e)))?;
        Ok(channel)
    }

    /// SOCKS5 proxied TLS connection.
    async fn connect_channel_socks5(
        host: String,
        port: u32,
        cert_file: String,
        proxy_addr: String,
    ) -> Result<Channel, Box<dyn Error + Send + Sync>> {
        let proxy_parts: Vec<&str> = proxy_addr.split(':').collect();
        if proxy_parts.len() != 2 {
            return Err("Invalid proxy address format, expected 'host:port'".into());
        }
        let proxy_host = proxy_parts[0].to_string();
        let proxy_port: u16 = proxy_parts[1].parse()
            .map_err(|_| "Proxy port is not a valid u16")?;

        println!("Verifying SOCKS5 proxy at {}:{}...", proxy_host, proxy_port);
        match timeout(
            Duration::from_secs(5),
            tokio::net::TcpStream::connect(format!("{}:{}", proxy_host, proxy_port)),
        ).await {
            Ok(Ok(_)) => println!("\u{2713} SOCKS5 proxy is accessible"),
            Ok(Err(e)) => return Err(format!("Cannot connect to SOCKS5 proxy: {}", e).into()),
            Err(_) => return Err(format!("SOCKS5 proxy at {}:{} not responding", proxy_host, proxy_port).into()),
        }

        let node_tls = Arc::new(NodeTls::load(&cert_file)?);
        let target_host = host.clone();
        let connector = tower::service_fn(move |_uri: http::Uri| {
            let host = target_host.clone();
            let port = port;
            let node_tls = Arc::clone(&node_tls);
            let proxy_host = proxy_host.clone();
            let proxy_port = proxy_port;
            async move {
                let target = format!("{}:{}", host, port);
                println!("Connecting via SOCKS5 {}:{} -> {}", proxy_host, proxy_port, target);
                let socks_stream = timeout(
                    Duration::from_secs(30),
                    Socks5Stream::connect((proxy_host.as_str(), proxy_port), target.as_str()),
                ).await
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "SOCKS5 timed out"))?
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
                let tcp = socks_stream.into_inner();
                // Same 30s as the proxy leg above: Tor is slow, but not endless.
                let tls = timeout(Duration::from_secs(30), node_tls.connect(&host, tcp))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "TLS handshake through SOCKS5 timed out",
                        )
                    })??;
                Ok::<_, std::io::Error>(TokioIo::new(Box::pin(TlsStreamWrapper(tls)) as Pin<Box<dyn AsyncReadWrite + Send>>))
            }
        });
        let channel = Endpoint::from_str(&format!("https://{}:{}", host, port))
            .map_err(|e| format!("Invalid endpoint: {}", e))?
            .connect_with_connector(connector)
            .await
            .map_err(|e| format!("Failed to connect through SOCKS5: {}", root_cause(&e)))?;
        Ok(channel)
    }

    // ------ LNC mailbox connection -----------------------------------------------------
    async fn connect_lnc(
        pairing_phrase: &str,
        lnd_options: &LNDOptions,
    ) -> Result<LNDConnectionType, Box<dyn Error + Send + Sync>> {
        let pairing_phrase = pairing_phrase.trim();
        
        // Check if it's a hex string (pairing_secret) or mnemonic phrase
        // Pairing_secret is 14 bytes, so 28 hex characters
        // Mnemonics are 10 words separated by spaces
        let trimmed = pairing_phrase.trim();
        let is_hex = trimmed.chars().all(|c| c.is_ascii_hexdigit());

        let pairing_data = if is_hex {
            // Never log `trimmed` — it is the raw LNC pairing entropy.
            eprintln!("Detected entropy hex format, parsing directly...");
            // It's a hex string - use entropy directly
            lnc::parse_pairing_phrase_from_entropy(trimmed)?
        } else {
            eprintln!("Detected mnemonic phrase format, parsing...");
            // It's a mnemonic phrase - derive from mnemonic
            lnc::parse_pairing_phrase(trimmed)?
        };
        
        // Use provided mailbox server or default from pairing data
        let mailbox_server = lnd_options.lnc_mailbox_server.clone()
            .unwrap_or_else(|| pairing_data.mailbox_server.clone());
        
        // Create mailbox (don't connect yet - will connect lazily when needed)
        let mailbox = lnc::LNCMailbox::new(pairing_data, Some(mailbox_server.clone()))?;
        
        // Store the mailbox and prepare for client reuse
        Ok(LNDConnectionType::LNC {
            mailbox: Arc::new(Mutex::new(mailbox)),
            session: Arc::new(Mutex::new(None)),
            pairing_phrase: pairing_phrase.to_string(),
            mailbox_server,
        })
    }

    /// Add invoice through LNC mailbox connection using proper gRPC client.
    async fn add_invoice_via_lnc(
        mailbox: &Arc<Mutex<lnc::LNCMailbox>>,
        session: &Arc<Mutex<Option<LncSession>>>,
        invoice: lnrpc::Invoice,
    ) -> Result<lnrpc::AddInvoiceResponse, Box<dyn Error + Send + Sync>> {
        // Calls run side by side on one session, so no lock is held while waiting for this one.
        let mut client = Self::lnc_client(mailbox, session).await?;
        // MacaroonInterceptor (baked into the client at setup time) handles auth — no manual insert needed.
        client.add_invoice(Request::new(invoice)).await
            .map(|response| response.into_inner())
            .map_err(|e| format!("gRPC call failed: {}", e).into())
    }

    /// The client of the current LNC session. Starts a session if there is none or it has ended.
    async fn lnc_client(
        mailbox: &Arc<Mutex<lnc::LNCMailbox>>,
        session: &Arc<Mutex<Option<LncSession>>>,
    ) -> Result<LndLightningClient, Box<dyn Error + Send + Sync>> {
        let mailbox = Arc::clone(mailbox);
        let session = Arc::clone(session);
        // In a task of its own, so that a caller that gives up doesn't throw away a half
        // finished handshake. The next caller gets the session.
        tokio::spawn(async move {
            // Holding the lock during the handshake keeps other callers from starting a second one.
            let mut session = timeout(LNC_SETUP_WAIT, session.lock()).await
                .map_err(|_| "Timeout waiting for the LNC session")?;
            if let Some(current) = session.as_ref().filter(|current| !current.has_ended()) {
                return Ok(current.client.clone());
            }
            *session = None;
            let started = Self::setup_lnc_client(&mailbox).await?;
            let client = started.client.clone();
            *session = Some(started);
            Ok(client)
        })
        .await
        .map_err(|e| format!("LNC session setup failed: {}", e))?
    }

    /// A gRPC channel over an LNC connection. The channel is the only one to hold on to the
    /// connection, and drops it when either of them ends.
    async fn lnc_channel(
        connection: Arc<Mutex<lnc::MailboxConnection>>,
    ) -> Result<Channel, Box<dyn Error + Send + Sync>> {
        // Create a connector using tower::service_fn that routes gRPC over the LNC mailbox stream.
        // tonic calls it again when the connection is lost, but that takes a new handshake.
        let mut connection = Some(connection);
        let connector = tower::service_fn(move |_uri: http::Uri| {
            let connection = connection.take();
            async move {
                match connection {
                    Some(connection) => Ok(TokioIo::new(MailboxConnectionWrapper { connection })),
                    None => Err(std::io::Error::new(
                        std::io::ErrorKind::NotConnected,
                        "the LNC session has ended",
                    )),
                }
            }
        });

        // Create a tonic channel using the mailbox as transport
        Endpoint::from_static("http://localhost:10009")
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(10))
            .connect_with_connector(connector)
            .await
            .map_err(|e| format!("Failed to create gRPC channel: {}", e).into())
    }

    /// Setup a new LNC client connection.
    async fn setup_lnc_client(
        mailbox: &Arc<Mutex<lnc::LNCMailbox>>,
    ) -> Result<LncSession, Box<dyn Error + Send + Sync>> {
        let (connection, auth_data) = {
            let mut mailbox = mailbox.lock().await;
            (mailbox.connect_to_mailbox().await?, mailbox.auth_data.clone())
        };
        let http2_ready = Arc::clone(&connection.lock().await.http2_ready);
        let session_connection = Arc::downgrade(&connection);
        let channel = Self::lnc_channel(connection).await?;

        // Wait for HTTP/2 SETTINGS exchange to complete
        eprintln!("⏳ Waiting for HTTP/2 SETTINGS exchange...");
        let start = std::time::Instant::now();
        while !*http2_ready.lock().await {
            if start.elapsed() > Duration::from_secs(5) {
                return Err("Timeout waiting for HTTP/2 SETTINGS exchange".into());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        eprintln!("✅ HTTP/2 SETTINGS exchange complete, proceeding with GetInfo");

        // Build LightningClient with macaroon baked into the interceptor.
        // Fail fast here rather than silently injecting an empty macaroon on every RPC.
        let macaroon_hex = auth_data
            .as_deref()
            .and_then(|s| s.strip_prefix("Macaroon: "))
            .ok_or("LNC auth_data missing or has no 'Macaroon: ' prefix after handshake")?
            .to_string();
        let client = make_lightning_client(channel, macaroon_hex)?;

        // Test connection with GetInfo
        eprintln!("📤 Establishing connection with GetInfo...");
        let mut get_info_client = client.clone();
        let get_info = get_info_client.get_info(Request::new(lnrpc::GetInfoRequest {}));
        match timeout(CONNECT_TIMEOUT, get_info).await {
            Ok(Ok(info_response)) => eprintln!("✅ Connection established! Node: {}", info_response.get_ref().alias),
            Ok(Err(e)) => {
                eprintln!("❌ GetInfo failed: {}", e);
                return Err(format!("Failed to establish connection: {}", e).into());
            }
            Err(_) => return Err("Failed to establish connection: GetInfo timed out".into()),
        }

        Ok(LncSession { client, connection: session_connection })
    }
}

// ---- LNClient trait implementation for LNDWrapper -------------------------------------

impl lnclient::LNClient for LNDWrapper {
    fn add_invoice(
        &self,
        invoice: lnrpc::Invoice,
    ) -> Pin<Box<dyn Future<Output = Result<lnrpc::AddInvoiceResponse, Box<dyn Error + Send + Sync>>> + Send>> {
        let connection = self.connection.clone();
        Box::pin(async move {
            match connection {
                LNDConnectionType::Traditional(client_arc) => {
                    // Clones share the connection, which carries many calls at once.
                    let mut client = client_arc.lock().await.clone();
                    client.add_invoice(Request::new(invoice)).await
                        .map(|r| r.into_inner())
                        .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })
                }
                LNDConnectionType::LNC { mailbox, session, .. } => {
                    Self::add_invoice_via_lnc(&mailbox, &session, invoice).await
                }
            }
        })
    }

    fn lookup_invoice(
        &self,
        payment_hash: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Vec<u8>>, Box<dyn Error + Send + Sync>>> + Send>>
    {
        let connection = self.connection.clone();
        Box::pin(async move {
            match connection {
                LNDConnectionType::Traditional(client_arc) => {
                    // Clones share the connection, which carries many calls at once.
                    let mut client = client_arc.lock().await.clone();
                    let request = lnrpc::PaymentHash {
                        r_hash: payment_hash,
                        ..Default::default()
                    };
                    match client.lookup_invoice(Request::new(request)).await {
                        Ok(resp) => {
                            let invoice = resp.into_inner();
                            // InvoiceState: 0=OPEN, 1=SETTLED, 2=CANCELED, 3=ACCEPTED
                            if invoice.state == 1 {
                                Ok(Some(invoice.r_preimage))
                            } else {
                                Ok(None)
                            }
                        }
                        Err(status) if status.code() == tonic::Code::NotFound => Ok(None),
                        Err(e) => Err(Box::new(e) as Box<dyn Error + Send + Sync>),
                    }
                }
                // The LNC mailbox transport doesn't expose LookupInvoice.
                LNDConnectionType::LNC { .. } => Err(
                    "Auto-detect is not supported over the LNC mailbox (no LookupInvoice)".into(),
                ),
            }
        })
    }
}

// ---- MailboxConnectionWrapper ---------------------------------------------------------

/// Wrapper around Arc<Mutex<MailboxConnection>> that implements AsyncRead + AsyncWrite for tonic transport
struct MailboxConnectionWrapper {
    connection: Arc<Mutex<lnc::MailboxConnection>>,
}

impl AsyncRead for MailboxConnectionWrapper {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.connection.try_lock() {
            Ok(mut conn) => Pin::new(&mut *conn).poll_read(cx, buf),
            Err(_) => {
                // Park rather than spin: wake the task once the lock holder releases.
                let conn = Arc::clone(&self.connection);
                let waker = cx.waker().clone();
                tokio::spawn(async move { drop(conn.lock().await); waker.wake(); });
                std::task::Poll::Pending
            }
        }
    }
}

impl AsyncWrite for MailboxConnectionWrapper {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.connection.try_lock() {
            Ok(mut conn) => Pin::new(&mut *conn).poll_write(cx, buf),
            Err(_) => {
                let conn = Arc::clone(&self.connection);
                let waker = cx.waker().clone();
                tokio::spawn(async move { drop(conn.lock().await); waker.wake(); });
                std::task::Poll::Pending
            }
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.connection.try_lock() {
            Ok(mut conn) => Pin::new(&mut *conn).poll_flush(cx),
            Err(_) => {
                let conn = Arc::clone(&self.connection);
                let waker = cx.waker().clone();
                tokio::spawn(async move { drop(conn.lock().await); waker.wake(); });
                std::task::Poll::Pending
            }
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.connection.try_lock() {
            Ok(mut conn) => Pin::new(&mut *conn).poll_shutdown(cx),
            Err(_) => {
                let conn = Arc::clone(&self.connection);
                let waker = cx.waker().clone();
                tokio::spawn(async move { drop(conn.lock().await); waker.wake(); });
                std::task::Poll::Pending
            }
        }
    }
}

#[cfg(test)]
mod lnc_tests {
    use super::*;

    #[tokio::test]
    async fn blank_or_short_pairing_secret_is_rejected() {
        // "" is what env::var("LNC_PAIRING_PHRASE").ok() yields for a set-but-blank variable.
        for (phrase, error) in [("", "LND_ADDRESS"), ("  ", "LND_ADDRESS"), ("00", "pairing secret")] {
            let config = lnclient::LNClientConfig {
                ln_client_type: "LND".to_string(),
                lnd_config: Some(LNDOptions {
                    address: None,
                    macaroon_file: None,
                    cert_file: None,
                    socks5_proxy: None,
                    lnc_pairing_phrase: Some(phrase.to_string()),
                    lnc_mailbox_server: Some("mailbox.example:443".to_string()),
                }),
                lnurl_config: None,
                nwc_config: None,
                cln_config: None,
                bolt12_config: None,
                eclair_config: None,
                root_key: vec![7u8; 32],
            };
            let result = LNDWrapper::new_client(&config).await.map(|_| ());
            let message = result.expect_err("accepted as a pairing secret").to_string();
            assert!(message.contains(error), "{phrase:?}: {message}");
        }
    }

    // The relay keeps the sockets open, so nothing but the silence tells that the node is gone.
    #[tokio::test]
    async fn session_without_a_node_fails_the_call_and_is_replaced() {
        let relay = lnc::tests::silent_relay().await;
        let mut mailbox = lnc::tests::test_mailbox(relay);
        let connection = mailbox.connect_without_node().await;
        let dead = LncSession {
            connection: Arc::downgrade(&connection),
            client: {
                let channel = LNDWrapper::lnc_channel(connection).await.unwrap();
                make_lightning_client(channel, "00".to_string()).unwrap()
            },
        };
        let mailbox = Arc::new(Mutex::new(mailbox));
        let session = Arc::new(Mutex::new(Some(dead)));
        let add_invoice = || async {
            let call = LNDWrapper::add_invoice_via_lnc(&mailbox, &session, lnrpc::Invoice::default());
            timeout(Duration::from_secs(20), call).await.expect("the call hangs").unwrap_err().to_string()
        };

        let first = add_invoice().await;
        assert!(first.contains("gRPC call failed"), "{first}");
        // This one tries to connect, which the silent relay doesn't answer either.
        let next = add_invoice().await;
        assert!(next.contains("No LNC session"), "{next}");
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;
    use openssl::{asn1::Asn1Time, bn::BigNum, hash::MessageDigest, pkey::{PKey, Private}, rsa::Rsa};
    use openssl::x509::{extension::{BasicConstraints, SubjectAlternativeName}, X509Name};

    type Identity = (X509, PKey<Private>);

    /// A certificate for `hosts`, signed by `issuer` or by itself.
    fn certificate(name: &str, hosts: &[&str], issuer: Option<&Identity>) -> Identity {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut subject = X509Name::builder().unwrap();
        subject.append_entry_by_text("CN", name).unwrap();
        let subject = subject.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap()).unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(issuer.map_or(&subject, |(ca, _)| ca.subject_name())).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        cert.set_pubkey(&key).unwrap();
        if issuer.is_none() {
            cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap()).unwrap();
        }
        if !hosts.is_empty() {
            let mut names = SubjectAlternativeName::new();
            for host in hosts {
                if host.parse::<std::net::IpAddr>().is_ok() { names.ip(host) } else { names.dns(host) };
            }
            let names = names.build(&cert.x509v3_context(issuer.map(|(ca, _)| &**ca), None)).unwrap();
            cert.append_extension(names).unwrap();
        }
        cert.sign(issuer.map_or(&key, |(_, key)| key), MessageDigest::sha256()).unwrap();
        (cert.build(), key)
    }

    /// The node's side of a TLS handshake.
    async fn serve(stream: impl AsyncRead + AsyncWrite + Unpin, node: Identity) {
        let mut context = SslContext::builder(SslMethod::tls_server()).unwrap();
        context.set_certificate(&node.0).unwrap();
        context.set_private_key(&node.1).unwrap();
        let mut tls = SslStream::new(Ssl::new(&context.build()).unwrap(), stream).unwrap();
        let _ = Pin::new(&mut tls).accept().await;
    }

    /// Whether a client that has `configured` accepts a node at `host` that presents `node`.
    async fn accepts(configured: &Identity, host: &str, node: &Identity) -> bool {
        let (client, server) = tokio::io::duplex(16 * 1024);
        tokio::spawn(serve(server, node.clone()));
        let tls = NodeTls::new(configured.0.clone()).unwrap().connect(host, client).await;
        tls.is_ok_and(|tls| tls.ssl().verify_result() == X509VerifyResult::OK)
    }

    #[tokio::test]
    async fn node_certificate_has_to_match_the_address() {
        let ca = certificate("Example CA", &[], None);
        let node = certificate("node", &["lnd.example.com", "10.0.0.5"], Some(&ca));
        assert!(accepts(&ca, "lnd.example.com", &node).await);
        assert!(accepts(&ca, "10.0.0.5", &node).await);
        assert!(!accepts(&ca, "other.example.com", &node).await);
        assert!(!accepts(&ca, "10.0.0.6", &node).await);
    }

    #[tokio::test]
    async fn configured_certificate_is_accepted_at_any_address() {
        let node = certificate("lnd autogenerated cert", &["localhost", "127.0.0.1"], None);
        for host in ["localhost", "127.0.0.1", "0.0.0.0", "abcdef.onion"] {
            assert!(accepts(&node, host, &node).await, "{host}");
        }
        // The exception is for this one certificate, not for others it has signed.
        let other = certificate("other", &["other.example.com"], Some(&node));
        assert!(!accepts(&node, "abcdef.onion", &other).await);
        let stranger = certificate("lnd autogenerated cert", &["localhost"], None);
        assert!(!accepts(&node, "localhost", &stranger).await);
    }

    #[tokio::test]
    async fn error_says_that_the_certificate_does_not_match() {
        let ca = certificate("Example CA", &[], None);
        let node = certificate("node", &["lnd.example.com"], Some(&ca));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port().into();
        tokio::spawn(async move { serve(listener.accept().await.unwrap().0, node).await });

        let ca_file = std::env::temp_dir().join(format!("l402-{}.pem", uuid::Uuid::new_v4()));
        std::fs::write(&ca_file, ca.0.to_pem().unwrap()).unwrap();
        let path = ca_file.to_str().unwrap().to_string();
        let result = LNDWrapper::connect_channel_direct("127.0.0.1".to_string(), port, path).await;
        std::fs::remove_file(&ca_file).unwrap();
        let error = result.unwrap_err().to_string();
        assert!(error.contains("node certificate refused: IP address mismatch"), "{error}");
    }
}

#[cfg(test)]
mod direct_tests {
    use super::*;
    use crate::lnclient::LNClient;

    #[tokio::test]
    async fn pending_calls_leave_the_client_to_others() {
        // Connecting works, but nobody answers.
        let node = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", node.local_addr().unwrap());
        let channel = Endpoint::from_shared(url).unwrap().connect_lazy();
        let client = Arc::new(Mutex::new(make_lightning_client(channel, String::new()).unwrap()));
        let lnd = LNDWrapper { connection: LNDConnectionType::Traditional(Arc::clone(&client)) };

        let invoice = tokio::spawn(lnd.add_invoice(Default::default()));
        let lookup = tokio::spawn(lnd.lookup_invoice(vec![0; 32]));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!invoice.is_finished() && !lookup.is_finished());
        assert!(client.try_lock().is_ok(), "everyone else waits for these calls");
    }
}
