use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use hickory_resolver::TokioResolver;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::RootCertStore;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

pub struct TimingResult {
    pub dns_lookup: Duration,
    pub tcp_connect: Duration,
    pub tls_handshake: Option<Duration>,
    pub tls_info: Option<TlsInfo>,
    pub ttfb: Duration,
    pub content_transfer: Duration,
    pub total: Duration,
    pub status_code: u16,
    pub ip_address: IpAddr,
    pub body_size: u64,
    pub http_version: String,
}

#[derive(Debug)]
pub struct TlsInfo {
    pub protocol_version: String,
    pub cipher_suite: String,
    pub peer_certificates: Vec<rustls::pki_types::CertificateDer<'static>>,
}

/// Parse target into (host, port, is_https, request_path).
pub fn parse_target(target: &str) -> Result<(String, u16, bool, String)> {
    let has_scheme = target.starts_with("http://") || target.starts_with("https://");

    if has_scheme {
        let url = url::Url::parse(target).context("Invalid URL")?;
        let host = url.host_str().context("URL has no host")?.to_string();
        let is_https = url.scheme() == "https";
        let port = url.port().unwrap_or(if is_https { 443 } else { 80 });
        let path = url.path();
        let query = url.query().map(|q| format!("?{}", q)).unwrap_or_default();
        let request_path = if path.is_empty() {
            "/".to_string()
        } else {
            format!("{}{}", path, query)
        };
        Ok((host, port, is_https, request_path))
    } else {
        let host = target.trim().to_string();
        Ok((host, 443, true, "/".to_string()))
    }
}

/// Print a progress line to stderr. Uses \r to overwrite the same line.
fn progress(msg: &str) {
    eprint!("\r\x1b[K  {}", msg);
}

/// Perform a full timing analysis of an HTTP(S) request.
pub async fn measure(target: &str, http_method: &str) -> Result<TimingResult> {
    let (host, port, is_https, request_path) = parse_target(target)?;

    // --- Phase 1: DNS ---
    progress(&format!("Resolving DNS for {}...", host));
    let t0 = Instant::now();
    let ip = dns_lookup(&host).await?;
    let dns_lookup = t0.elapsed();
    progress(&format!("DNS resolved -> {} ({:.1}ms)", ip, dns_lookup.as_secs_f64() * 1000.0));

    // --- Phase 2: TCP connect ---
    progress(&format!("Connecting to {}:{}...", ip, port));
    let addr = std::net::SocketAddr::new(ip, port);
    let t1 = Instant::now();
    let tcp_stream = TcpStream::connect(addr).await?;
    let tcp_connect = t1.elapsed();
    progress(&format!("TCP connected ({:.1}ms)", tcp_connect.as_secs_f64() * 1000.0));

    let total_start = Instant::now();

    if is_https {
        // --- Phase 3: TLS handshake ---
        progress("Performing TLS handshake...");
        let tls_config = build_tls_config();
        let connector = TlsConnector::from(tls_config);
        let server_name = ServerName::try_from(host.clone())
            .map_err(|e| anyhow::anyhow!("Invalid server name: {}", e))?;

        let t2 = Instant::now();
        let tls_stream = connector.connect(server_name, tcp_stream).await?;
        let tls_handshake = t2.elapsed();

        // Extract TLS info
        let (_, session) = tls_stream.get_ref();
        let protocol_version = format_protocol_version(session.protocol_version());
        let cipher_suite = format_cipher_suite(session.negotiated_cipher_suite());
        let peer_certs = session
            .peer_certificates()
            .map(|c| c.to_vec())
            .unwrap_or_default();

        // Read ALPN negotiation result
        let alpn = session
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).to_string());
        let use_h2 = alpn.as_deref() == Some("h2");

        let tls_info = TlsInfo {
            protocol_version,
            cipher_suite,
            peer_certificates: peer_certs,
        };

        progress(&format!("TLS handshake done, {} ({:.1}ms)", tls_info.protocol_version, tls_handshake.as_secs_f64() * 1000.0));

        // --- Phase 4 & 5: HTTP over TLS ---
        progress(&format!("Sending {} request ({}fallback)...", http_method, if use_h2 { "h2, " } else { "" }));
        let io = TokioIo::new(tls_stream);

        let (status_code, ttfb, body_size, content_transfer, http_version) = if use_h2 {
            let exec = hyper_util::rt::TokioExecutor::new();
            let (mut sender, conn) = hyper::client::conn::http2::handshake(exec, io).await?;
            tokio::spawn(conn);
            let req = build_request(http_method, &request_path, &host);
            let t3 = Instant::now();
            let response = sender.send_request(req).await?;
            let ttfb = t3.elapsed();
            let status_code = response.status().as_u16();
            progress(&format!("Got response {} (TTFB {:.1}ms), reading body...", status_code, ttfb.as_secs_f64() * 1000.0));
            let t4 = Instant::now();
            let body_size = read_body(response).await;
            let content_transfer = t4.elapsed();
            (status_code, ttfb, body_size, content_transfer, "HTTP/2".to_string())
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(conn);
            let req = build_request(http_method, &request_path, &host);
            let t3 = Instant::now();
            let response = sender.send_request(req).await?;
            let ttfb = t3.elapsed();
            let status_code = response.status().as_u16();
            progress(&format!("Got response {} (TTFB {:.1}ms), reading body...", status_code, ttfb.as_secs_f64() * 1000.0));
            let t4 = Instant::now();
            let body_size = read_body(response).await;
            let content_transfer = t4.elapsed();
            (status_code, ttfb, body_size, content_transfer, "HTTP/1.1".to_string())
        };

        eprint!("\r\x1b[K");

        Ok(TimingResult {
            dns_lookup,
            tcp_connect,
            tls_handshake: Some(tls_handshake),
            tls_info: Some(tls_info),
            ttfb,
            content_transfer,
            total: total_start.elapsed(),
            status_code,
            ip_address: ip,
            body_size,
            http_version,
        })
    } else {
        // Plain HTTP — always HTTP/1.1
        progress(&format!("Sending {} request...", http_method));
        let io = TokioIo::new(tcp_stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(conn);

        let req = build_request(http_method, &request_path, &host);
        let t3 = Instant::now();
        let response = sender.send_request(req).await?;
        let ttfb = t3.elapsed();

        let status_code = response.status().as_u16();
        progress(&format!("Got response {} (TTFB {:.1}ms), reading body...", status_code, ttfb.as_secs_f64() * 1000.0));
        let t4 = Instant::now();
        let body_size = read_body(response).await;
        let content_transfer = t4.elapsed();

        eprint!("\r\x1b[K");

        Ok(TimingResult {
            dns_lookup,
            tcp_connect,
            tls_handshake: None,
            tls_info: None,
            ttfb,
            content_transfer,
            total: total_start.elapsed(),
            status_code,
            ip_address: ip,
            body_size,
            http_version: "HTTP/1.1".to_string(),
        })
    }
}

fn build_request(
    method: &str,
    path: &str,
    host: &str,
) -> hyper::Request<http_body_util::Empty<bytes::Bytes>> {
    hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("Host", host)
        .header("User-Agent", "rt/0.1.0")
        .header("Connection", "close")
        .body(http_body_util::Empty::new())
        .expect("failed to build request")
}

async fn read_body(response: hyper::Response<hyper::body::Incoming>) -> u64 {
    match response.into_body().collect().await {
        Ok(buf) => buf.to_bytes().len() as u64,
        Err(_) => 0,
    }
}

// ---- DNS functions ----

pub async fn dns_lookup(host: &str) -> Result<IpAddr> {
    let detail = dns_lookup_detail(host).await?;
    detail
        .addresses
        .first()
        .copied()
        .context("DNS returned no results")
}

#[derive(Clone)]
pub struct DnsDetail {
    pub addresses: Vec<IpAddr>,
    pub cname_chain: Vec<String>,
    pub query_time: Duration,
}

pub struct DnsComparison {
    pub server_label: String,
    pub server_ip: String,
    pub result: Result<DnsDetail>,
}

pub async fn dns_lookup_detail(host: &str) -> Result<DnsDetail> {
    use hickory_resolver::proto::rr::RecordType;

    let resolver = TokioResolver::builder_tokio()
        .context("Failed to create DNS resolver")?
        .build();

    let t0 = std::time::Instant::now();
    let ip_response = resolver
        .lookup_ip(host)
        .await
        .context("DNS lookup failed")?;
    let query_time = t0.elapsed();

    let addresses: Vec<IpAddr> = ip_response.iter().collect();

    let mut cname_chain = Vec::new();
    let mut current = host.trim_end_matches('.').to_string();
    for _ in 0..10 {
        let cname_lookup = resolver.lookup(&current, RecordType::CNAME).await;
        match cname_lookup {
            Ok(resp) => {
                let mut found = false;
                for record in resp.records() {
                    let rdata = record.data();
                    if let Some(cname) = rdata.as_cname() {
                        let target = cname.0.to_string();
                        cname_chain.push(format!("{} -> {}", current, target));
                        current = target;
                        found = true;
                        break;
                    }
                }
                if !found {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    Ok(DnsDetail {
        addresses,
        cname_chain,
        query_time,
    })
}

pub async fn dns_lookup_from_server(host: &str, server_ip: &str) -> Result<DnsDetail> {
    use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig};
    use hickory_resolver::name_server::TokioConnectionProvider;

    let socket_addr: std::net::SocketAddr = format!("{}:53", server_ip)
        .parse()
        .context("Invalid DNS server address")?;

    let config = ResolverConfig::from_parts(
        None,
        vec![],
        NameServerConfigGroup::from_ips_clear(&[socket_addr.ip()], socket_addr.port(), false),
    );

    let resolver = hickory_resolver::TokioResolver::builder_with_config(config, TokioConnectionProvider::default()).build();

    let t0 = std::time::Instant::now();
    let ip_response = resolver
        .lookup_ip(host)
        .await
        .context(format!("DNS lookup via {} failed", server_ip))?;
    let query_time = t0.elapsed();

    let addresses: Vec<IpAddr> = ip_response.iter().collect();

    Ok(DnsDetail {
        addresses,
        cname_chain: Vec::new(),
        query_time,
    })
}

// ---- TLS helpers ----

fn build_tls_config() -> Arc<rustls::ClientConfig> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    // Advertise HTTP/2 first, then HTTP/1.1
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Arc::new(config)
}

fn format_protocol_version(v: Option<rustls::ProtocolVersion>) -> String {
    use rustls::ProtocolVersion;
    match v {
        Some(ProtocolVersion::SSLv2) => "SSLv2",
        Some(ProtocolVersion::SSLv3) => "SSLv3",
        Some(ProtocolVersion::TLSv1_0) => "TLS 1.0",
        Some(ProtocolVersion::TLSv1_1) => "TLS 1.1",
        Some(ProtocolVersion::TLSv1_2) => "TLS 1.2",
        Some(ProtocolVersion::TLSv1_3) => "TLS 1.3",
        Some(_) => "Unknown",
        None => "Unknown",
    }
    .to_string()
}

fn format_cipher_suite(cs: Option<rustls::SupportedCipherSuite>) -> String {
    match cs {
        Some(rustls::SupportedCipherSuite::Tls12(cs)) => {
            cipher_suite_name(cs.common.suite)
        }
        Some(rustls::SupportedCipherSuite::Tls13(cs)) => {
            cipher_suite_name(cs.common.suite)
        }
        None => "Unknown".to_string(),
    }
}

fn cipher_suite_name(suite: rustls::CipherSuite) -> String {
    use rustls::CipherSuite;
    match suite {
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        CipherSuite::TLS13_AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384",
        CipherSuite::TLS13_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
        _ => "Unknown",
    }.to_string()
}
