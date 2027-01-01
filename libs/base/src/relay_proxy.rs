use hbb_common::{
    anyhow::anyhow,
    bail,
    config::{Config, Socks5Server, RELAY_PORT},
    log,
    socket_client::{check_port, connect_tcp, ipv4_to_ipv6},
    tcp::FramedStream,
    websocket::{check_ws, is_ws_endpoint},
    ResultType, Stream,
};
use percent_encoding::percent_decode_str;
use std::net::SocketAddr;
use url::Url;

#[derive(Debug, Clone, PartialEq)]
pub struct RelayProxyConfig {
    pub server: Socks5Server,
    pub scheme_label: &'static str,
    pub redacted_endpoint: String,
}

pub fn parse_relay_proxy(raw: &str) -> ResultType<Option<RelayProxyConfig>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let mut url = if trimmed.contains("://") {
        Url::parse(trimmed)
    } else {
        Url::parse(&format!("socks5://{trimmed}"))
    }
    .map_err(|_| anyhow!("Invalid relay-proxy URL"))?;

    let (scheme_label, default_port) = match url.scheme() {
        "socks5" => ("SOCKS5", 1080u16),
        "http" => ("HTTP", 80u16),
        "https" => ("HTTPS", 443u16),
        _ => bail!("Unsupported relay-proxy scheme"),
    };

    let decode = |s: &str| {
        percent_decode_str(s)
            .decode_utf8()
            .map(|s| s.into_owned())
            .map_err(|_| anyhow!("Invalid relay-proxy credentials"))
    };
    let username = decode(url.username())?;
    let password = decode(url.password().unwrap_or_default())?;
    if !username.is_empty() && !password.is_empty() {
        url.set_password(None)
            .and_then(|_| url.set_username(""))
            .map_err(|_| anyhow!("Invalid relay-proxy credentials"))?;
    }
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| anyhow!("Invalid relay-proxy URL: missing host"))?;
    let port = url.port().unwrap_or(default_port);

    Ok(Some(RelayProxyConfig {
        server: Socks5Server {
            proxy: url.to_string(),
            username,
            password,
        },
        scheme_label,
        redacted_endpoint: format!("{host}:{port}"),
    }))
}

pub async fn connect_tcp_with_proxy(
    target: &str,
    local: Option<SocketAddr>,
    proxy: &RelayProxyConfig,
    ms_timeout: u64,
) -> ResultType<Stream> {
    log::debug!("[relay-proxy] Connecting to {}", target);
    log::debug!(
        "[relay-proxy] Using {} proxy {}",
        proxy.scheme_label,
        proxy.redacted_endpoint
    );
    match FramedStream::connect(target, local, &proxy.server, ms_timeout).await {
        Ok(stream) => {
            log::debug!("[relay-proxy] Connection established");
            Ok(Stream::Tcp(stream))
        }
        Err(err) => {
            log::warn!("[relay-proxy] Proxy connection failed: {}", err);
            Err(err.context(format!(
                "Relay proxy ({} {}) connection failed",
                proxy.scheme_label, proxy.redacted_endpoint
            )))
        }
    }
}

pub async fn connect_relay_tcp_with_raw(
    relay_server: String,
    ipv4: bool,
    ms_timeout: u64,
    raw_proxy: &str,
) -> ResultType<Stream> {
    let relay_server = check_port(relay_server, RELAY_PORT);
    if let Some(proxy) = parse_relay_proxy(raw_proxy)? {
        if is_ws_endpoint(&check_ws(&relay_server)) {
            bail!("relay-proxy is not supported for WebSocket relay endpoints");
        }
        // Do not rewrite IPv4 targets through ipv4_to_ipv6 when proxying:
        // the local rendezvous socket family does not constrain the proxy exit.
        return connect_tcp_with_proxy(&relay_server, None, &proxy, ms_timeout).await;
    }

    let use_ws_proxy = Config::is_proxy() && is_ws_endpoint(&check_ws(&relay_server));
    connect_tcp(ipv4_to_ipv6(relay_server, ipv4 || use_ws_proxy), ms_timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::keys;
    use hbb_common::config::{self, Config2, NetworkType};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[test]
    fn parse_empty_returns_none() {
        assert_eq!(parse_relay_proxy("").unwrap(), None);
        assert_eq!(parse_relay_proxy("   \t\n ").unwrap(), None);
    }

    #[test]
    fn parse_supported_schemes_and_redacts_credentials() {
        let socks = parse_relay_proxy("socks5://alice:s3cr3t@127.0.0.1:7890")
            .unwrap()
            .unwrap();
        assert_eq!(socks.scheme_label, "SOCKS5");
        assert_eq!(socks.redacted_endpoint, "127.0.0.1:7890");
        assert!(!socks.redacted_endpoint.contains("alice"));
        assert!(!socks.redacted_endpoint.contains("s3cr3t"));

        let http = parse_relay_proxy("http://bob:pw999@127.0.0.1:8080")
            .unwrap()
            .unwrap();
        assert_eq!(http.scheme_label, "HTTP");
        assert_eq!(http.redacted_endpoint, "127.0.0.1:8080");
        assert!(!http.redacted_endpoint.contains("bob"));
        assert!(!http.redacted_endpoint.contains("pw999"));

        let https = parse_relay_proxy("https://proxy.example.com")
            .unwrap()
            .unwrap();
        assert_eq!(https.scheme_label, "HTTPS");
        assert_eq!(https.redacted_endpoint, "proxy.example.com:443");

        let bare = parse_relay_proxy("127.0.0.1:7890").unwrap().unwrap();
        assert_eq!(bare.scheme_label, "SOCKS5");
        assert_eq!(bare.redacted_endpoint, "127.0.0.1:7890");
        for endpoint in ["localhost:7890", "proxy.example.com:7890"] {
            let proxy = parse_relay_proxy(endpoint).unwrap().unwrap();
            assert_eq!(proxy.server.proxy, format!("socks5://{endpoint}"));
        }

        let ipv6 = parse_relay_proxy("socks5://[::1]:7890").unwrap().unwrap();
        assert_eq!(ipv6.scheme_label, "SOCKS5");
        assert_eq!(ipv6.redacted_endpoint, "[::1]:7890");
    }

    #[test]
    fn parse_invalid_url_does_not_leak_credentials() {
        let err = parse_relay_proxy("ftp://alice:s3cr3t@127.0.0.1:7890")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("alice"));
        assert!(!err.contains("s3cr3t"));

        let err = parse_relay_proxy("http://alice:s3cr3t@:badport")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("alice"));
        assert!(!err.contains("s3cr3t"));
    }

    #[tokio::test]
    async fn socks5_proxy_preserves_ipv4_without_nip_io() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            sock.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting[0], 0x05);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut header = [0u8; 4];
            sock.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], 0x05);
            assert_eq!(header[1], 0x01); // CONNECT
            let atyp = header[3];
            assert_eq!(atyp, 0x01); // IPv4
            let mut ip = [0u8; 4];
            sock.read_exact(&mut ip).await.unwrap();
            let mut port = [0u8; 2];
            sock.read_exact(&mut port).await.unwrap();
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x52, 0x7d])
                .await
                .unwrap();
            format!(
                "{}.{}.{}.{}:{}",
                ip[0],
                ip[1],
                ip[2],
                ip[3],
                u16::from_be_bytes(port)
            )
        });

        let proxy_url = format!("socks5://{proxy_addr}");
        // ipv4 = false simulates an IPv6 rendezvous socket; relay target must stay IPv4 (no .nip.io).
        let stream =
            connect_relay_tcp_with_raw("198.51.100.10:31117".to_owned(), false, 3000, &proxy_url)
                .await
                .unwrap();
        drop(stream);

        let target = server.await.unwrap();
        assert_eq!(target, "198.51.100.10:31117");
    }

    #[tokio::test]
    async fn socks5_proxy_preserves_domain_target_with_default_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            sock.read_exact(&mut greeting).await.unwrap();
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut header = [0u8; 4];
            sock.read_exact(&mut header).await.unwrap();
            assert_eq!(header[3], 0x03); // ATYP = domain
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).await.unwrap();
            let mut host = vec![0u8; len[0] as usize];
            sock.read_exact(&mut host).await.unwrap();
            let mut port = [0u8; 2];
            sock.read_exact(&mut port).await.unwrap();
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x52, 0x7d])
                .await
                .unwrap();
            (String::from_utf8(host).unwrap(), u16::from_be_bytes(port))
        });

        let proxy_url = format!("socks5://{proxy_addr}");
        let stream =
            connect_relay_tcp_with_raw("relay.example.com".to_owned(), false, 3000, &proxy_url)
                .await
                .unwrap();
        drop(stream);

        let (host, port) = server.await.unwrap();
        assert_eq!(host, "relay.example.com");
        assert_eq!(port, RELAY_PORT as u16);
    }

    #[tokio::test]
    async fn http_connect_proxy_sends_domain_and_basic_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            req
        });

        let proxy_url = format!("http://a+b:p%40ss%3A%2F%25@{proxy_addr}");
        let stream =
            connect_relay_tcp_with_raw("relay.example.com".to_owned(), false, 3000, &proxy_url)
                .await
                .unwrap();
        drop(stream);

        let req = server.await.unwrap();
        assert!(
            req.starts_with("CONNECT relay.example.com:21117 HTTP/1.1\r\n"),
            "unexpected HTTP CONNECT request: {:?}",
            req
        );
        // Basic auth for a+b:p@ss:/%
        assert!(
            req.contains("Proxy-Authorization: Basic YStiOnBAc3M6LyU=\r\n"),
            "missing Proxy-Authorization header: {:?}",
            req
        );
    }

    #[tokio::test]
    async fn unreachable_proxy_returns_error_without_direct_fallback() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();

        let closed_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = closed_proxy.local_addr().unwrap();
        drop(closed_proxy);

        let proxy_url = format!("socks5://{proxy_addr}");
        let res =
            connect_relay_tcp_with_raw(target_addr.to_string(), true, 1500, &proxy_url).await;
        assert!(res.is_err(), "expected proxy failure, not DIRECT fallback");
    }

    #[tokio::test]
    async fn relay_proxy_storage_and_precedence() {
        // Config is process-global and writes through to disk.
        const CHILD: &str = "RUSTDESK_RELAY_TEST_CHILD";
        let url = "socks5://127.0.0.1:7890";
        let Some(dir) = std::env::var_os(CHILD) else {
            let dir =
                std::env::temp_dir().join(format!("RelayTest{}", hbb_common::rand::random::<u64>()));
            std::fs::create_dir(&dir).unwrap();
            let file = dir.join("Test2.toml");
            let mut cfg = Config2::default();
            cfg.options.insert(keys::OPTION_RELAY_PROXY.into(), url.into());
            config::store_path(file, cfg).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", std::thread::current().name().unwrap()])
                .env(CHILD, &dir)
                .status()
                .unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert!(status.success());
            return;
        };
        let dir = std::path::PathBuf::from(dir);
        *config::APP_NAME.write().unwrap() = dir.join("Test").to_str().unwrap().into();
        assert_eq!(Config2::file(), dir.join("Test2.toml"));
        assert_eq!(Config::get_option(keys::OPTION_RELAY_PROXY), url);

        // 1. Only relay-proxy configured: global proxy state must stay Direct.
        assert!(!Config::is_proxy());
        assert_eq!(Config::get_socks(), None);
        assert_eq!(Config::get_network_type(), NetworkType::Direct);

        // 2. Both global proxy (dead port) and relay-proxy (live mock) configured:
        //    connect_relay_tcp_with_raw must use relay-proxy, not global proxy.
        let dead_global = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_global_addr = dead_global.local_addr().unwrap();
        drop(dead_global);
        Config::set_socks(Some(Socks5Server {
            proxy: format!("socks5://{dead_global_addr}"),
            username: String::new(),
            password: String::new(),
        }));
        assert!(Config::is_proxy());

        let live_relay_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_relay_proxy.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = live_relay_proxy.accept().await.unwrap();
            let mut buf = vec![0u8; 512];
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        });

        let relay_proxy_url = format!("http://{live_addr}");
        let res = connect_relay_tcp_with_raw(
            "relay.example.com:21117".to_owned(),
            true,
            3000,
            &relay_proxy_url,
        )
        .await;
        assert!(
            res.is_ok(),
            "relay-proxy should override global proxy: {:?}",
            res.err()
        );
        server.await.unwrap();

        Config::set_socks(None);
    }
}
