//! In-process rustls mTLS KMIP 1.4/2.1 client (zero OpenSSL linkage).

use crate::config::ModuleConfig;
use crate::ttlv::{self, Item};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme, StreamOwned};
use std::fs::File;
use std::io::{self, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

#[allow(dead_code)]
#[derive(Debug)]
pub enum KmipError {
    Transport(String),
    NotFound(String),
    PermissionDenied(String),
    OperationFailed(String),
}

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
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
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

pub struct KmipSessionConn {
    cfg: ModuleConfig,
    stream: Option<StreamOwned<ClientConnection, TcpStream>>,
}

impl KmipSessionConn {
    pub fn new(cfg: ModuleConfig) -> Self {
        Self { cfg, stream: None }
    }

    fn log_error(&self, msg: &str) {
        let level = self.cfg.log_level.to_ascii_lowercase();
        let debug_env = std::env::var("CK_PKCS11_DEBUG").ok().as_deref() == Some("1");
        if level == "off" && !debug_env {
            return;
        }
        let line = format!("[ckpkcs11] error: {msg}\n");
        if let Some(ref path) = self.cfg.log_file {
            if !path.is_empty() {
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                    let _ = f.write_all(line.as_bytes());
                    return;
                }
            }
        }
        eprint!("{line}");
    }

    fn build_tls_config(&self) -> Result<Arc<ClientConfig>, KmipError> {
        let cert_file = File::open(&self.cfg.client_cert)
            .map_err(|e| KmipError::Transport(format!("open client_cert {}: {e}", self.cfg.client_cert)))?;
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(cert_file))
            .collect::<Result<_, _>>()
            .map_err(|e| KmipError::Transport(format!("parse client_cert: {e}")))?;

        let key_file = File::open(&self.cfg.client_key)
            .map_err(|e| KmipError::Transport(format!("open client_key {}: {e}", self.cfg.client_key)))?;
        let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut BufReader::new(key_file))
            .map_err(|e| KmipError::Transport(format!("parse client_key: {e}")))?
            .ok_or_else(|| KmipError::Transport("no private key found in client_key".to_string()))?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| KmipError::Transport(format!("tls protocol versions: {e}")))?;
        let tls_cfg = if self.cfg.insecure_skip_verify {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify))
                .with_client_auth_cert(certs, key)
                .map_err(|e| KmipError::Transport(format!("tls client auth: {e}")))?
        } else {
            let mut roots = RootCertStore::empty();
            if !self.cfg.ca_bundle.is_empty() {
                let ca_file = File::open(&self.cfg.ca_bundle)
                    .map_err(|e| KmipError::Transport(format!("open ca_bundle {}: {e}", self.cfg.ca_bundle)))?;
                for cert in rustls_pemfile::certs(&mut BufReader::new(ca_file)) {
                    let c = cert.map_err(|e| KmipError::Transport(format!("parse ca_bundle: {e}")))?;
                    roots.add(c).map_err(|e| KmipError::Transport(format!("add root ca: {e}")))?;
                }
            }
            builder
                .with_root_certificates(roots)
                .with_client_auth_cert(certs, key)
                .map_err(|e| KmipError::Transport(format!("tls client auth: {e}")))?
        };
        Ok(Arc::new(tls_cfg))
    }

    fn connect(&mut self) -> Result<(), KmipError> {
        let tls_cfg = self.build_tls_config()?;
        let server_name = ServerName::try_from(self.cfg.host.clone())
            .map_err(|_| KmipError::Transport(format!("invalid TLS host: {}", self.cfg.host)))?;
        let addr_str = format!("{}:{}", self.cfg.host, self.cfg.port);
        let addr = addr_str
            .to_socket_addrs()
            .map_err(|e| KmipError::Transport(format!("resolve {addr_str}: {e}")))?
            .next()
            .ok_or_else(|| KmipError::Transport(format!("no addresses for {addr_str}")))?;
        let timeout = Duration::from_secs(self.cfg.connect_timeout_seconds.max(1));
        let tcp = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|e| KmipError::Transport(format!("connect {addr_str}: {e}")))?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(30)));

        let conn = ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| KmipError::Transport(format!("rustls init: {e}")))?;
        self.stream = Some(StreamOwned::new(conn, tcp));
        Ok(())
    }

    /// Executes a single KMIP operation with lazy connect and one automatic reconnect on transport failure.
    pub fn call(&mut self, op: u32, payload_items: Vec<Item>) -> Result<Item, KmipError> {
        let req = Item::structure(
            ttlv::TAG_REQUEST_MESSAGE,
            vec![
                Item::structure(
                    ttlv::TAG_REQUEST_HEADER,
                    vec![
                        Item::structure(
                            ttlv::TAG_PROTOCOL_VERSION,
                            vec![
                                Item::int(ttlv::TAG_PROTOCOL_VERSION_MAJOR, 1),
                                Item::int(ttlv::TAG_PROTOCOL_VERSION_MINOR, 4),
                            ],
                        ),
                        Item::int(ttlv::TAG_BATCH_COUNT, 1),
                    ],
                ),
                Item::structure(
                    ttlv::TAG_BATCH_ITEM,
                    vec![
                        Item::enumeration(ttlv::TAG_OPERATION, op),
                        Item::structure(ttlv::TAG_REQUEST_PAYLOAD, payload_items),
                    ],
                ),
            ],
        );
        let wire = ttlv::encode(&req);

        for attempt in 0..2 {
            if self.stream.is_none() {
                if let Err(e) = self.connect() {
                    self.log_error(&format!("{e:?}"));
                    return Err(e);
                }
            }
            let stream = self.stream.as_mut().unwrap();
            let io_res: io::Result<Item> = (|| {
                stream.write_all(&wire)?;
                stream.flush()?;
                ttlv::decode(stream)
            })();

            match io_res {
                Ok(resp) => {
                    let bi = resp
                        .find(ttlv::TAG_BATCH_ITEM)
                        .ok_or_else(|| KmipError::OperationFailed("missing BatchItem".to_string()))?;
                    let status = bi.find(ttlv::TAG_RESULT_STATUS).and_then(|i| i.as_enum()).unwrap_or(1);
                    if status != ttlv::STATUS_SUCCESS {
                        let reason = bi.find(ttlv::TAG_RESULT_REASON).and_then(|i| i.as_enum()).unwrap_or(0);
                        let msg = bi
                            .find(ttlv::TAG_RESULT_MESSAGE)
                            .and_then(|i| i.as_str())
                            .unwrap_or("KMIP operation failed")
                            .to_string();
                        self.log_error(&format!("KMIP op=0x{op:02x} status={status} reason=0x{reason:02x}: {msg}"));
                        return match reason {
                            ttlv::REASON_ITEM_NOT_FOUND => Err(KmipError::NotFound(msg)),
                            ttlv::REASON_PERMISSION_DENIED => Err(KmipError::PermissionDenied(msg)),
                            _ => Err(KmipError::OperationFailed(msg)),
                        };
                    }
                    return Ok(bi
                        .find(ttlv::TAG_RESPONSE_PAYLOAD)
                        .cloned()
                        .unwrap_or_else(|| Item::structure(ttlv::TAG_RESPONSE_PAYLOAD, vec![])));
                }
                Err(e) => {
                    self.stream = None; // Drop dead connection
                    if attempt == 1 {
                        let msg = format!("KMIP transport error: {e}");
                        self.log_error(&msg);
                        return Err(KmipError::Transport(msg));
                    }
                }
            }
        }
        Err(KmipError::Transport("KMIP reconnect exhausted".to_string()))
    }
}
