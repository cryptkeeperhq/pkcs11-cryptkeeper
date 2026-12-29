use serde::Deserialize;
use std::fs;
use std::io::BufReader;

#[derive(Debug, Clone, Deserialize)]
pub struct ModuleConfig {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub ca_bundle: String,
    pub client_cert: String,
    pub client_key: String,
    #[serde(default)]
    pub key_passphrase_env: Option<String>,
    #[serde(default = "default_timeout")]
    pub connect_timeout_seconds: u64,
    #[serde(default)]
    pub log_file: Option<String>,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default)]
    pub insecure_skip_verify: bool,
}

fn default_port() -> u16 {
    5696
}
fn default_timeout() -> u64 {
    10
}
fn default_log_level() -> String {
    "warn".to_string()
}

impl ModuleConfig {
    pub fn load() -> Result<Self, String> {
        let path = std::env::var("CK_PKCS11_CONFIG")
            .unwrap_or_else(|_| "/etc/cryptkeeper/pkcs11.json".to_string());
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read PKCS#11 config {path}: {e}"))?;
        let cfg: ModuleConfig = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid PKCS#11 JSON config {path}: {e}"))?;
        if cfg.host.trim().is_empty() {
            return Err("config.host must not be empty".to_string());
        }
        Ok(cfg)
    }

    /// Extracts the Common Name (CN) from the configured client certificate for the Token Label.
    pub fn client_cert_cn(&self) -> String {
        let Ok(file) = fs::File::open(&self.client_cert) else {
            return "default".to_string();
        };
        let mut reader = BufReader::new(file);
        let Ok(Some(der)) = rustls_pemfile::certs(&mut reader).next().transpose() else {
            return "default".to_string();
        };
        if let Ok((_, cert)) = x509_parser::parse_x509_certificate(der.as_ref()) {
            if let Some(cn) = cert
                .subject()
                .iter_common_name()
                .next()
                .and_then(|attr| attr.as_str().ok())
            {
                return cn.to_string();
            }
        }
        "default".to_string()
    }
}
