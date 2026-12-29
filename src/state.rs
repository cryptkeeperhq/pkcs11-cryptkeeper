use crate::config::ModuleConfig;
use crate::kmip_client::{KmipError, KmipSessionConn};
use crate::pkcs11::*;
use crate::pubkey::{parse_spki, PublicKeyAttrs};
use crate::ttlv::{self, Item};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub const MAX_MULTIPART_BYTES: usize = 16 * 1024 * 1024; // 16 MiB cap per brief

#[derive(Debug, Clone)]
pub struct KeyObject {
    pub kmip_uid: String,
    pub label: String,
    pub obj_class: CK_OBJECT_CLASS,
    pub key_type: CK_KEY_TYPE,
    pub key_bits: u32,
    pub usage_mask: u32,
    pub kmip_state: u32,
    pub pub_attrs: PublicKeyAttrs,
}

pub enum DigestOp {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl DigestOp {
    pub fn new(mech: CK_MECHANISM_TYPE) -> Result<Self, CK_RV> {
        match mech {
            CKM_SHA256 => Ok(Self::Sha256(Sha256::new())),
            CKM_SHA384 => Ok(Self::Sha384(Sha384::new())),
            CKM_SHA512 => Ok(Self::Sha512(Sha512::new())),
            _ => Err(CKR_MECHANISM_INVALID),
        }
    }
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
            Self::Sha512(h) => h.update(data),
        }
    }
    pub fn finalize(self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.finalize().to_vec(),
            Self::Sha384(h) => h.finalize().to_vec(),
            Self::Sha512(h) => h.finalize().to_vec(),
        }
    }
    pub fn output_len(&self) -> usize {
        match self {
            Self::Sha256(_) => 32,
            Self::Sha384(_) => 48,
            Self::Sha512(_) => 64,
        }
    }
}

pub struct SignVerifyOp {
    pub key_handle: CK_OBJECT_HANDLE,
    pub mechanism: CK_MECHANISM_TYPE,
    pub pss_hash: Option<CK_MECHANISM_TYPE>,
    pub pss_salt_len: Option<u32>,
    pub buffer: Vec<u8>,
}

pub struct EncryptDecryptOp {
    pub key_handle: CK_OBJECT_HANDLE,
    pub mechanism: CK_MECHANISM_TYPE,
    pub iv: Vec<u8>,
    pub aad: Vec<u8>,
    pub tag_len: usize,
    pub oaep_hash: Option<CK_MECHANISM_TYPE>,
}

pub struct FindOp {
    pub matches: Vec<CK_OBJECT_HANDLE>,
    pub cursor: usize,
}

pub struct Session {
    pub conn: KmipSessionConn,
    pub logged_in: bool,
    pub objects: HashMap<CK_OBJECT_HANDLE, KeyObject>,
    /// Maps (kmip_uid, obj_class) -> stable session handle.
    pub uid_to_handles: HashMap<String, Vec<CK_OBJECT_HANDLE>>,
    pub next_obj_handle: CK_OBJECT_HANDLE,
    pub find_op: Option<FindOp>,
    pub sign_op: Option<SignVerifyOp>,
    pub verify_op: Option<SignVerifyOp>,
    pub encrypt_op: Option<EncryptDecryptOp>,
    pub decrypt_op: Option<EncryptDecryptOp>,
    pub digest_op: Option<DigestOp>,
}

impl Session {
    pub fn new(cfg: ModuleConfig) -> Self {
        Self {
            conn: KmipSessionConn::new(cfg),
            logged_in: false,
            objects: HashMap::new(),
            uid_to_handles: HashMap::new(),
            next_obj_handle: 1,
            find_op: None,
            sign_op: None,
            verify_op: None,
            encrypt_op: None,
            decrypt_op: None,
            digest_op: None,
        }
    }

    fn fetch_public_key_attrs(&mut self, uid: &str) -> PublicKeyAttrs {
        let resp = match self.conn.call(
            ttlv::OP_GET,
            vec![
                Item::text(ttlv::TAG_UNIQUE_IDENTIFIER, uid),
                Item::enumeration(ttlv::TAG_KEY_FORMAT_TYPE, ttlv::KEY_FORMAT_X509),
            ],
        ) {
            Ok(r) => r,
            Err(_) => return PublicKeyAttrs::default(),
        };
        let spki = resp
            .find(ttlv::TAG_PUBLIC_KEY)
            .and_then(|pk| pk.find(ttlv::TAG_KEY_BLOCK))
            .and_then(|kb| kb.find(ttlv::TAG_KEY_VALUE))
            .and_then(|kv| kv.find(ttlv::TAG_KEY_MATERIAL))
            .and_then(|km| km.as_bytes());
        match spki {
            Some(der) => parse_spki(der).unwrap_or_default(),
            None => PublicKeyAttrs::default(),
        }
    }

    /// Loads a KMIP key's attributes strictly (failing if required attributes are missing
    /// or unrecognized rather than fabricating a default object). For asymmetric keys,
    /// fetches X.509 SPKI public key attributes via KMIP Get and registers both the
    /// CKO_PRIVATE_KEY and matching CKO_PUBLIC_KEY handles.
    pub fn resolve_kmip_objects(&mut self, uid: &str) -> Result<Vec<CK_OBJECT_HANDLE>, KmipError> {
        if let Some(handles) = self.uid_to_handles.get(uid) {
            return Ok(handles.clone());
        }
        let resp = self.conn.call(
            ttlv::OP_GET_ATTRIBUTES,
            vec![Item::text(ttlv::TAG_UNIQUE_IDENTIFIER, uid)],
        )?;

        let mut label: Option<String> = None;
        let mut obj_type: Option<u32> = None;
        let mut alg_enum: Option<u32> = None;
        let mut key_bits: Option<u32> = None;
        let mut usage_mask: Option<u32> = None;
        let mut kmip_state: Option<u32> = None;

        for attr in resp.find_all(ttlv::TAG_ATTRIBUTE) {
            let name = attr.find(ttlv::TAG_ATTRIBUTE_NAME).and_then(|i| i.as_str()).unwrap_or("");
            let Some(val) = attr.find(ttlv::TAG_ATTRIBUTE_VALUE) else {
                continue;
            };
            match name {
                "Name" => {
                    if let Some(nv) = val.find(ttlv::TAG_NAME_VALUE).and_then(|i| i.as_str()) {
                        label = Some(nv.to_string());
                    } else if let Some(s) = val.as_str() {
                        label = Some(s.to_string());
                    }
                }
                "Object Type" => obj_type = val.as_enum(),
                "Cryptographic Algorithm" => alg_enum = val.as_enum(),
                "Cryptographic Length" => key_bits = val.as_int().and_then(|i| u32::try_from(i).ok()),
                "Cryptographic Usage Mask" => usage_mask = val.as_int().map(|i| i as u32),
                "State" => kmip_state = val.as_enum(),
                _ => {}
            }
        }

        let obj_type = obj_type.ok_or_else(|| {
            KmipError::OperationFailed(format!("key {uid} missing required Object Type attribute"))
        })?;
        let alg_enum = alg_enum.ok_or_else(|| {
            KmipError::OperationFailed(format!("key {uid} missing required Cryptographic Algorithm attribute"))
        })?;
        let key_type = match alg_enum {
            ttlv::ALG_AES => CKK_AES,
            ttlv::ALG_RSA => CKK_RSA,
            ttlv::ALG_ECDSA => CKK_EC,
            ttlv::ALG_ED25519 => CKK_EC_EDWARDS,
            ttlv::ALG_VENDOR_ML_DSA_65 | ttlv::ALG_VENDOR_ML_DSA_87 => CKK_CK_ML_DSA,
            other => {
                return Err(KmipError::OperationFailed(format!(
                    "key {uid} has unsupported KMIP Cryptographic Algorithm 0x{other:08x}"
                )));
            }
        };
        let obj_class = match obj_type {
            ttlv::OBJ_SYMMETRIC_KEY => CKO_SECRET_KEY,
            ttlv::OBJ_PUBLIC_KEY => CKO_PUBLIC_KEY,
            ttlv::OBJ_PRIVATE_KEY => CKO_PRIVATE_KEY,
            other => {
                return Err(KmipError::OperationFailed(format!(
                    "key {uid} has unsupported KMIP Object Type 0x{other:08x}"
                )));
            }
        };

        let label = label.unwrap_or_else(|| uid.to_string());
        let key_bits = key_bits.unwrap_or(0);
        let usage_mask = usage_mask.unwrap_or(0);
        let kmip_state = kmip_state.unwrap_or(0);

        let is_asymmetric = matches!(key_type, CKK_RSA | CKK_EC | CKK_EC_EDWARDS);
        let pub_attrs = if is_asymmetric && kmip_state == 2 {
            self.fetch_public_key_attrs(uid)
        } else {
            PublicKeyAttrs::default()
        };

        let mut handles = Vec::new();
        let h_primary = self.next_obj_handle;
        self.next_obj_handle += 1;
        self.objects.insert(
            h_primary,
            KeyObject {
                kmip_uid: uid.to_string(),
                label: label.clone(),
                obj_class,
                key_type,
                key_bits,
                usage_mask,
                kmip_state,
                pub_attrs: pub_attrs.clone(),
            },
        );
        handles.push(h_primary);

        // For asymmetric private keys with public material, also expose a matching
        // CKO_PUBLIC_KEY object (same CKA_ID & CKA_LABEL) so OpenSSL pkcs11-provider
        // and pkcs11-tool can discover public keys even in public sessions.
        if obj_class == CKO_PRIVATE_KEY
            && (pub_attrs.modulus.is_some() || pub_attrs.ec_point.is_some())
        {
            let h_pub = self.next_obj_handle;
            self.next_obj_handle += 1;
            self.objects.insert(
                h_pub,
                KeyObject {
                    kmip_uid: uid.to_string(),
                    label,
                    obj_class: CKO_PUBLIC_KEY,
                    key_type,
                    key_bits,
                    usage_mask,
                    kmip_state,
                    pub_attrs,
                },
            );
            handles.push(h_pub);
        }

        self.uid_to_handles.insert(uid.to_string(), handles.clone());
        Ok(handles)
    }
}

pub struct GlobalState {
    pub initialized: bool,
    pub init_pid: u32,
    pub config: Option<ModuleConfig>,
    pub token_label: String,
    /// Per-session mutexes so concurrent sessions never serialize on network I/O.
    pub sessions: HashMap<CK_SESSION_HANDLE, Arc<Mutex<Session>>>,
    pub next_session_handle: CK_SESSION_HANDLE,
}

impl GlobalState {
    pub fn new() -> Self {
        Self {
            initialized: false,
            init_pid: 0,
            config: None,
            token_label: "CryptKeeper".to_string(),
            sessions: HashMap::new(),
            next_session_handle: 1,
        }
    }

    pub fn check_ready(&self) -> Result<(), CK_RV> {
        if !self.initialized {
            return Err(CKR_CRYPTOKI_NOT_INITIALIZED);
        }
        // Fork safety: refuse to reuse parent's TLS state in a forked child process.
        if std::process::id() != self.init_pid {
            return Err(CKR_DEVICE_ERROR);
        }
        Ok(())
    }
}

pub fn map_kmip_err(err: KmipError, not_found_rv: CK_RV) -> CK_RV {
    match err {
        KmipError::Transport(_) => CKR_DEVICE_ERROR,
        KmipError::NotFound(_) => not_found_rv,
        KmipError::PermissionDenied(_) => CKR_USER_NOT_LOGGED_IN,
        KmipError::OperationFailed(_) => CKR_FUNCTION_FAILED,
    }
}
