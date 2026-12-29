use crate::config::ModuleConfig;
use crate::kmip_client::{KmipError, KmipSessionConn};
use crate::pkcs11::*;
use crate::ttlv::{self, Item};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::HashMap;

pub const MAX_MULTIPART_BYTES: usize = 16 * 1024 * 1024; // 16 MiB cap per brief

#[derive(Debug, Clone)]
pub struct KeyObject {
    pub handle: CK_OBJECT_HANDLE,
    pub kmip_uid: String,
    pub label: String,
    pub obj_class: CK_OBJECT_CLASS,
    pub key_type: CK_KEY_TYPE,
    pub key_bits: u32,
    pub usage_mask: u32,
    pub kmip_state: u32,
    pub is_pqc: bool,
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
    pub buffer: Vec<u8>,
}

pub struct EncryptDecryptOp {
    pub key_handle: CK_OBJECT_HANDLE,
    pub mechanism: CK_MECHANISM_TYPE,
}

pub struct FindOp {
    pub matches: Vec<CK_OBJECT_HANDLE>,
    pub cursor: usize,
}

pub struct Session {
    pub handle: CK_SESSION_HANDLE,
    pub conn: KmipSessionConn,
    pub logged_in: bool,
    pub objects: HashMap<CK_OBJECT_HANDLE, KeyObject>,
    pub uid_to_handle: HashMap<String, CK_OBJECT_HANDLE>,
    pub next_obj_handle: CK_OBJECT_HANDLE,
    pub find_op: Option<FindOp>,
    pub sign_op: Option<SignVerifyOp>,
    pub verify_op: Option<SignVerifyOp>,
    pub encrypt_op: Option<EncryptDecryptOp>,
    pub decrypt_op: Option<EncryptDecryptOp>,
    pub digest_op: Option<DigestOp>,
}

impl Session {
    pub fn new(handle: CK_SESSION_HANDLE, cfg: ModuleConfig) -> Self {
        Self {
            handle,
            conn: KmipSessionConn::new(cfg),
            logged_in: false,
            objects: HashMap::new(),
            uid_to_handle: HashMap::new(),
            next_obj_handle: 1,
            find_op: None,
            sign_op: None,
            verify_op: None,
            encrypt_op: None,
            decrypt_op: None,
            digest_op: None,
        }
    }

    /// Loads or refreshes a KMIP key's attributes and returns a stable handle for the session.
    pub fn resolve_kmip_object(&mut self, uid: &str) -> Result<CK_OBJECT_HANDLE, KmipError> {
        if let Some(&h) = self.uid_to_handle.get(uid) {
            return Ok(h);
        }
        let resp = self.conn.call(
            ttlv::OP_GET_ATTRIBUTES,
            vec![Item::text(ttlv::TAG_UNIQUE_IDENTIFIER, uid)],
        )?;

        let mut label = uid.to_string();
        let mut obj_type = ttlv::OBJ_SYMMETRIC_KEY;
        let mut alg_enum = ttlv::ALG_AES;
        let mut key_bits = 256u32;
        let mut usage_mask = 0x0Cu32; // Encrypt | Decrypt default
        let mut kmip_state = 2u32; // Active default
        let mut is_pqc = false;

        for attr in resp.find_all(ttlv::TAG_ATTRIBUTE) {
            let name = attr.find(ttlv::TAG_ATTRIBUTE_NAME).and_then(|i| i.as_str()).unwrap_or("");
            let Some(val) = attr.find(ttlv::TAG_ATTRIBUTE_VALUE) else {
                continue;
            };
            match name {
                "Name" => {
                    if let Some(nv) = val.find(ttlv::TAG_NAME_VALUE).and_then(|i| i.as_str()) {
                        label = nv.to_string();
                    } else if let Some(s) = val.as_str() {
                        label = s.to_string();
                    }
                }
                "Object Type" => {
                    if let Some(e) = val.as_enum() {
                        obj_type = e;
                    }
                }
                "Cryptographic Algorithm" => {
                    if let Some(e) = val.as_enum() {
                        alg_enum = e;
                    }
                }
                "Cryptographic Length" => {
                    if let Some(i) = val.as_int() {
                        key_bits = i.max(0) as u32;
                    }
                }
                "Cryptographic Usage Mask" => {
                    if let Some(i) = val.as_int() {
                        usage_mask = i as u32;
                    }
                }
                "State" => {
                    if let Some(e) = val.as_enum() {
                        kmip_state = e;
                    }
                }
                "x-PostQuantum" => {
                    if let Some(b) = val.as_bool() {
                        is_pqc = b;
                    }
                }
                _ => {}
            }
        }

        let obj_class = match obj_type {
            ttlv::OBJ_PUBLIC_KEY => CKO_PUBLIC_KEY,
            ttlv::OBJ_PRIVATE_KEY => CKO_PRIVATE_KEY,
            _ => CKO_SECRET_KEY,
        };
        let key_type = match alg_enum {
            ttlv::ALG_RSA => CKK_RSA,
            ttlv::ALG_ECDSA => CKK_EC,
            ttlv::ALG_ED25519 => CKK_EC_EDWARDS,
            ttlv::ALG_VENDOR_ML_KEM_768
            | ttlv::ALG_VENDOR_ML_KEM_1024
            | ttlv::ALG_VENDOR_X25519_ML_KEM_768 => CKK_CK_ML_KEM,
            ttlv::ALG_VENDOR_ML_DSA_65 | ttlv::ALG_VENDOR_ML_DSA_87 => CKK_CK_ML_DSA,
            _ => CKK_AES,
        };

        let h = self.next_obj_handle;
        self.next_obj_handle += 1;
        let obj = KeyObject {
            handle: h,
            kmip_uid: uid.to_string(),
            label,
            obj_class,
            key_type,
            key_bits,
            usage_mask,
            kmip_state,
            is_pqc,
        };
        self.uid_to_handle.insert(uid.to_string(), h);
        self.objects.insert(h, obj);
        Ok(h)
    }
}

pub struct GlobalState {
    pub initialized: bool,
    pub init_pid: u32,
    pub config: Option<ModuleConfig>,
    pub token_label: String,
    pub sessions: HashMap<CK_SESSION_HANDLE, Session>,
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
