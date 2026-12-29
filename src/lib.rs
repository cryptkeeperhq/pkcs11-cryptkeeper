#![allow(non_snake_case, clippy::not_unsafe_ptr_arg_deref)]

mod config;
mod kmip_client;
pub mod pkcs11;
pub mod pubkey;
mod state;
pub mod ttlv;

use crate::config::ModuleConfig;
use crate::pkcs11::*;
use crate::pubkey::{ecdsa_der_to_raw, ecdsa_raw_to_der};
use crate::state::{
    map_kmip_err, DigestOp, EncryptDecryptOp, FindOp, GlobalState, KeyObject, Session,
    SignVerifyOp, MAX_MULTIPART_BYTES,
};
use crate::ttlv::Item;
use once_cell::sync::Lazy;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;
use std::sync::{Arc, Mutex, MutexGuard};

static STATE: Lazy<Mutex<GlobalState>> = Lazy::new(|| Mutex::new(GlobalState::new()));

fn lock_global() -> MutexGuard<'static, GlobalState> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

fn lock_session(sess: &Arc<Mutex<Session>>) -> MutexGuard<'_, Session> {
    sess.lock().unwrap_or_else(|e| e.into_inner())
}

/// Acquires the global lock only long enough to validate initialization/fork state and
/// clone the per-session Arc, then drops the global lock BEFORE any session lock or KMIP I/O.
fn get_session(hSession: CK_SESSION_HANDLE) -> Result<Arc<Mutex<Session>>, CK_RV> {
    let st = lock_global();
    st.check_ready()?;
    st.sessions
        .get(&hSession)
        .cloned()
        .ok_or(CKR_SESSION_HANDLE_INVALID)
}

fn ffi_guard<F: FnOnce() -> CK_RV>(f: F) -> CK_RV {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(rv) => rv,
        Err(_) => CKR_GENERAL_ERROR,
    }
}

// ============================================================================
// Unsupported V2 / Out-of-Scope Stubs (return CKR_FUNCTION_NOT_SUPPORTED)
// ============================================================================
macro_rules! unsupported_fn {
    ($name:ident ( $($arg:ident : $ty:ty),* )) => {
        #[no_mangle]
        pub extern "C" fn $name( $(_: $ty),* ) -> CK_RV {
            CKR_FUNCTION_NOT_SUPPORTED
        }
    };
}

unsupported_fn!(C_InitToken(_s: CK_SLOT_ID, _p: CK_UTF8CHAR_PTR, _l: CK_ULONG, _lbl: CK_UTF8CHAR_PTR));
unsupported_fn!(C_InitPIN(_s: CK_SESSION_HANDLE, _p: CK_UTF8CHAR_PTR, _l: CK_ULONG));
unsupported_fn!(C_SetPIN(_s: CK_SESSION_HANDLE, _o: CK_UTF8CHAR_PTR, _ol: CK_ULONG, _n: CK_UTF8CHAR_PTR, _nl: CK_ULONG));
unsupported_fn!(C_GetOperationState(_s: CK_SESSION_HANDLE, _o: CK_BYTE_PTR, _l: CK_ULONG_PTR));
unsupported_fn!(C_SetOperationState(_s: CK_SESSION_HANDLE, _o: CK_BYTE_PTR, _l: CK_ULONG, _e: CK_OBJECT_HANDLE, _a: CK_OBJECT_HANDLE));
unsupported_fn!(C_CreateObject(_s: CK_SESSION_HANDLE, _t: CK_ATTRIBUTE_PTR, _c: CK_ULONG, _h: CK_OBJECT_HANDLE_PTR));
unsupported_fn!(C_CopyObject(_s: CK_SESSION_HANDLE, _o: CK_OBJECT_HANDLE, _t: CK_ATTRIBUTE_PTR, _c: CK_ULONG, _h: CK_OBJECT_HANDLE_PTR));
unsupported_fn!(C_DestroyObject(_s: CK_SESSION_HANDLE, _o: CK_OBJECT_HANDLE));
unsupported_fn!(C_GetObjectSize(_s: CK_SESSION_HANDLE, _o: CK_OBJECT_HANDLE, _l: CK_ULONG_PTR));
unsupported_fn!(C_SetAttributeValue(_s: CK_SESSION_HANDLE, _o: CK_OBJECT_HANDLE, _t: CK_ATTRIBUTE_PTR, _c: CK_ULONG));
unsupported_fn!(C_EncryptUpdate(_s: CK_SESSION_HANDLE, _p: CK_BYTE_PTR, _pl: CK_ULONG, _e: CK_BYTE_PTR, _el: CK_ULONG_PTR));
unsupported_fn!(C_EncryptFinal(_s: CK_SESSION_HANDLE, _e: CK_BYTE_PTR, _el: CK_ULONG_PTR));
unsupported_fn!(C_DecryptUpdate(_s: CK_SESSION_HANDLE, _p: CK_BYTE_PTR, _pl: CK_ULONG, _e: CK_BYTE_PTR, _el: CK_ULONG_PTR));
unsupported_fn!(C_DecryptFinal(_s: CK_SESSION_HANDLE, _e: CK_BYTE_PTR, _el: CK_ULONG_PTR));
unsupported_fn!(C_DigestKey(_s: CK_SESSION_HANDLE, _k: CK_OBJECT_HANDLE));
unsupported_fn!(C_SignRecoverInit(_s: CK_SESSION_HANDLE, _m: CK_MECHANISM_PTR, _k: CK_OBJECT_HANDLE));
unsupported_fn!(C_SignRecover(_s: CK_SESSION_HANDLE, _d: CK_BYTE_PTR, _dl: CK_ULONG, _sg: CK_BYTE_PTR, _sl: CK_ULONG_PTR));
unsupported_fn!(C_VerifyRecoverInit(_s: CK_SESSION_HANDLE, _m: CK_MECHANISM_PTR, _k: CK_OBJECT_HANDLE));
unsupported_fn!(C_VerifyRecover(_s: CK_SESSION_HANDLE, _sg: CK_BYTE_PTR, _sl: CK_ULONG, _d: CK_BYTE_PTR, _dl: CK_ULONG_PTR));
unsupported_fn!(C_DigestEncryptUpdate(_s: CK_SESSION_HANDLE, _p: CK_BYTE_PTR, _pl: CK_ULONG, _e: CK_BYTE_PTR, _el: CK_ULONG_PTR));
unsupported_fn!(C_DecryptDigestUpdate(_s: CK_SESSION_HANDLE, _p: CK_BYTE_PTR, _pl: CK_ULONG, _e: CK_BYTE_PTR, _el: CK_ULONG_PTR));
unsupported_fn!(C_SignEncryptUpdate(_s: CK_SESSION_HANDLE, _p: CK_BYTE_PTR, _pl: CK_ULONG, _e: CK_BYTE_PTR, _el: CK_ULONG_PTR));
unsupported_fn!(C_DecryptVerifyUpdate(_s: CK_SESSION_HANDLE, _p: CK_BYTE_PTR, _pl: CK_ULONG, _e: CK_BYTE_PTR, _el: CK_ULONG_PTR));
unsupported_fn!(C_GenerateKey(_s: CK_SESSION_HANDLE, _m: CK_MECHANISM_PTR, _t: CK_ATTRIBUTE_PTR, _c: CK_ULONG, _k: CK_OBJECT_HANDLE_PTR));
unsupported_fn!(C_GenerateKeyPair(_s: CK_SESSION_HANDLE, _m: CK_MECHANISM_PTR, _pt: CK_ATTRIBUTE_PTR, _pc: CK_ULONG, _rt: CK_ATTRIBUTE_PTR, _rc: CK_ULONG, _pk: CK_OBJECT_HANDLE_PTR, _rk: CK_OBJECT_HANDLE_PTR));
unsupported_fn!(C_WrapKey(_s: CK_SESSION_HANDLE, _m: CK_MECHANISM_PTR, _w: CK_OBJECT_HANDLE, _k: CK_OBJECT_HANDLE, _o: CK_BYTE_PTR, _ol: CK_ULONG_PTR));
unsupported_fn!(C_UnwrapKey(_s: CK_SESSION_HANDLE, _m: CK_MECHANISM_PTR, _u: CK_OBJECT_HANDLE, _w: CK_BYTE_PTR, _wl: CK_ULONG, _t: CK_ATTRIBUTE_PTR, _c: CK_ULONG, _k: CK_OBJECT_HANDLE_PTR));
unsupported_fn!(C_DeriveKey(_s: CK_SESSION_HANDLE, _m: CK_MECHANISM_PTR, _b: CK_OBJECT_HANDLE, _t: CK_ATTRIBUTE_PTR, _c: CK_ULONG, _k: CK_OBJECT_HANDLE_PTR));
unsupported_fn!(C_SeedRandom(_s: CK_SESSION_HANDLE, _p: CK_BYTE_PTR, _l: CK_ULONG));
unsupported_fn!(C_GenerateRandom(_s: CK_SESSION_HANDLE, _p: CK_BYTE_PTR, _l: CK_ULONG));
unsupported_fn!(C_GetFunctionStatus(_s: CK_SESSION_HANDLE));
unsupported_fn!(C_CancelFunction(_s: CK_SESSION_HANDLE));
unsupported_fn!(C_WaitForSlotEvent(_f: CK_FLAGS, _s: CK_SLOT_ID_PTR, _r: CK_VOID_PTR));

// ============================================================================
// Function List Table
// ============================================================================
static mut FUNCTION_LIST: CK_FUNCTION_LIST = CK_FUNCTION_LIST {
    version: CK_VERSION { major: 2, minor: 40 },
    C_Initialize: Some(C_Initialize),
    C_Finalize: Some(C_Finalize),
    C_GetInfo: Some(C_GetInfo),
    C_GetFunctionList: Some(C_GetFunctionList),
    C_GetSlotList: Some(C_GetSlotList),
    C_GetSlotInfo: Some(C_GetSlotInfo),
    C_GetTokenInfo: Some(C_GetTokenInfo),
    C_GetMechanismList: Some(C_GetMechanismList),
    C_GetMechanismInfo: Some(C_GetMechanismInfo),
    C_InitToken: Some(C_InitToken),
    C_InitPIN: Some(C_InitPIN),
    C_SetPIN: Some(C_SetPIN),
    C_OpenSession: Some(C_OpenSession),
    C_CloseSession: Some(C_CloseSession),
    C_CloseAllSessions: Some(C_CloseAllSessions),
    C_GetSessionInfo: Some(C_GetSessionInfo),
    C_GetOperationState: Some(C_GetOperationState),
    C_SetOperationState: Some(C_SetOperationState),
    C_Login: Some(C_Login),
    C_Logout: Some(C_Logout),
    C_CreateObject: Some(C_CreateObject),
    C_CopyObject: Some(C_CopyObject),
    C_DestroyObject: Some(C_DestroyObject),
    C_GetObjectSize: Some(C_GetObjectSize),
    C_GetAttributeValue: Some(C_GetAttributeValue),
    C_SetAttributeValue: Some(C_SetAttributeValue),
    C_FindObjectsInit: Some(C_FindObjectsInit),
    C_FindObjects: Some(C_FindObjects),
    C_FindObjectsFinal: Some(C_FindObjectsFinal),
    C_EncryptInit: Some(C_EncryptInit),
    C_Encrypt: Some(C_Encrypt),
    C_EncryptUpdate: Some(C_EncryptUpdate),
    C_EncryptFinal: Some(C_EncryptFinal),
    C_DecryptInit: Some(C_DecryptInit),
    C_Decrypt: Some(C_Decrypt),
    C_DecryptUpdate: Some(C_DecryptUpdate),
    C_DecryptFinal: Some(C_DecryptFinal),
    C_DigestInit: Some(C_DigestInit),
    C_Digest: Some(C_Digest),
    C_DigestUpdate: Some(C_DigestUpdate),
    C_DigestKey: Some(C_DigestKey),
    C_DigestFinal: Some(C_DigestFinal),
    C_SignInit: Some(C_SignInit),
    C_Sign: Some(C_Sign),
    C_SignUpdate: Some(C_SignUpdate),
    C_SignFinal: Some(C_SignFinal),
    C_SignRecoverInit: Some(C_SignRecoverInit),
    C_SignRecover: Some(C_SignRecover),
    C_VerifyInit: Some(C_VerifyInit),
    C_Verify: Some(C_Verify),
    C_VerifyUpdate: Some(C_VerifyUpdate),
    C_VerifyFinal: Some(C_VerifyFinal),
    C_VerifyRecoverInit: Some(C_VerifyRecoverInit),
    C_VerifyRecover: Some(C_VerifyRecover),
    C_DigestEncryptUpdate: Some(C_DigestEncryptUpdate),
    C_DecryptDigestUpdate: Some(C_DecryptDigestUpdate),
    C_SignEncryptUpdate: Some(C_SignEncryptUpdate),
    C_DecryptVerifyUpdate: Some(C_DecryptVerifyUpdate),
    C_GenerateKey: Some(C_GenerateKey),
    C_GenerateKeyPair: Some(C_GenerateKeyPair),
    C_WrapKey: Some(C_WrapKey),
    C_UnwrapKey: Some(C_UnwrapKey),
    C_DeriveKey: Some(C_DeriveKey),
    C_SeedRandom: Some(C_SeedRandom),
    C_GenerateRandom: Some(C_GenerateRandom),
    C_GetFunctionStatus: Some(C_GetFunctionStatus),
    C_CancelFunction: Some(C_CancelFunction),
    C_WaitForSlotEvent: Some(C_WaitForSlotEvent),
};

// ============================================================================
// Core V1 PKCS#11 Functions
// ============================================================================

#[no_mangle]
pub extern "C" fn C_GetFunctionList(ppFunctionList: CK_FUNCTION_LIST_PTR_PTR) -> CK_RV {
    ffi_guard(|| {
        if ppFunctionList.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        unsafe {
            *ppFunctionList = ptr::addr_of_mut!(FUNCTION_LIST);
        }
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_Initialize(_pInitArgs: CK_VOID_PTR) -> CK_RV {
    ffi_guard(|| {
        let mut st = lock_global();
        let pid = std::process::id();
        if st.initialized && st.init_pid == pid {
            return CKR_CRYPTOKI_ALREADY_INITIALIZED;
        }
        // Allow re-init cleanly in a forked child process
        let cfg = ModuleConfig::load().ok();
        if let Some(ref c) = cfg {
            if c.insecure_skip_verify {
                eprintln!(
                    "[ckpkcs11] WARNING: insecure_skip_verify=true — TLS server certificate verification is DISABLED; do NOT use in production!"
                );
            }
        }
        let cn = cfg
            .as_ref()
            .map(|c| c.client_cert_cn())
            .unwrap_or_else(|| "unconfigured".to_string());
        st.token_label = format!("CryptKeeper ({cn})");
        st.config = cfg;
        st.sessions.clear();
        st.init_pid = pid;
        st.initialized = true;
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_Finalize(pReserved: CK_VOID_PTR) -> CK_RV {
    ffi_guard(|| {
        if !pReserved.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let mut st = lock_global();
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        st.sessions.clear();
        st.config = None;
        st.initialized = false;
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_GetInfo(pInfo: *mut CK_INFO) -> CK_RV {
    ffi_guard(|| {
        if pInfo.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let st = lock_global();
        if let Err(rv) = st.check_ready() {
            return rv;
        }
        unsafe {
            *pInfo = CK_INFO {
                cryptokiVersion: CK_VERSION { major: 2, minor: 40 },
                manufacturerID: pad_ascii("CryptKeeper"),
                flags: 0,
                libraryDescription: pad_ascii("CryptKeeper KMIP PKCS#11 Module"),
                libraryVersion: CK_VERSION { major: 0, minor: 2 },
            };
        }
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_GetSlotList(
    _tokenPresent: CK_BBOOL,
    pSlotList: CK_SLOT_ID_PTR,
    pulCount: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pulCount.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let st = lock_global();
        if let Err(rv) = st.check_ready() {
            return rv;
        }
        unsafe {
            if pSlotList.is_null() {
                *pulCount = 1;
                return CKR_OK;
            }
            if *pulCount < 1 {
                *pulCount = 1;
                return CKR_BUFFER_TOO_SMALL;
            }
            *pSlotList = 0;
            *pulCount = 1;
        }
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_GetSlotInfo(slotID: CK_SLOT_ID, pInfo: *mut CK_SLOT_INFO) -> CK_RV {
    ffi_guard(|| {
        if pInfo.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if slotID != 0 {
            return CKR_SLOT_ID_INVALID;
        }
        let st = lock_global();
        if let Err(rv) = st.check_ready() {
            return rv;
        }
        unsafe {
            *pInfo = CK_SLOT_INFO {
                slotDescription: pad_ascii("CryptKeeper KMIP Virtual Slot 0"),
                manufacturerID: pad_ascii("CryptKeeper"),
                flags: CKF_TOKEN_PRESENT | CKF_HW_SLOT,
                hardwareVersion: CK_VERSION { major: 2, minor: 0 },
                firmwareVersion: CK_VERSION { major: 2, minor: 1 },
            };
        }
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_GetTokenInfo(slotID: CK_SLOT_ID, pInfo: *mut CK_TOKEN_INFO) -> CK_RV {
    ffi_guard(|| {
        if pInfo.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if slotID != 0 {
            return CKR_SLOT_ID_INVALID;
        }
        let st = lock_global();
        if let Err(rv) = st.check_ready() {
            return rv;
        }
        unsafe {
            *pInfo = CK_TOKEN_INFO {
                label: pad_ascii(&st.token_label),
                manufacturerID: pad_ascii("CryptKeeper"),
                model: pad_ascii("KMIP-2.1-PQC"),
                serialNumber: pad_ascii("CK-SLOT-0000"),
                flags: CKF_WRITE_PROTECTED
                    | CKF_LOGIN_REQUIRED
                    | CKF_USER_PIN_INITIALIZED
                    | CKF_TOKEN_INITIALIZED,
                ulMaxSessionCount: CK_EFFECTIVELY_INFINITE,
                ulSessionCount: st.sessions.len() as CK_ULONG,
                ulMaxRwSessionCount: 0,
                ulRwSessionCount: 0,
                ulMaxPinLen: 256,
                ulMinPinLen: 0,
                ulTotalPublicMemory: CK_UNAVAILABLE_INFORMATION,
                ulFreePublicMemory: CK_UNAVAILABLE_INFORMATION,
                ulTotalPrivateMemory: CK_UNAVAILABLE_INFORMATION,
                ulFreePrivateMemory: CK_UNAVAILABLE_INFORMATION,
                hardwareVersion: CK_VERSION { major: 2, minor: 0 },
                firmwareVersion: CK_VERSION { major: 2, minor: 1 },
                utcTime: [b'0'; 16],
            };
        }
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_GetMechanismList(
    slotID: CK_SLOT_ID,
    pMechanismList: CK_MECHANISM_TYPE_PTR,
    pulCount: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pulCount.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if slotID != 0 {
            return CKR_SLOT_ID_INVALID;
        }
        let st = lock_global();
        if let Err(rv) = st.check_ready() {
            return rv;
        }
        let count = SUPPORTED_MECHANISMS.len() as CK_ULONG;
        unsafe {
            if pMechanismList.is_null() {
                *pulCount = count;
                return CKR_OK;
            }
            if *pulCount < count {
                *pulCount = count;
                return CKR_BUFFER_TOO_SMALL;
            }
            ptr::copy_nonoverlapping(
                SUPPORTED_MECHANISMS.as_ptr(),
                pMechanismList,
                SUPPORTED_MECHANISMS.len(),
            );
            *pulCount = count;
        }
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_GetMechanismInfo(
    slotID: CK_SLOT_ID,
    type_: CK_MECHANISM_TYPE,
    pInfo: CK_MECHANISM_INFO_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pInfo.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if slotID != 0 {
            return CKR_SLOT_ID_INVALID;
        }
        let st = lock_global();
        if let Err(rv) = st.check_ready() {
            return rv;
        }
        let info = match type_ {
            CKM_RSA_PKCS | CKM_SHA256_RSA_PKCS | CKM_SHA384_RSA_PKCS | CKM_SHA512_RSA_PKCS
            | CKM_RSA_PKCS_PSS | CKM_SHA256_RSA_PKCS_PSS | CKM_SHA384_RSA_PKCS_PSS
            | CKM_SHA512_RSA_PKCS_PSS => CK_MECHANISM_INFO {
                ulMinKeySize: 2048,
                ulMaxKeySize: 4096,
                flags: CKF_SIGN | CKF_VERIFY,
            },
            CKM_RSA_PKCS_OAEP => CK_MECHANISM_INFO {
                ulMinKeySize: 2048,
                ulMaxKeySize: 4096,
                flags: CKF_ENCRYPT | CKF_DECRYPT,
            },
            CKM_ECDSA | CKM_ECDSA_SHA256 | CKM_ECDSA_SHA384 | CKM_ECDSA_SHA512 => {
                CK_MECHANISM_INFO { ulMinKeySize: 256, ulMaxKeySize: 384, flags: CKF_SIGN | CKF_VERIFY }
            }
            CKM_EDDSA => {
                CK_MECHANISM_INFO { ulMinKeySize: 256, ulMaxKeySize: 256, flags: CKF_SIGN | CKF_VERIFY }
            }
            CKM_AES_GCM | CKM_AES_CBC_PAD => {
                CK_MECHANISM_INFO { ulMinKeySize: 128, ulMaxKeySize: 256, flags: CKF_ENCRYPT | CKF_DECRYPT }
            }
            CKM_SHA256 | CKM_SHA384 | CKM_SHA512 => {
                CK_MECHANISM_INFO { ulMinKeySize: 0, ulMaxKeySize: 0, flags: CKF_DIGEST }
            }
            CKM_CK_ML_DSA => {
                CK_MECHANISM_INFO { ulMinKeySize: 65, ulMaxKeySize: 87, flags: CKF_SIGN | CKF_VERIFY }
            }
            _ => return CKR_MECHANISM_INVALID,
        };
        unsafe { *pInfo = info };
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_OpenSession(
    slotID: CK_SLOT_ID,
    flags: CK_FLAGS,
    _pApplication: CK_VOID_PTR,
    _Notify: CK_NOTIFY,
    phSession: CK_SESSION_HANDLE_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if phSession.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if slotID != 0 {
            return CKR_SLOT_ID_INVALID;
        }
        if flags & CKF_SERIAL_SESSION == 0 {
            return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
        }
        if flags & CKF_RW_SESSION != 0 {
            return CKR_TOKEN_WRITE_PROTECTED;
        }
        let mut st = lock_global();
        if let Err(rv) = st.check_ready() {
            return rv;
        }
        let cfg = match &st.config {
            Some(c) => c.clone(),
            None => return CKR_DEVICE_ERROR,
        };
        let handle = st.next_session_handle;
        st.next_session_handle += 1;
        st.sessions.insert(handle, Arc::new(Mutex::new(Session::new(cfg))));
        unsafe { *phSession = handle };
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_CloseSession(hSession: CK_SESSION_HANDLE) -> CK_RV {
    ffi_guard(|| {
        let mut st = lock_global();
        if let Err(rv) = st.check_ready() {
            return rv;
        }
        if st.sessions.remove(&hSession).is_none() {
            return CKR_SESSION_HANDLE_INVALID;
        }
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_CloseAllSessions(slotID: CK_SLOT_ID) -> CK_RV {
    ffi_guard(|| {
        if slotID != 0 {
            return CKR_SLOT_ID_INVALID;
        }
        let mut st = lock_global();
        if let Err(rv) = st.check_ready() {
            return rv;
        }
        st.sessions.clear();
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_GetSessionInfo(hSession: CK_SESSION_HANDLE, pInfo: *mut CK_SESSION_INFO) -> CK_RV {
    ffi_guard(|| {
        if pInfo.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let sess = lock_session(&sess_arc);
        unsafe {
            *pInfo = CK_SESSION_INFO {
                slotID: 0,
                state: if sess.logged_in {
                    CKS_RO_USER_FUNCTIONS
                } else {
                    CKS_RO_PUBLIC_SESSION
                },
                flags: CKF_SERIAL_SESSION,
                ulDeviceError: 0,
            };
        }
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_Login(
    hSession: CK_SESSION_HANDLE,
    userType: CK_USER_TYPE,
    _pPin: CK_UTF8CHAR_PTR,
    _ulPinLen: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if userType == CKU_SO {
            return CKR_SESSION_READ_ONLY;
        }
        if userType != CKU_USER {
            return CKR_USER_TYPE_INVALID;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        if sess.logged_in {
            return CKR_USER_ALREADY_LOGGED_IN;
        }
        // Authentication is enforced by the mTLS client certificate configured in pkcs11.json;
        // PIN is accepted as a no-op per the CryptKeeper PKCS#11 design brief.
        sess.logged_in = true;
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_Logout(hSession: CK_SESSION_HANDLE) -> CK_RV {
    ffi_guard(|| {
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        if !sess.logged_in {
            return CKR_USER_NOT_LOGGED_IN;
        }
        sess.logged_in = false;
        CKR_OK
    })
}

// ============================================================================
// Object Discovery & Attributes
// ============================================================================

#[no_mangle]
pub extern "C" fn C_FindObjectsInit(
    hSession: CK_SESSION_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulCount: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if ulCount > 0 && pTemplate.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        if sess.find_op.is_some() {
            return CKR_OPERATION_ACTIVE;
        }

        // Parse optional filter template safely
        let mut filter_label: Option<String> = None;
        let mut filter_id: Option<String> = None;
        let mut filter_class: Option<CK_OBJECT_CLASS> = None;
        let mut filter_key_type: Option<CK_KEY_TYPE> = None;

        if ulCount > 0 {
            let attrs = unsafe { slice::from_raw_parts(pTemplate, ulCount as usize) };
            for a in attrs {
                if a.pValue.is_null() || a.ulValueLen == 0 {
                    continue;
                }
                let raw = unsafe { slice::from_raw_parts(a.pValue as *const u8, a.ulValueLen as usize) };
                match a.type_ {
                    CKA_LABEL => {
                        if let Ok(s) = std::str::from_utf8(raw) {
                            filter_label = Some(s.to_string());
                        }
                    }
                    CKA_ID => {
                        if let Ok(s) = std::str::from_utf8(raw) {
                            filter_id = Some(s.to_string());
                        }
                    }
                    CKA_CLASS if raw.len() == std::mem::size_of::<CK_OBJECT_CLASS>() => {
                        let v = unsafe { *(a.pValue as *const CK_OBJECT_CLASS) };
                        filter_class = Some(v);
                    }
                    CKA_KEY_TYPE if raw.len() == std::mem::size_of::<CK_KEY_TYPE>() => {
                        let v = unsafe { *(a.pValue as *const CK_KEY_TYPE) };
                        filter_key_type = Some(v);
                    }
                    _ => {}
                }
            }
        }

        let mut locate_payload = Vec::new();
        if let Some(ref lbl) = filter_label {
            locate_payload.push(Item::structure(
                ttlv::TAG_ATTRIBUTE,
                vec![
                    Item::text(ttlv::TAG_ATTRIBUTE_NAME, "Name"),
                    Item::structure(
                        ttlv::TAG_ATTRIBUTE_VALUE,
                        vec![
                            Item::text(ttlv::TAG_NAME_VALUE, lbl.clone()),
                            Item::enumeration(ttlv::TAG_NAME_TYPE, 1),
                        ],
                    ),
                ],
            ));
        }

        let resp = match sess.conn.call(ttlv::OP_LOCATE, locate_payload) {
            Ok(r) => r,
            Err(e) => return map_kmip_err(e, CKR_DEVICE_ERROR),
        };

        let logged_in = sess.logged_in;
        let mut matches = Vec::new();
        for uid_item in resp.find_all(ttlv::TAG_UNIQUE_IDENTIFIER) {
            let Some(uid) = uid_item.as_str() else { continue };
            if let Some(ref fid) = filter_id {
                if fid != uid {
                    continue;
                }
            }
            if let Ok(handles) = sess.resolve_kmip_objects(uid) {
                for h in handles {
                    if let Some(obj) = sess.objects.get(&h) {
                        // Only expose Active (KMIP State=2) keys in PKCS#11 discovery.
                        if obj.kmip_state != 2 {
                            continue;
                        }
                        // PKCS#11 spec: private objects (CKA_PRIVATE=TRUE) must not be
                        // visible in a public (unauthenticated) session.
                        if !logged_in && obj.obj_class != CKO_PUBLIC_KEY {
                            continue;
                        }
                        if filter_class.map_or(false, |c| c != obj.obj_class) {
                            continue;
                        }
                        if filter_key_type.map_or(false, |kt| kt != obj.key_type) {
                            continue;
                        }
                        if filter_label.as_deref().map_or(false, |l| l != obj.label) {
                            continue;
                        }
                        matches.push(h);
                    }
                }
            }
        }
        sess.find_op = Some(FindOp { matches, cursor: 0 });
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_FindObjects(
    hSession: CK_SESSION_HANDLE,
    phObject: CK_OBJECT_HANDLE_PTR,
    ulMaxObjectCount: CK_ULONG,
    pulObjectCount: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pulObjectCount.is_null() || (ulMaxObjectCount > 0 && phObject.is_null()) {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let Some(ref mut op) = sess.find_op else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        let remaining = op.matches.len().saturating_sub(op.cursor);
        let take = remaining.min(ulMaxObjectCount as usize);
        if take > 0 {
            unsafe {
                ptr::copy_nonoverlapping(op.matches[op.cursor..].as_ptr(), phObject, take);
            }
            op.cursor += take;
        }
        unsafe { *pulObjectCount = take as CK_ULONG };
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_FindObjectsFinal(hSession: CK_SESSION_HANDLE) -> CK_RV {
    ffi_guard(|| {
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        if sess.find_op.take().is_none() {
            return CKR_OPERATION_NOT_INITIALIZED;
        }
        CKR_OK
    })
}

fn write_attr(attr: &mut CK_ATTRIBUTE, data: &[u8]) -> CK_RV {
    if attr.pValue.is_null() {
        attr.ulValueLen = data.len() as CK_ULONG;
        return CKR_OK;
    }
    if (attr.ulValueLen as usize) < data.len() {
        // PKCS#11 v2.40 §5.7: set ulValueLen to the required length on CKR_BUFFER_TOO_SMALL.
        attr.ulValueLen = data.len() as CK_ULONG;
        return CKR_BUFFER_TOO_SMALL;
    }
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr(), attr.pValue as *mut u8, data.len());
    }
    attr.ulValueLen = data.len() as CK_ULONG;
    CKR_OK
}

fn write_opt_attr(attr: &mut CK_ATTRIBUTE, data: Option<&[u8]>) -> CK_RV {
    match data {
        Some(bytes) => write_attr(attr, bytes),
        None => {
            attr.ulValueLen = CK_UNAVAILABLE_INFORMATION;
            CKR_ATTRIBUTE_TYPE_INVALID
        }
    }
}

#[no_mangle]
pub extern "C" fn C_GetAttributeValue(
    hSession: CK_SESSION_HANDLE,
    hObject: CK_OBJECT_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulCount: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if ulCount > 0 && pTemplate.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let sess = lock_session(&sess_arc);
        let Some(obj) = sess.objects.get(&hObject) else {
            return CKR_OBJECT_HANDLE_INVALID;
        };
        if !sess.logged_in && obj.obj_class != CKO_PUBLIC_KEY {
            return CKR_OBJECT_HANDLE_INVALID;
        }

        let attrs = unsafe { slice::from_raw_parts_mut(pTemplate, ulCount as usize) };
        let mut worst_rv = CKR_OK;
        let is_pub = obj.obj_class == CKO_PUBLIC_KEY;

        for a in attrs.iter_mut() {
            let rv = match a.type_ {
                CKA_CLASS => write_attr(a, &obj.obj_class.to_ne_bytes()),
                CKA_TOKEN => write_attr(a, &[CK_TRUE]),
                CKA_PRIVATE => write_attr(a, &[if is_pub { CK_FALSE } else { CK_TRUE }]),
                CKA_SENSITIVE => write_attr(a, &[if is_pub { CK_FALSE } else { CK_TRUE }]),
                CKA_ALWAYS_SENSITIVE => write_attr(a, &[if is_pub { CK_FALSE } else { CK_TRUE }]),
                CKA_EXTRACTABLE => write_attr(a, &[if is_pub { CK_TRUE } else { CK_FALSE }]),
                CKA_NEVER_EXTRACTABLE => write_attr(a, &[if is_pub { CK_FALSE } else { CK_TRUE }]),
                CKA_LOCAL => write_attr(a, &[CK_TRUE]),
                CKA_MODIFIABLE => write_attr(a, &[CK_FALSE]),
                CKA_COPYABLE => write_attr(a, &[CK_FALSE]),
                CKA_DESTROYABLE => write_attr(a, &[CK_FALSE]),
                CKA_ALWAYS_AUTHENTICATE => write_attr(a, &[CK_FALSE]),
                CKA_LABEL => write_attr(a, obj.label.as_bytes()),
                CKA_ID => write_attr(a, obj.kmip_uid.as_bytes()),
                CKA_KEY_TYPE => write_attr(a, &obj.key_type.to_ne_bytes()),
                // Usage attributes derived from KMIP Cryptographic Usage Mask & object class
                CKA_SIGN => write_attr(
                    a,
                    &[if !is_pub && (obj.usage_mask & 0x01 != 0) { CK_TRUE } else { CK_FALSE }],
                ),
                CKA_SIGN_RECOVER => write_attr(a, &[CK_FALSE]),
                CKA_VERIFY => write_attr(
                    a,
                    &[if obj.usage_mask & 0x02 != 0 { CK_TRUE } else { CK_FALSE }],
                ),
                CKA_VERIFY_RECOVER => write_attr(a, &[CK_FALSE]),
                CKA_ENCRYPT => write_attr(
                    a,
                    &[if obj.usage_mask & 0x04 != 0 { CK_TRUE } else { CK_FALSE }],
                ),
                CKA_DECRYPT => write_attr(
                    a,
                    &[if !is_pub && (obj.usage_mask & 0x08 != 0) { CK_TRUE } else { CK_FALSE }],
                ),
                CKA_WRAP => write_attr(a, &[CK_FALSE]),
                CKA_UNWRAP => write_attr(a, &[CK_FALSE]),
                CKA_DERIVE => write_attr(a, &[CK_FALSE]),
                CKA_MODULUS => write_opt_attr(a, obj.pub_attrs.modulus.as_deref()),
                CKA_PUBLIC_EXPONENT => write_opt_attr(a, obj.pub_attrs.public_exponent.as_deref()),
                CKA_MODULUS_BITS => {
                    if obj.key_type == CKK_RSA {
                        write_attr(a, &(obj.key_bits as CK_ULONG).to_ne_bytes())
                    } else {
                        a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                        CKR_ATTRIBUTE_TYPE_INVALID
                    }
                }
                CKA_EC_PARAMS => write_opt_attr(a, obj.pub_attrs.ec_params.as_deref()),
                CKA_EC_POINT => write_opt_attr(a, obj.pub_attrs.ec_point.as_deref()),
                CKA_VALUE_LEN => {
                    if obj.obj_class == CKO_SECRET_KEY {
                        write_attr(a, &((obj.key_bits / 8) as CK_ULONG).to_ne_bytes())
                    } else {
                        a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                        CKR_ATTRIBUTE_TYPE_INVALID
                    }
                }
                _ => {
                    a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                    CKR_ATTRIBUTE_TYPE_INVALID
                }
            };
            if rv != CKR_OK && worst_rv == CKR_OK {
                worst_rv = rv;
            }
        }
        worst_rv
    })
}

// ============================================================================
// Local Digests (CKM_SHA256 / 384 / 512 — never round-tripped to server)
// ============================================================================

#[no_mangle]
pub extern "C" fn C_DigestInit(hSession: CK_SESSION_HANDLE, pMechanism: CK_MECHANISM_PTR) -> CK_RV {
    ffi_guard(|| {
        if pMechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let mech = unsafe { (*pMechanism).mechanism };
        match DigestOp::new(mech) {
            Ok(op) => {
                sess.digest_op = Some(op);
                CKR_OK
            }
            Err(rv) => rv,
        }
    })
}

#[no_mangle]
pub extern "C" fn C_Digest(
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pDigest: CK_BYTE_PTR,
    pulDigestLen: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pulDigestLen.is_null() || (ulDataLen > 0 && pData.is_null()) {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let Some(ref op) = sess.digest_op else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        let out_len = op.output_len() as CK_ULONG;
        unsafe {
            if pDigest.is_null() {
                *pulDigestLen = out_len;
                return CKR_OK;
            }
            if *pulDigestLen < out_len {
                *pulDigestLen = out_len;
                return CKR_BUFFER_TOO_SMALL;
            }
        }
        let mut op = sess.digest_op.take().unwrap();
        if ulDataLen > 0 {
            let input = unsafe { slice::from_raw_parts(pData, ulDataLen as usize) };
            op.update(input);
        }
        let out = op.finalize();
        unsafe {
            ptr::copy_nonoverlapping(out.as_ptr(), pDigest, out.len());
            *pulDigestLen = out.len() as CK_ULONG;
        }
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_DigestUpdate(
    hSession: CK_SESSION_HANDLE,
    pPart: CK_BYTE_PTR,
    ulPartLen: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if ulPartLen > 0 && pPart.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let Some(ref mut op) = sess.digest_op else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        if ulPartLen > 0 {
            let input = unsafe { slice::from_raw_parts(pPart, ulPartLen as usize) };
            op.update(input);
        }
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_DigestFinal(
    hSession: CK_SESSION_HANDLE,
    pDigest: CK_BYTE_PTR,
    pulDigestLen: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pulDigestLen.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let Some(ref op) = sess.digest_op else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        let out_len = op.output_len() as CK_ULONG;
        unsafe {
            if pDigest.is_null() {
                *pulDigestLen = out_len;
                return CKR_OK;
            }
            if *pulDigestLen < out_len {
                *pulDigestLen = out_len;
                return CKR_BUFFER_TOO_SMALL;
            }
        }
        let out = sess.digest_op.take().unwrap().finalize();
        unsafe {
            ptr::copy_nonoverlapping(out.as_ptr(), pDigest, out.len());
            *pulDigestLen = out.len() as CK_ULONG;
        }
        CKR_OK
    })
}

// ============================================================================
// Mechanism Translation Helpers (PKCS#11 -> OASIS KMIP CryptographicParameters)
// ============================================================================

fn ckm_hash_to_kmip(hash_mech: CK_MECHANISM_TYPE) -> Option<u32> {
    match hash_mech {
        CKM_SHA256 => Some(ttlv::HASH_SHA256),
        CKM_SHA384 => Some(ttlv::HASH_SHA384),
        CKM_SHA512 => Some(ttlv::HASH_SHA512),
        _ => None,
    }
}

fn validate_sign_mech(obj: &KeyObject, mech: CK_MECHANISM_TYPE) -> Result<(), CK_RV> {
    match (obj.key_type, mech) {
        (
            CKK_RSA,
            CKM_RSA_PKCS
            | CKM_SHA256_RSA_PKCS
            | CKM_SHA384_RSA_PKCS
            | CKM_SHA512_RSA_PKCS
            | CKM_RSA_PKCS_PSS
            | CKM_SHA256_RSA_PKCS_PSS
            | CKM_SHA384_RSA_PKCS_PSS
            | CKM_SHA512_RSA_PKCS_PSS,
        ) => Ok(()),
        (CKK_EC, CKM_ECDSA | CKM_ECDSA_SHA256 | CKM_ECDSA_SHA384 | CKM_ECDSA_SHA512) => Ok(()),
        (CKK_EC_EDWARDS, CKM_EDDSA) => Ok(()),
        (CKK_CK_ML_DSA, CKM_CK_ML_DSA) => Ok(()),
        (_, m) if SUPPORTED_MECHANISMS.contains(&m) => Err(CKR_KEY_TYPE_INCONSISTENT),
        _ => Err(CKR_MECHANISM_INVALID),
    }
}

fn parse_pss_params(
    pMechanism: CK_MECHANISM_PTR,
) -> Result<(Option<CK_MECHANISM_TYPE>, Option<u32>), CK_RV> {
    let mech = unsafe { &*pMechanism };
    if matches!(
        mech.mechanism,
        CKM_RSA_PKCS_PSS
            | CKM_SHA256_RSA_PKCS_PSS
            | CKM_SHA384_RSA_PKCS_PSS
            | CKM_SHA512_RSA_PKCS_PSS
    ) {
        if mech.pParameter.is_null() {
            if mech.mechanism == CKM_RSA_PKCS_PSS {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            return Ok((None, None));
        }
        if (mech.ulParameterLen as usize) != std::mem::size_of::<CK_RSA_PKCS_PSS_PARAMS>() {
            return Err(CKR_MECHANISM_PARAM_INVALID);
        }
        let p = unsafe { *(mech.pParameter as *const CK_RSA_PKCS_PSS_PARAMS) };
        if ckm_hash_to_kmip(p.hashAlg).is_none() {
            return Err(CKR_MECHANISM_PARAM_INVALID);
        }
        Ok((Some(p.hashAlg), Some(p.sLen as u32)))
    } else {
        Ok((None, None))
    }
}

/// Builds the KMIP CryptographicParameters + data tag (TagData vs TagDigestedData)
/// for Sign / SignatureVerify.
fn build_sign_kmip_payload(
    uid: String,
    op: &SignVerifyOp,
    msg: Vec<u8>,
) -> Result<Vec<Item>, CK_RV> {
    let mut cp_children: Vec<Item> = Vec::new();
    let is_digested = match op.mechanism {
        CKM_RSA_PKCS => {
            cp_children.push(Item::enumeration(ttlv::TAG_PADDING_METHOD, ttlv::PADDING_PKCS1V15));
            true // Caller passes DER DigestInfo (or raw pre-hashed bytes)
        }
        CKM_SHA256_RSA_PKCS => {
            cp_children.push(Item::enumeration(ttlv::TAG_PADDING_METHOD, ttlv::PADDING_PKCS1V15));
            cp_children.push(Item::enumeration(ttlv::TAG_HASHING_ALGORITHM, ttlv::HASH_SHA256));
            false
        }
        CKM_SHA384_RSA_PKCS => {
            cp_children.push(Item::enumeration(ttlv::TAG_PADDING_METHOD, ttlv::PADDING_PKCS1V15));
            cp_children.push(Item::enumeration(ttlv::TAG_HASHING_ALGORITHM, ttlv::HASH_SHA384));
            false
        }
        CKM_SHA512_RSA_PKCS => {
            cp_children.push(Item::enumeration(ttlv::TAG_PADDING_METHOD, ttlv::PADDING_PKCS1V15));
            cp_children.push(Item::enumeration(ttlv::TAG_HASHING_ALGORITHM, ttlv::HASH_SHA512));
            false
        }
        CKM_RSA_PKCS_PSS => {
            let h = op.pss_hash.and_then(ckm_hash_to_kmip).unwrap_or(ttlv::HASH_SHA256);
            cp_children.push(Item::enumeration(ttlv::TAG_PADDING_METHOD, ttlv::PADDING_PSS));
            cp_children.push(Item::enumeration(ttlv::TAG_HASHING_ALGORITHM, h));
            if let Some(sl) = op.pss_salt_len {
                if sl > 0 {
                    cp_children.push(Item::int(ttlv::TAG_SALT_LENGTH, sl as i32));
                }
            }
            true
        }
        CKM_SHA256_RSA_PKCS_PSS | CKM_SHA384_RSA_PKCS_PSS | CKM_SHA512_RSA_PKCS_PSS => {
            let default_h = match op.mechanism {
                CKM_SHA384_RSA_PKCS_PSS => ttlv::HASH_SHA384,
                CKM_SHA512_RSA_PKCS_PSS => ttlv::HASH_SHA512,
                _ => ttlv::HASH_SHA256,
            };
            let h = op.pss_hash.and_then(ckm_hash_to_kmip).unwrap_or(default_h);
            cp_children.push(Item::enumeration(ttlv::TAG_PADDING_METHOD, ttlv::PADDING_PSS));
            cp_children.push(Item::enumeration(ttlv::TAG_HASHING_ALGORITHM, h));
            if let Some(sl) = op.pss_salt_len {
                if sl > 0 {
                    cp_children.push(Item::int(ttlv::TAG_SALT_LENGTH, sl as i32));
                }
            }
            false
        }
        CKM_ECDSA => true, // Raw pre-hashed digest
        CKM_ECDSA_SHA256 => {
            cp_children.push(Item::enumeration(ttlv::TAG_HASHING_ALGORITHM, ttlv::HASH_SHA256));
            false
        }
        CKM_ECDSA_SHA384 => {
            cp_children.push(Item::enumeration(ttlv::TAG_HASHING_ALGORITHM, ttlv::HASH_SHA384));
            false
        }
        CKM_ECDSA_SHA512 => {
            cp_children.push(Item::enumeration(ttlv::TAG_HASHING_ALGORITHM, ttlv::HASH_SHA512));
            false
        }
        CKM_EDDSA | CKM_CK_ML_DSA => false,
        _ => return Err(CKR_MECHANISM_INVALID),
    };

    let mut payload = vec![Item::text(ttlv::TAG_UNIQUE_IDENTIFIER, uid)];
    if !cp_children.is_empty() {
        payload.push(Item::structure(ttlv::TAG_CRYPTOGRAPHIC_PARAMETERS, cp_children));
    }
    let data_tag = if is_digested {
        ttlv::TAG_DIGESTED_DATA
    } else {
        ttlv::TAG_DATA
    };
    payload.push(Item::bytes(data_tag, msg));
    Ok(payload)
}

// ============================================================================
// Sign & Verify (Single-shot + 16 MiB Buffered Multipart -> Single KMIP Call)
// ============================================================================

#[no_mangle]
pub extern "C" fn C_SignInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    ffi_guard(|| {
        if pMechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        if !sess.logged_in {
            return CKR_USER_NOT_LOGGED_IN;
        }
        let Some(obj) = sess.objects.get(&hKey) else {
            return CKR_KEY_HANDLE_INVALID;
        };
        let mech = unsafe { (*pMechanism).mechanism };
        if let Err(rv) = validate_sign_mech(obj, mech) {
            return rv;
        }
        let (pss_hash, pss_salt_len) = match parse_pss_params(pMechanism) {
            Ok(p) => p,
            Err(rv) => return rv,
        };
        sess.sign_op = Some(SignVerifyOp {
            key_handle: hKey,
            mechanism: mech,
            pss_hash,
            pss_salt_len,
            buffer: Vec::new(),
        });
        CKR_OK
    })
}

fn finish_sign(
    sess: &mut Session,
    extra: &[u8],
    pSignature: CK_BYTE_PTR,
    pulSignatureLen: CK_ULONG_PTR,
) -> CK_RV {
    let Some(ref op) = sess.sign_op else {
        return CKR_OPERATION_NOT_INITIALIZED;
    };
    let Some(obj) = sess.objects.get(&op.key_handle) else {
        sess.sign_op = None;
        return CKR_KEY_HANDLE_INVALID;
    };
    let uid = obj.kmip_uid.clone();
    let key_type = obj.key_type;
    let key_bits = obj.key_bits;
    let mut msg = op.buffer.clone();
    msg.extend_from_slice(extra);
    if msg.len() > MAX_MULTIPART_BYTES {
        sess.sign_op = None;
        return CKR_DATA_LEN_RANGE;
    }

    let payload = match build_sign_kmip_payload(uid, op, msg) {
        Ok(p) => p,
        Err(rv) => {
            sess.sign_op = None;
            return rv;
        }
    };

    let resp = match sess.conn.call(ttlv::OP_SIGN, payload) {
        Ok(r) => r,
        Err(e) => {
            sess.sign_op = None;
            return map_kmip_err(e, CKR_KEY_HANDLE_INVALID);
        }
    };
    let Some(raw_sig) = resp.find(ttlv::TAG_SIGNATURE_DATA).and_then(|i| i.as_bytes()) else {
        sess.sign_op = None;
        return CKR_FUNCTION_FAILED;
    };

    // PKCS#11 v2.40 §2.3.1: ECDSA signatures must be fixed-width r || s, not ASN.1 DER.
    let sig_buf: Vec<u8> = if key_type == CKK_EC {
        let coord_len = ((key_bits as usize) + 7) / 8;
        match ecdsa_der_to_raw(raw_sig, coord_len) {
            Some(rs) => rs,
            None => raw_sig.to_vec(),
        }
    } else {
        raw_sig.to_vec()
    };

    unsafe {
        if pSignature.is_null() {
            *pulSignatureLen = sig_buf.len() as CK_ULONG;
            return CKR_OK;
        }
        if (*pulSignatureLen as usize) < sig_buf.len() {
            *pulSignatureLen = sig_buf.len() as CK_ULONG;
            return CKR_BUFFER_TOO_SMALL;
        }
        ptr::copy_nonoverlapping(sig_buf.as_ptr(), pSignature, sig_buf.len());
        *pulSignatureLen = sig_buf.len() as CK_ULONG;
    }
    sess.sign_op = None;
    CKR_OK
}

#[no_mangle]
pub extern "C" fn C_Sign(
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pSignature: CK_BYTE_PTR,
    pulSignatureLen: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pulSignatureLen.is_null() || (ulDataLen > 0 && pData.is_null()) {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let input = if ulDataLen > 0 {
            unsafe { slice::from_raw_parts(pData, ulDataLen as usize) }
        } else {
            &[]
        };
        finish_sign(&mut sess, input, pSignature, pulSignatureLen)
    })
}

#[no_mangle]
pub extern "C" fn C_SignUpdate(
    hSession: CK_SESSION_HANDLE,
    pPart: CK_BYTE_PTR,
    ulPartLen: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if ulPartLen > 0 && pPart.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let Some(ref mut op) = sess.sign_op else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        if op.buffer.len() + (ulPartLen as usize) > MAX_MULTIPART_BYTES {
            sess.sign_op = None;
            return CKR_DATA_LEN_RANGE;
        }
        if ulPartLen > 0 {
            op.buffer.extend_from_slice(unsafe { slice::from_raw_parts(pPart, ulPartLen as usize) });
        }
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_SignFinal(
    hSession: CK_SESSION_HANDLE,
    pSignature: CK_BYTE_PTR,
    pulSignatureLen: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pulSignatureLen.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        finish_sign(&mut sess, &[], pSignature, pulSignatureLen)
    })
}

#[no_mangle]
pub extern "C" fn C_VerifyInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    ffi_guard(|| {
        if pMechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let Some(obj) = sess.objects.get(&hKey) else {
            return CKR_KEY_HANDLE_INVALID;
        };
        let mech = unsafe { (*pMechanism).mechanism };
        if let Err(rv) = validate_sign_mech(obj, mech) {
            return rv;
        }
        let (pss_hash, pss_salt_len) = match parse_pss_params(pMechanism) {
            Ok(p) => p,
            Err(rv) => return rv,
        };
        sess.verify_op = Some(SignVerifyOp {
            key_handle: hKey,
            mechanism: mech,
            pss_hash,
            pss_salt_len,
            buffer: Vec::new(),
        });
        CKR_OK
    })
}

fn finish_verify(sess: &mut Session, extra: &[u8], sig: &[u8]) -> CK_RV {
    let Some(op) = sess.verify_op.take() else {
        return CKR_OPERATION_NOT_INITIALIZED;
    };
    let Some(obj) = sess.objects.get(&op.key_handle) else {
        return CKR_KEY_HANDLE_INVALID;
    };
    let uid = obj.kmip_uid.clone();
    let key_type = obj.key_type;
    let mut msg = op.buffer.clone();
    msg.extend_from_slice(extra);
    if msg.len() > MAX_MULTIPART_BYTES {
        return CKR_DATA_LEN_RANGE;
    }

    let mut payload = match build_sign_kmip_payload(uid, &op, msg) {
        Ok(p) => p,
        Err(rv) => return rv,
    };

    // Convert PKCS#11 raw r||s ECDSA signature to ASN.1 DER for KMIP server
    let wire_sig = if key_type == CKK_EC {
        ecdsa_raw_to_der(sig).unwrap_or_else(|| sig.to_vec())
    } else {
        sig.to_vec()
    };
    payload.push(Item::bytes(ttlv::TAG_SIGNATURE_DATA, wire_sig));

    let resp = match sess.conn.call(ttlv::OP_SIGNATURE_VERIFY, payload) {
        Ok(r) => r,
        Err(e) => return map_kmip_err(e, CKR_KEY_HANDLE_INVALID),
    };
    let valid = resp
        .find(ttlv::TAG_VALIDITY_INDICATOR)
        .and_then(|i| i.as_enum())
        .unwrap_or(2)
        == 1;
    if valid {
        CKR_OK
    } else {
        CKR_SIGNATURE_INVALID
    }
}

#[no_mangle]
pub extern "C" fn C_Verify(
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pSignature: CK_BYTE_PTR,
    ulSignatureLen: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if (ulDataLen > 0 && pData.is_null()) || pSignature.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let input = if ulDataLen > 0 {
            unsafe { slice::from_raw_parts(pData, ulDataLen as usize) }
        } else {
            &[]
        };
        let sig = unsafe { slice::from_raw_parts(pSignature, ulSignatureLen as usize) };
        finish_verify(&mut sess, input, sig)
    })
}

#[no_mangle]
pub extern "C" fn C_VerifyUpdate(
    hSession: CK_SESSION_HANDLE,
    pPart: CK_BYTE_PTR,
    ulPartLen: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if ulPartLen > 0 && pPart.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let Some(ref mut op) = sess.verify_op else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        if op.buffer.len() + (ulPartLen as usize) > MAX_MULTIPART_BYTES {
            sess.verify_op = None;
            return CKR_DATA_LEN_RANGE;
        }
        if ulPartLen > 0 {
            op.buffer.extend_from_slice(unsafe { slice::from_raw_parts(pPart, ulPartLen as usize) });
        }
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_VerifyFinal(
    hSession: CK_SESSION_HANDLE,
    pSignature: CK_BYTE_PTR,
    ulSignatureLen: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if pSignature.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let sig = unsafe { slice::from_raw_parts(pSignature, ulSignatureLen as usize) };
        finish_verify(&mut sess, &[], sig)
    })
}

// ============================================================================
// Encrypt & Decrypt (PKCS#11-shaped AES-GCM, AES-CBC-PAD, RSA-OAEP)
// ============================================================================

fn parse_cipher_op(
    obj: &KeyObject,
    hKey: CK_OBJECT_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
) -> Result<EncryptDecryptOp, CK_RV> {
    let mech = unsafe { &*pMechanism };
    match (obj.key_type, mech.mechanism) {
        (CKK_AES, CKM_AES_GCM) => {
            if mech.pParameter.is_null()
                || (mech.ulParameterLen as usize) != std::mem::size_of::<CK_GCM_PARAMS>()
            {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            let p = unsafe { *(mech.pParameter as *const CK_GCM_PARAMS) };
            let iv = if p.ulIvLen > 0 {
                if p.pIv.is_null() {
                    return Err(CKR_MECHANISM_PARAM_INVALID);
                }
                unsafe { slice::from_raw_parts(p.pIv, p.ulIvLen as usize).to_vec() }
            } else {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            };
            let aad = if p.ulAADLen > 0 {
                if p.pAAD.is_null() {
                    return Err(CKR_MECHANISM_PARAM_INVALID);
                }
                unsafe { slice::from_raw_parts(p.pAAD, p.ulAADLen as usize).to_vec() }
            } else {
                Vec::new()
            };
            let tag_bits = if p.ulTagBits == 0 { 128 } else { p.ulTagBits };
            if tag_bits < 96 || tag_bits > 128 || tag_bits % 8 != 0 {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            Ok(EncryptDecryptOp {
                key_handle: hKey,
                mechanism: CKM_AES_GCM,
                iv,
                aad,
                tag_len: (tag_bits / 8) as usize,
                oaep_hash: None,
            })
        }
        (CKK_AES, CKM_AES_CBC_PAD) => {
            if mech.pParameter.is_null() || mech.ulParameterLen != 16 {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            let iv = unsafe { slice::from_raw_parts(mech.pParameter as *const u8, 16).to_vec() };
            Ok(EncryptDecryptOp {
                key_handle: hKey,
                mechanism: CKM_AES_CBC_PAD,
                iv,
                aad: Vec::new(),
                tag_len: 0,
                oaep_hash: None,
            })
        }
        (CKK_RSA, CKM_RSA_PKCS_OAEP) => {
            let mut oaep_hash = Some(CKM_SHA256);
            if !mech.pParameter.is_null() {
                if (mech.ulParameterLen as usize) != std::mem::size_of::<CK_RSA_PKCS_OAEP_PARAMS>() {
                    return Err(CKR_MECHANISM_PARAM_INVALID);
                }
                let p = unsafe { *(mech.pParameter as *const CK_RSA_PKCS_OAEP_PARAMS) };
                if ckm_hash_to_kmip(p.hashAlg).is_none() {
                    return Err(CKR_MECHANISM_PARAM_INVALID);
                }
                oaep_hash = Some(p.hashAlg);
            }
            Ok(EncryptDecryptOp {
                key_handle: hKey,
                mechanism: CKM_RSA_PKCS_OAEP,
                iv: Vec::new(),
                aad: Vec::new(),
                tag_len: 0,
                oaep_hash,
            })
        }
        (_, m) if SUPPORTED_MECHANISMS.contains(&m) => Err(CKR_KEY_TYPE_INCONSISTENT),
        _ => Err(CKR_MECHANISM_INVALID),
    }
}

#[no_mangle]
pub extern "C" fn C_EncryptInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    ffi_guard(|| {
        if pMechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let Some(obj) = sess.objects.get(&hKey) else {
            return CKR_KEY_HANDLE_INVALID;
        };
        let op = match parse_cipher_op(obj, hKey, pMechanism) {
            Ok(o) => o,
            Err(rv) => return rv,
        };
        sess.encrypt_op = Some(op);
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_Encrypt(
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pEncryptedData: CK_BYTE_PTR,
    pulEncryptedDataLen: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pulEncryptedDataLen.is_null() || (ulDataLen > 0 && pData.is_null()) {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let Some(ref op) = sess.encrypt_op else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        let Some(obj) = sess.objects.get(&op.key_handle) else {
            sess.encrypt_op = None;
            return CKR_KEY_HANDLE_INVALID;
        };
        let uid = obj.kmip_uid.clone();
        let mech = op.mechanism;
        let iv = op.iv.clone();
        let aad = op.aad.clone();
        let tag_len = op.tag_len;
        let oaep_hash = op.oaep_hash;

        let input = if ulDataLen > 0 {
            unsafe { slice::from_raw_parts(pData, ulDataLen as usize) }
        } else {
            &[]
        };

        let mut payload = vec![Item::text(ttlv::TAG_UNIQUE_IDENTIFIER, uid)];
        match mech {
            CKM_AES_GCM => {
                payload.push(Item::structure(
                    ttlv::TAG_CRYPTOGRAPHIC_PARAMETERS,
                    vec![
                        Item::enumeration(ttlv::TAG_BLOCK_CIPHER_MODE, ttlv::MODE_GCM),
                        Item::int(ttlv::TAG_TAG_LENGTH, tag_len as i32),
                    ],
                ));
                payload.push(Item::bytes(ttlv::TAG_DATA, input.to_vec()));
                payload.push(Item::bytes(ttlv::TAG_IV_COUNTER_NONCE, iv));
                if !aad.is_empty() {
                    payload.push(Item::bytes(ttlv::TAG_AUTH_ENC_ADDITIONAL_DATA, aad));
                }
            }
            CKM_AES_CBC_PAD => {
                payload.push(Item::structure(
                    ttlv::TAG_CRYPTOGRAPHIC_PARAMETERS,
                    vec![
                        Item::enumeration(ttlv::TAG_BLOCK_CIPHER_MODE, ttlv::MODE_CBC),
                        Item::enumeration(ttlv::TAG_PADDING_METHOD, ttlv::PADDING_PKCS5),
                    ],
                ));
                payload.push(Item::bytes(ttlv::TAG_DATA, input.to_vec()));
                payload.push(Item::bytes(ttlv::TAG_IV_COUNTER_NONCE, iv));
            }
            CKM_RSA_PKCS_OAEP => {
                let h = oaep_hash.and_then(ckm_hash_to_kmip).unwrap_or(ttlv::HASH_SHA256);
                payload.push(Item::structure(
                    ttlv::TAG_CRYPTOGRAPHIC_PARAMETERS,
                    vec![
                        Item::enumeration(ttlv::TAG_PADDING_METHOD, ttlv::PADDING_OAEP),
                        Item::enumeration(ttlv::TAG_HASHING_ALGORITHM, h),
                    ],
                ));
                payload.push(Item::bytes(ttlv::TAG_DATA, input.to_vec()));
            }
            _ => {
                sess.encrypt_op = None;
                return CKR_MECHANISM_INVALID;
            }
        }

        let resp = match sess.conn.call(ttlv::OP_ENCRYPT, payload) {
            Ok(r) => r,
            Err(e) => {
                sess.encrypt_op = None;
                return map_kmip_err(e, CKR_KEY_HANDLE_INVALID);
            }
        };
        let Some(ct) = resp.find(ttlv::TAG_DATA).and_then(|i| i.as_bytes()) else {
            sess.encrypt_op = None;
            return CKR_FUNCTION_FAILED;
        };

        // PKCS#11 v2.40 §2.12.3: CKM_AES_GCM output MUST be ciphertext || auth_tag.
        let mut out = ct.to_vec();
        if mech == CKM_AES_GCM {
            let Some(tag) = resp.find(ttlv::TAG_AUTH_ENC_TAG).and_then(|i| i.as_bytes()) else {
                sess.encrypt_op = None;
                return CKR_FUNCTION_FAILED;
            };
            out.extend_from_slice(tag);
        }

        unsafe {
            if pEncryptedData.is_null() {
                *pulEncryptedDataLen = out.len() as CK_ULONG;
                return CKR_OK;
            }
            if (*pulEncryptedDataLen as usize) < out.len() {
                *pulEncryptedDataLen = out.len() as CK_ULONG;
                return CKR_BUFFER_TOO_SMALL;
            }
            ptr::copy_nonoverlapping(out.as_ptr(), pEncryptedData, out.len());
            *pulEncryptedDataLen = out.len() as CK_ULONG;
        }
        sess.encrypt_op = None;
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_DecryptInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    ffi_guard(|| {
        if pMechanism.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        if !sess.logged_in {
            return CKR_USER_NOT_LOGGED_IN;
        }
        let Some(obj) = sess.objects.get(&hKey) else {
            return CKR_KEY_HANDLE_INVALID;
        };
        let op = match parse_cipher_op(obj, hKey, pMechanism) {
            Ok(o) => o,
            Err(rv) => return rv,
        };
        sess.decrypt_op = Some(op);
        CKR_OK
    })
}

#[no_mangle]
pub extern "C" fn C_Decrypt(
    hSession: CK_SESSION_HANDLE,
    pEncryptedData: CK_BYTE_PTR,
    ulEncryptedDataLen: CK_ULONG,
    pData: CK_BYTE_PTR,
    pulDataLen: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pulDataLen.is_null() || (ulEncryptedDataLen > 0 && pEncryptedData.is_null()) {
            return CKR_ARGUMENTS_BAD;
        }
        let sess_arc = match get_session(hSession) {
            Ok(s) => s,
            Err(rv) => return rv,
        };
        let mut sess = lock_session(&sess_arc);
        let Some(ref op) = sess.decrypt_op else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        let Some(obj) = sess.objects.get(&op.key_handle) else {
            sess.decrypt_op = None;
            return CKR_KEY_HANDLE_INVALID;
        };
        let uid = obj.kmip_uid.clone();
        let mech = op.mechanism;
        let iv = op.iv.clone();
        let aad = op.aad.clone();
        let tag_len = op.tag_len;
        let oaep_hash = op.oaep_hash;

        let input = if ulEncryptedDataLen > 0 {
            unsafe { slice::from_raw_parts(pEncryptedData, ulEncryptedDataLen as usize) }
        } else {
            &[]
        };

        let mut payload = vec![Item::text(ttlv::TAG_UNIQUE_IDENTIFIER, uid)];
        match mech {
            CKM_AES_GCM => {
                if input.len() < tag_len {
                    sess.decrypt_op = None;
                    return CKR_ENCRYPTED_DATA_INVALID;
                }
                let ct_len = input.len() - tag_len;
                let (ct, tag) = input.split_at(ct_len);
                payload.push(Item::structure(
                    ttlv::TAG_CRYPTOGRAPHIC_PARAMETERS,
                    vec![
                        Item::enumeration(ttlv::TAG_BLOCK_CIPHER_MODE, ttlv::MODE_GCM),
                        Item::int(ttlv::TAG_TAG_LENGTH, tag_len as i32),
                    ],
                ));
                payload.push(Item::bytes(ttlv::TAG_DATA, ct.to_vec()));
                payload.push(Item::bytes(ttlv::TAG_IV_COUNTER_NONCE, iv));
                payload.push(Item::bytes(ttlv::TAG_AUTH_ENC_TAG, tag.to_vec()));
                if !aad.is_empty() {
                    payload.push(Item::bytes(ttlv::TAG_AUTH_ENC_ADDITIONAL_DATA, aad));
                }
            }
            CKM_AES_CBC_PAD => {
                payload.push(Item::structure(
                    ttlv::TAG_CRYPTOGRAPHIC_PARAMETERS,
                    vec![
                        Item::enumeration(ttlv::TAG_BLOCK_CIPHER_MODE, ttlv::MODE_CBC),
                        Item::enumeration(ttlv::TAG_PADDING_METHOD, ttlv::PADDING_PKCS5),
                    ],
                ));
                payload.push(Item::bytes(ttlv::TAG_DATA, input.to_vec()));
                payload.push(Item::bytes(ttlv::TAG_IV_COUNTER_NONCE, iv));
            }
            CKM_RSA_PKCS_OAEP => {
                let h = oaep_hash.and_then(ckm_hash_to_kmip).unwrap_or(ttlv::HASH_SHA256);
                payload.push(Item::structure(
                    ttlv::TAG_CRYPTOGRAPHIC_PARAMETERS,
                    vec![
                        Item::enumeration(ttlv::TAG_PADDING_METHOD, ttlv::PADDING_OAEP),
                        Item::enumeration(ttlv::TAG_HASHING_ALGORITHM, h),
                    ],
                ));
                payload.push(Item::bytes(ttlv::TAG_DATA, input.to_vec()));
            }
            _ => {
                sess.decrypt_op = None;
                return CKR_MECHANISM_INVALID;
            }
        }

        let resp = match sess.conn.call(ttlv::OP_DECRYPT, payload) {
            Ok(r) => r,
            Err(e) => {
                sess.decrypt_op = None;
                return map_kmip_err(e, CKR_KEY_HANDLE_INVALID);
            }
        };
        let Some(pt) = resp.find(ttlv::TAG_DATA).and_then(|i| i.as_bytes()) else {
            sess.decrypt_op = None;
            return CKR_FUNCTION_FAILED;
        };
        unsafe {
            if pData.is_null() {
                *pulDataLen = pt.len() as CK_ULONG;
                return CKR_OK;
            }
            if (*pulDataLen as usize) < pt.len() {
                *pulDataLen = pt.len() as CK_ULONG;
                return CKR_BUFFER_TOO_SMALL;
            }
            ptr::copy_nonoverlapping(pt.as_ptr(), pData, pt.len());
            *pulDataLen = pt.len() as CK_ULONG;
        }
        sess.decrypt_op = None;
        CKR_OK
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn function_list_and_local_digest_work() {
        let mut fl: CK_FUNCTION_LIST_PTR = ptr::null_mut();
        assert_eq!(C_GetFunctionList(&mut fl), CKR_OK);
        assert!(!fl.is_null());

        assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);

        let mut slot_count: CK_ULONG = 0;
        assert_eq!(C_GetSlotList(CK_TRUE, ptr::null_mut(), &mut slot_count), CKR_OK);
        assert_eq!(slot_count, 1);

        let mut mech_count: CK_ULONG = 0;
        assert_eq!(C_GetMechanismList(0, ptr::null_mut(), &mut mech_count), CKR_OK);
        assert_eq!(mech_count as usize, SUPPORTED_MECHANISMS.len());

        // Malformed null template must return CKR_ARGUMENTS_BAD, never crash
        assert_eq!(C_FindObjectsInit(1, ptr::null_mut(), 1), CKR_ARGUMENTS_BAD);
        assert_eq!(C_GetAttributeValue(1, 1, ptr::null_mut(), 1), CKR_ARGUMENTS_BAD);

        // Unsupported v2 functions return CKR_FUNCTION_NOT_SUPPORTED
        assert_eq!(
            C_GenerateKey(1, ptr::null_mut(), ptr::null_mut(), 0, ptr::null_mut()),
            CKR_FUNCTION_NOT_SUPPORTED
        );

        assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
    }

    #[test]
    fn write_attr_sets_required_len_on_too_small() {
        let mut buf = [0u8; 2];
        let mut attr = CK_ATTRIBUTE {
            type_: CKA_LABEL,
            pValue: buf.as_mut_ptr() as CK_VOID_PTR,
            ulValueLen: buf.len() as CK_ULONG,
        };
        assert_eq!(write_attr(&mut attr, b"hello-world"), CKR_BUFFER_TOO_SMALL);
        assert_eq!(attr.ulValueLen, 11);
    }
}
