//! Live end-to-end integration tests against a running CryptKeeper KMIP server.
//! Run with:
//!   CK_PKCS11_CONFIG=/path/to/pkcs11.json cargo test --test live_integration -- --ignored --nocapture

use ckpkcs11::pkcs11::*;
use ckpkcs11::*;
use std::ptr;

fn find_all_objects(session: CK_SESSION_HANDLE) -> Vec<CK_OBJECT_HANDLE> {
    assert_eq!(C_FindObjectsInit(session, ptr::null_mut(), 0), CKR_OK);
    let mut handles = vec![0 as CK_OBJECT_HANDLE; 64];
    let mut count: CK_ULONG = 0;
    assert_eq!(
        C_FindObjects(session, handles.as_mut_ptr(), handles.len() as CK_ULONG, &mut count),
        CKR_OK
    );
    assert_eq!(C_FindObjectsFinal(session), CKR_OK);
    handles.truncate(count as usize);
    handles
}

fn get_ulong_attr(session: CK_SESSION_HANDLE, obj: CK_OBJECT_HANDLE, attr_type: CK_ATTRIBUTE_TYPE) -> CK_ULONG {
    let mut val: CK_ULONG = 0;
    let mut attr = CK_ATTRIBUTE {
        type_: attr_type,
        pValue: (&mut val as *mut CK_ULONG) as CK_VOID_PTR,
        ulValueLen: std::mem::size_of::<CK_ULONG>() as CK_ULONG,
    };
    assert_eq!(C_GetAttributeValue(session, obj, &mut attr, 1), CKR_OK);
    val
}

fn get_bytes_attr(session: CK_SESSION_HANDLE, obj: CK_OBJECT_HANDLE, attr_type: CK_ATTRIBUTE_TYPE) -> Option<Vec<u8>> {
    let mut attr = CK_ATTRIBUTE {
        type_: attr_type,
        pValue: ptr::null_mut(),
        ulValueLen: 0,
    };
    if C_GetAttributeValue(session, obj, &mut attr, 1) != CKR_OK {
        return None;
    }
    let mut buf = vec![0u8; attr.ulValueLen as usize];
    attr.pValue = buf.as_mut_ptr() as CK_VOID_PTR;
    assert_eq!(C_GetAttributeValue(session, obj, &mut attr, 1), CKR_OK);
    Some(buf)
}

#[test]
#[ignore = "requires live CryptKeeper KMIP server via CK_PKCS11_CONFIG"]
fn live_pkcs11_end_to_end() {
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);

    let mut session: CK_SESSION_HANDLE = 0;
    assert_eq!(
        C_OpenSession(0, CKF_SERIAL_SESSION, ptr::null_mut(), None, &mut session),
        CKR_OK
    );

    // 1. Public session must NOT expose private or secret keys
    let pub_objs = find_all_objects(session);
    for &h in &pub_objs {
        let cls = get_ulong_attr(session, h, CKA_CLASS);
        assert_eq!(cls, CKO_PUBLIC_KEY, "public session leaked non-public object!");
    }

    // 2. Login and enumerate all active objects
    let pin = b"0000";
    assert_eq!(C_Login(session, CKU_USER, pin.as_ptr() as CK_UTF8CHAR_PTR, pin.len() as CK_ULONG), CKR_OK);
    let all_objs = find_all_objects(session);
    assert!(!all_objs.is_empty(), "expected at least one active key in CryptKeeper");

    let mut tested_aes = false;
    let mut tested_rsa = false;
    let mut tested_ec = false;
    let mut tested_mldsa = false;

    for &h in &all_objs {
        let cls = get_ulong_attr(session, h, CKA_CLASS);
        let kt = get_ulong_attr(session, h, CKA_KEY_TYPE);

        // 3. Test AES-GCM (with IV, AAD, tag) and AES-CBC-PAD
        if cls == CKO_SECRET_KEY && kt == CKK_AES && !tested_aes {
            let iv = [0x11u8; 12];
            let aad = b"cryptkeeper-pkcs11-aad";
            let mut gcm_params = CK_GCM_PARAMS {
                pIv: iv.as_ptr() as CK_BYTE_PTR,
                ulIvLen: iv.len() as CK_ULONG,
                ulIvBits: (iv.len() * 8) as CK_ULONG,
                pAAD: aad.as_ptr() as CK_BYTE_PTR,
                ulAADLen: aad.len() as CK_ULONG,
                ulTagBits: 128,
            };
            let mut mech = CK_MECHANISM {
                mechanism: CKM_AES_GCM,
                pParameter: (&mut gcm_params as *mut CK_GCM_PARAMS) as CK_VOID_PTR,
                ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
            };
            let pt = b"Confidential PKCS#11 AES-GCM payload";
            assert_eq!(C_EncryptInit(session, &mut mech, h), CKR_OK);
            let mut ct = vec![0u8; pt.len() + 32];
            let mut ct_len = ct.len() as CK_ULONG;
            assert_eq!(
                C_Encrypt(session, pt.as_ptr() as CK_BYTE_PTR, pt.len() as CK_ULONG, ct.as_mut_ptr(), &mut ct_len),
                CKR_OK
            );
            ct.truncate(ct_len as usize);
            assert_eq!(ct.len(), pt.len() + 16, "AES-GCM output must be ciphertext || 16-byte tag");

            // Decrypt with matching IV + AAD
            assert_eq!(C_DecryptInit(session, &mut mech, h), CKR_OK);
            let mut dec = vec![0u8; ct.len()];
            let mut dec_len = dec.len() as CK_ULONG;
            assert_eq!(
                C_Decrypt(session, ct.as_ptr() as CK_BYTE_PTR, ct.len() as CK_ULONG, dec.as_mut_ptr(), &mut dec_len),
                CKR_OK
            );
            dec.truncate(dec_len as usize);
            assert_eq!(dec, pt);

            // Decrypt with wrong AAD must fail authentication
            let bad_aad = b"wrong-aad";
            let mut bad_gcm = CK_GCM_PARAMS {
                pAAD: bad_aad.as_ptr() as CK_BYTE_PTR,
                ulAADLen: bad_aad.len() as CK_ULONG,
                ..gcm_params
            };
            let mut bad_mech = CK_MECHANISM {
                mechanism: CKM_AES_GCM,
                pParameter: (&mut bad_gcm as *mut CK_GCM_PARAMS) as CK_VOID_PTR,
                ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
            };
            assert_eq!(C_DecryptInit(session, &mut bad_mech, h), CKR_OK);
            let mut dec2 = vec![0u8; ct.len()];
            let mut dec2_len = dec2.len() as CK_ULONG;
            assert_ne!(
                C_Decrypt(session, ct.as_ptr() as CK_BYTE_PTR, ct.len() as CK_ULONG, dec2.as_mut_ptr(), &mut dec2_len),
                CKR_OK
            );

            // AES-CBC-PAD roundtrip
            let cbc_iv = [0x22u8; 16];
            let mut cbc_mech = CK_MECHANISM {
                mechanism: CKM_AES_CBC_PAD,
                pParameter: cbc_iv.as_ptr() as CK_VOID_PTR,
                ulParameterLen: 16,
            };
            assert_eq!(C_EncryptInit(session, &mut cbc_mech, h), CKR_OK);
            let mut cbc_ct = vec![0u8; 128];
            let mut cbc_ct_len = cbc_ct.len() as CK_ULONG;
            assert_eq!(
                C_Encrypt(session, pt.as_ptr() as CK_BYTE_PTR, pt.len() as CK_ULONG, cbc_ct.as_mut_ptr(), &mut cbc_ct_len),
                CKR_OK
            );
            cbc_ct.truncate(cbc_ct_len as usize);
            assert_eq!(cbc_ct.len() % 16, 0);

            assert_eq!(C_DecryptInit(session, &mut cbc_mech, h), CKR_OK);
            let mut cbc_pt = vec![0u8; 128];
            let mut cbc_pt_len = cbc_pt.len() as CK_ULONG;
            assert_eq!(
                C_Decrypt(session, cbc_ct.as_ptr() as CK_BYTE_PTR, cbc_ct.len() as CK_ULONG, cbc_pt.as_mut_ptr(), &mut cbc_pt_len),
                CKR_OK
            );
            cbc_pt.truncate(cbc_pt_len as usize);
            assert_eq!(cbc_pt, pt);

            tested_aes = true;
            println!("[PASS] AES-GCM (IV + AAD + tag + tamper rejection) & AES-CBC-PAD");
        }

        // 4. Test RSA public attributes + PKCS1v15 + PSS sign/verify
        if cls == CKO_PRIVATE_KEY && kt == CKK_RSA && !tested_rsa {
            let modulus = get_bytes_attr(session, h, CKA_MODULUS).expect("RSA CKA_MODULUS");
            let exponent = get_bytes_attr(session, h, CKA_PUBLIC_EXPONENT).expect("RSA CKA_PUBLIC_EXPONENT");
            assert!(modulus.len() >= 256, "RSA modulus should be >= 2048 bits");
            assert!(!exponent.is_empty());

            let msg = b"RSA PKCS#11 mechanism translation test";
            // PKCS1v15 SHA-256
            let mut m15 = CK_MECHANISM { mechanism: CKM_SHA256_RSA_PKCS, pParameter: ptr::null_mut(), ulParameterLen: 0 };
            assert_eq!(C_SignInit(session, &mut m15, h), CKR_OK);
            let mut sig = vec![0u8; 512];
            let mut sig_len = sig.len() as CK_ULONG;
            assert_eq!(C_Sign(session, msg.as_ptr() as CK_BYTE_PTR, msg.len() as CK_ULONG, sig.as_mut_ptr(), &mut sig_len), CKR_OK);
            sig.truncate(sig_len as usize);

            assert_eq!(C_VerifyInit(session, &mut m15, h), CKR_OK);
            assert_eq!(C_Verify(session, msg.as_ptr() as CK_BYTE_PTR, msg.len() as CK_ULONG, sig.as_ptr() as CK_BYTE_PTR, sig.len() as CK_ULONG), CKR_OK);

            // Cross-mechanism check: PKCS1v15 sig MUST fail PSS verification!
            let mut mpss = CK_MECHANISM { mechanism: CKM_SHA256_RSA_PKCS_PSS, pParameter: ptr::null_mut(), ulParameterLen: 0 };
            assert_eq!(C_VerifyInit(session, &mut mpss, h), CKR_OK);
            assert_eq!(
                C_Verify(session, msg.as_ptr() as CK_BYTE_PTR, msg.len() as CK_ULONG, sig.as_ptr() as CK_BYTE_PTR, sig.len() as CK_ULONG),
                CKR_SIGNATURE_INVALID,
                "PKCS1v15 signature must NOT verify as RSA-PSS!"
            );

            // PSS sign + verify
            assert_eq!(C_SignInit(session, &mut mpss, h), CKR_OK);
            let mut pss_sig = vec![0u8; 512];
            let mut pss_sig_len = pss_sig.len() as CK_ULONG;
            assert_eq!(C_Sign(session, msg.as_ptr() as CK_BYTE_PTR, msg.len() as CK_ULONG, pss_sig.as_mut_ptr(), &mut pss_sig_len), CKR_OK);
            pss_sig.truncate(pss_sig_len as usize);
            assert_eq!(C_VerifyInit(session, &mut mpss, h), CKR_OK);
            assert_eq!(C_Verify(session, msg.as_ptr() as CK_BYTE_PTR, msg.len() as CK_ULONG, pss_sig.as_ptr() as CK_BYTE_PTR, pss_sig.len() as CK_ULONG), CKR_OK);

            tested_rsa = true;
            println!("[PASS] RSA CKA_MODULUS/CKA_PUBLIC_EXPONENT + PKCS1v15 vs PSS differentiation");
        }

        // 5. Test ECDSA public attributes + raw r||s sign/verify
        if cls == CKO_PRIVATE_KEY && kt == CKK_EC && !tested_ec {
            let ec_params = get_bytes_attr(session, h, CKA_EC_PARAMS).expect("EC CKA_EC_PARAMS");
            let ec_point = get_bytes_attr(session, h, CKA_EC_POINT).expect("EC CKA_EC_POINT");
            assert_eq!(ec_params[0], 0x06, "CKA_EC_PARAMS must be DER OID");
            assert_eq!(ec_point[0], 0x04, "CKA_EC_POINT must be DER OCTET STRING");

            let msg = b"ECDSA PKCS#11 r||s test";
            let mut mec = CK_MECHANISM { mechanism: CKM_ECDSA_SHA256, pParameter: ptr::null_mut(), ulParameterLen: 0 };
            assert_eq!(C_SignInit(session, &mut mec, h), CKR_OK);
            let mut sig = vec![0u8; 128];
            let mut sig_len = sig.len() as CK_ULONG;
            assert_eq!(C_Sign(session, msg.as_ptr() as CK_BYTE_PTR, msg.len() as CK_ULONG, sig.as_mut_ptr(), &mut sig_len), CKR_OK);
            sig.truncate(sig_len as usize);
            assert!(sig.len() == 64 || sig.len() == 96, "ECDSA PKCS#11 signature must be raw r||s");

            assert_eq!(C_VerifyInit(session, &mut mec, h), CKR_OK);
            assert_eq!(C_Verify(session, msg.as_ptr() as CK_BYTE_PTR, msg.len() as CK_ULONG, sig.as_ptr() as CK_BYTE_PTR, sig.len() as CK_ULONG), CKR_OK);

            tested_ec = true;
            println!("[PASS] ECDSA CKA_EC_PARAMS/CKA_EC_POINT + raw r||s sign/verify");
        }

        // 6. Test PQC ML-DSA sign/verify
        if cls == CKO_PRIVATE_KEY && kt == CKK_CK_ML_DSA && !tested_mldsa {
            let msg = b"Post-Quantum ML-DSA PKCS#11 test";
            let mut mpqc = CK_MECHANISM { mechanism: CKM_CK_ML_DSA, pParameter: ptr::null_mut(), ulParameterLen: 0 };
            assert_eq!(C_SignInit(session, &mut mpqc, h), CKR_OK);
            let mut sig = vec![0u8; 5000];
            let mut sig_len = sig.len() as CK_ULONG;
            assert_eq!(C_Sign(session, msg.as_ptr() as CK_BYTE_PTR, msg.len() as CK_ULONG, sig.as_mut_ptr(), &mut sig_len), CKR_OK);
            sig.truncate(sig_len as usize);

            assert_eq!(C_VerifyInit(session, &mut mpqc, h), CKR_OK);
            assert_eq!(C_Verify(session, msg.as_ptr() as CK_BYTE_PTR, msg.len() as CK_ULONG, sig.as_ptr() as CK_BYTE_PTR, sig.len() as CK_ULONG), CKR_OK);

            tested_mldsa = true;
            println!("[PASS] Post-Quantum CKM_CK_ML_DSA sign/verify ({} byte signature)", sig.len());
        }
    }

    assert!(tested_aes, "no active AES key found to test");
    assert!(tested_mldsa, "no active ML-DSA key found to test");

    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}
