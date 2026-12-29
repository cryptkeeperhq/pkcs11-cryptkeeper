# CryptKeeper PKCS#11 Module (`libckpkcs11`)

A **Rust** PKCS#11 (Cryptoki v2.40) shared library (`libckpkcs11.so` / `libckpkcs11.dylib` / `ckpkcs11.dll`) that lets existing applications — **OpenSSL (`pkcs11-provider`), nginx, Java (`SunPKCS11`), OpenSC (`pkcs11-tool`)** — use cryptographic keys held in [CryptKeeper](https://github.com/cryptkeeperhq/cryptkeeper) without code changes.

The module translates Cryptoki calls into **OASIS KMIP 1.4/2.1 TTLV** operations over an in-process **`rustls` mTLS** connection to CryptKeeper's KMIP listener (`:5696`). **Private key material never leaves CryptKeeper**, and the module does **not** link OpenSSL (eliminating symbol collisions when loaded into OpenSSL or nginx).

---

## v1 Scope & Honest Semantics

- **Signing & Encryption Oracle (Read-Only Token):** v1 exposes a single slot (`Slot 0`) and read-only token (`CryptKeeper (<client cert CN>)`). Key generation (`C_GenerateKey`/`C_GenerateKeyPair`), object import (`C_CreateObject`), object deletion (`C_DestroyObject`), and token initialization (`C_InitToken`/`C_InitPIN`) return `CKR_FUNCTION_NOT_SUPPORTED` and are scoped to v2.
- **Identity & PIN Semantics:** Authentication comes from the mTLS client certificate configured in `pkcs11.json` (which CryptKeeper maps to `kmip:<CN>`). `C_Login` accepts any PIN in v1 so tools that require a user PIN (e.g., `pkcs11-tool --login`, `SunPKCS11`, `pkcs11-provider`) operate seamlessly.
- **Fork Safety:** `C_Initialize` records the current process ID (`PID`). Any subsequent Cryptoki call made from a different PID (after `fork()`) returns `CKR_DEVICE_ERROR` rather than reusing the parent's TLS sockets; forked children must re-initialize the module.
- **Local Digests & Multipart Buffering:** `CKM_SHA256`, `CKM_SHA384`, and `CKM_SHA512` execute locally inside the module (no server round-trip). Multipart `C_SignUpdate`/`C_SignFinal` and `C_VerifyUpdate`/`C_VerifyFinal` buffer up to **16 MiB** (`CKR_DATA_LEN_RANGE` beyond) and issue a single KMIP operation on finalize.
- **No Panics Across FFI:** Every exported `C_*` symbol wraps execution in `std::panic::catch_unwind`, returning `CKR_GENERAL_ERROR` on unexpected faults.

---

## Configuration

Point `CK_PKCS11_CONFIG` to your JSON config file (default: `/etc/cryptkeeper/pkcs11.json`):

```json
{
  "host": "127.0.0.1",
  "port": 5696,
  "ca_bundle": "/etc/cryptkeeper/ca.pem",
  "client_cert": "/etc/cryptkeeper/client.pem",
  "client_key": "/etc/cryptkeeper/client.key",
  "connect_timeout_seconds": 10,
  "log_level": "warn",
  "insecure_skip_verify": false
}
```

Issue the client certificate from CryptKeeper's **PKI & Sub-CAs** console using the **`kmip-client`** profile.

---

## Supported Mechanisms

| PKCS#11 Mechanism | Constant | Backend | Notes |
|---|---|---|---|
| `CKM_RSA_PKCS`, `CKM_SHA256/384/512_RSA_PKCS` | Standard | KMIP `Sign` / `SignatureVerify` | RSA-2048 / RSA-4096 |
| `CKM_RSA_PKCS_PSS` (+ SHA2 variants) | Standard | KMIP `Sign` / `SignatureVerify` | PSS |
| `CKM_RSA_PKCS_OAEP` | Standard | KMIP `Encrypt` / `Decrypt` | OAEP |
| `CKM_ECDSA`, `CKM_ECDSA_SHA256/384/512` | Standard | KMIP `Sign` / `SignatureVerify` | P-256 / P-384 |
| `CKM_EDDSA` | Standard | KMIP `Sign` / `SignatureVerify` | Ed25519 |
| `CKM_AES_GCM`, `CKM_AES_CBC_PAD` | Standard | KMIP `Encrypt` / `Decrypt` | AES-256 |
| `CKM_SHA256` / `384` / `512` | Standard | Local (`sha2`) | Never round-tripped |
| `CKM_CK_ML_DSA` | `0x80000104` (Vendor) | KMIP PQC Extension | NIST FIPS 204 ML-DSA-65/87 |
| `CKM_CK_ML_KEM_ENCAPSULATE` | `0x80000101` (Vendor) | KMIP PQC Extension | NIST FIPS 203 ML-KEM-768/1024 |
| `CKM_CK_ML_KEM_DECAPSULATE` | `0x80000102` (Vendor) | KMIP PQC Extension | NIST FIPS 203 ML-KEM-768/1024 |

> Vendor-defined PQC mechanisms use `CKM_VENDOR_DEFINED (0x80000000)` offsets and are isolated in `src/pkcs11.rs` for drop-in migration to finalized PKCS#11 v3.2 standard constants.

---

## Build & Usage

```bash
cargo build --release
# Output: target/release/libckpkcs11.so (Linux) / libckpkcs11.dylib (macOS) / ckpkcs11.dll (Windows)
```

### OpenSC `pkcs11-tool`
```bash
export CK_PKCS11_CONFIG=/etc/cryptkeeper/pkcs11.json
pkcs11-tool --module ./target/release/libckpkcs11.so --list-slots
pkcs11-tool --module ./target/release/libckpkcs11.so --login --pin 0000 --list-objects
```

### Java (`SunPKCS11`)
Create `cryptkeeper-pkcs11.cfg`:
```properties
name = CryptKeeper
library = /usr/local/lib/libckpkcs11.so
slot = 0
```
```bash
keytool -keystore NONE -storetype PKCS11 -providerClass sun.security.pkcs11.SunPKCS11 -providerArg cryptkeeper-pkcs11.cfg -list -storepass 0000
```
