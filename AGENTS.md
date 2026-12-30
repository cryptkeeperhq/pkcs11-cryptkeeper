# AGENTS.md — `pkcs11-cryptkeeper` Engineering Guide

Rules and invariants for coding agents and contributors working on `libckpkcs11` (`github.com/cryptkeeperhq/pkcs11-cryptkeeper`).

## Non-Negotiable Invariants

1. **Zero OpenSSL Linkage:** Keep `rustls` + `ring` in-process. Never add `openssl` / `native-tls` crates — OpenSSL linkage causes symbol collisions when loaded into OpenSSL (`pkcs11-provider`) or nginx.
2. **No Panics Across FFI:** Every `#[no_mangle] pub extern "C" fn C_*` export MUST wrap its body in `ffi_guard(|| ...)` (`std::panic::catch_unwind`), returning `CKR_GENERAL_ERROR` on panic.
3. **Per-Session Locking & Poison Recovery:** Never hold the global `STATE` mutex across KMIP network I/O. Always use `get_session(hSession)` to clone the `Arc<Mutex<Session>>` and drop the global lock before locking the session. Recover poisoned mutexes via `.unwrap_or_else(|e| e.into_inner())`.
4. **Fork Safety:** `GlobalState.check_ready()` compares `std::process::id() != self.init_pid` and returns `CKR_DEVICE_ERROR` in forked children until re-initialized. Do not bypass this.
5. **Never Log Secrets or PINs:** Diagnostic logging in `src/kmip_client.rs` may log transport/status errors, never key material, plaintext, or PINs.
6. **Honest Mechanism Advertisement:** Only include mechanisms in `SUPPORTED_MECHANISMS` and `C_GetMechanismInfo` that are genuinely translated to KMIP `CryptographicParameters` and verified live.
7. **PKCS#11 Semantics:**
   - Public sessions (`!sess.logged_in`) must ONLY expose `CKO_PUBLIC_KEY` (`CKA_PRIVATE = CK_FALSE`).
   - `CKM_AES_GCM` MUST parse `CK_GCM_PARAMS` (IV, AAD, `ulTagBits`) and return `ciphertext || tag`.
   - `CKM_ECDSA*` MUST convert between KMIP/Go ASN.1 DER and PKCS#11 fixed-width `r || s`.
   - `write_attr` MUST set `attr.ulValueLen = data.len()` on `CKR_BUFFER_TOO_SMALL` (PKCS#11 §5.7).
   - Never silently fabricate an AES-256 key when KMIP `GetAttributes` is missing required attributes.

## Verification Commands

```bash
# Unit tests & release shared library
cargo test
cargo build --release

# Live integration suite against CryptKeeper KMIP (:5696)
CK_PKCS11_CONFIG=/Users/vishal/go/src/github.com/cryptkeeperhq/pkcs11.json \
  cargo test --test live_integration -- --ignored --nocapture

# Standalone OpenSSL ECDSA P-256 interop test
/Users/vishal/go/src/github.com/cryptkeeperhq/test-ecdsa-openssl.sh
```
