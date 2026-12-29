//! X.509 SubjectPublicKeyInfo (SPKI) parser for PKCS#11 public key attributes
//! and ASN.1 DER <-> PKCS#11 fixed-width (r || s) ECDSA signature conversion.

use der_parser::ber::{BerObject, BerObjectContent};
use der_parser::der::parse_der;

#[derive(Debug, Clone, Default)]
pub struct PublicKeyAttrs {
    pub modulus: Option<Vec<u8>>,
    pub public_exponent: Option<Vec<u8>>,
    pub ec_params: Option<Vec<u8>>,
    pub ec_point: Option<Vec<u8>>,
}

/// Strips leading 0x00 sign-extension bytes from an ASN.1 INTEGER to produce
/// a PKCS#11 Big Integer byte array.
fn strip_leading_zero(bytes: &[u8]) -> Vec<u8> {
    let mut s = bytes;
    while s.len() > 1 && s[0] == 0 {
        s = &s[1..];
    }
    s.to_vec()
}

/// Encodes raw bytes as a DER OCTET STRING (used by PKCS#11 CKA_EC_POINT).
fn der_octet_string(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 4);
    out.push(0x04); // OCTET STRING tag
    let len = raw.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(raw);
    out
}

/// Encodes a DER OID from raw content bytes (adds 0x06 tag + length).
fn der_oid_from_content(oid_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(oid_bytes.len() + 2);
    out.push(0x06);
    out.push(oid_bytes.len() as u8);
    out.extend_from_slice(oid_bytes);
    out
}

/// Parses an X.509 SubjectPublicKeyInfo (SPKI) DER structure into PKCS#11 attributes.
pub fn parse_spki(spki_der: &[u8]) -> Option<PublicKeyAttrs> {
    let (_, root) = parse_der(spki_der).ok()?;
    let seq = match root.content {
        BerObjectContent::Sequence(items) => items,
        _ => return None,
    };
    if seq.len() < 2 {
        return None;
    }
    let alg_seq = match &seq[0].content {
        BerObjectContent::Sequence(items) => items,
        _ => return None,
    };
    if alg_seq.is_empty() {
        return None;
    }
    let alg_oid = match &alg_seq[0].content {
        BerObjectContent::OID(oid) => oid.to_id_string(),
        _ => return None,
    };
    let bit_string = match &seq[1].content {
        BerObjectContent::BitString(_, bs) => bs.data,
        _ => return None,
    };

    match alg_oid.as_str() {
        // rsaEncryption (1.2.840.113549.1.1.1)
        "1.2.840.113549.1.1.1" => {
            let (_, rsa_obj) = parse_der(bit_string).ok()?;
            let rsa_seq = match rsa_obj.content {
                BerObjectContent::Sequence(items) => items,
                _ => return None,
            };
            if rsa_seq.len() < 2 {
                return None;
            }
            let n = match &rsa_seq[0].content {
                BerObjectContent::Integer(b) => strip_leading_zero(b),
                _ => return None,
            };
            let e = match &rsa_seq[1].content {
                BerObjectContent::Integer(b) => strip_leading_zero(b),
                _ => return None,
            };
            Some(PublicKeyAttrs {
                modulus: Some(n),
                public_exponent: Some(e),
                ..Default::default()
            })
        }
        // id-ecPublicKey (1.2.840.10045.2.1)
        "1.2.840.10045.2.1" => {
            let curve_oid_der = match alg_seq.get(1).map(|o| &o.content) {
                Some(BerObjectContent::OID(oid)) => der_oid_from_content(oid.as_bytes()),
                _ => return None,
            };
            Some(PublicKeyAttrs {
                ec_params: Some(curve_oid_der),
                ec_point: Some(der_octet_string(bit_string)),
                ..Default::default()
            })
        }
        // id-Ed25519 (1.3.101.112)
        "1.3.101.112" => {
            // DER OID for 1.3.101.112: 06 03 2B 65 70
            let ed_oid_der = vec![0x06, 0x03, 0x2B, 0x65, 0x70];
            Some(PublicKeyAttrs {
                ec_params: Some(ed_oid_der),
                ec_point: Some(der_octet_string(bit_string)),
                ..Default::default()
            })
        }
        _ => None,
    }
}

/// Converts an ASN.1 DER ECDSA signature (`SEQUENCE { r INTEGER, s INTEGER }`)
/// to PKCS#11 fixed-width `r || s` format (each coordinate `coord_len` bytes).
pub fn ecdsa_der_to_raw(der_sig: &[u8], coord_len: usize) -> Option<Vec<u8>> {
    let (_, obj) = parse_der(der_sig).ok()?;
    let seq: Vec<BerObject> = match obj.content {
        BerObjectContent::Sequence(items) => items,
        _ => return None,
    };
    if seq.len() != 2 {
        return None;
    }
    let r = match &seq[0].content {
        BerObjectContent::Integer(b) => strip_leading_zero(b),
        _ => return None,
    };
    let s = match &seq[1].content {
        BerObjectContent::Integer(b) => strip_leading_zero(b),
        _ => return None,
    };
    if r.len() > coord_len || s.len() > coord_len {
        return None;
    }
    let mut out = vec![0u8; coord_len * 2];
    out[coord_len - r.len()..coord_len].copy_from_slice(&r);
    out[coord_len * 2 - s.len()..coord_len * 2].copy_from_slice(&s);
    Some(out)
}

/// Converts a PKCS#11 fixed-width `r || s` ECDSA signature to ASN.1 DER
/// (`SEQUENCE { r INTEGER, s INTEGER }`) expected by KMIP/Go `ecdsa.VerifyASN1`.
pub fn ecdsa_raw_to_der(raw_sig: &[u8]) -> Option<Vec<u8>> {
    if raw_sig.is_empty() || raw_sig.len() % 2 != 0 {
        return None;
    }
    let half = raw_sig.len() / 2;
    let r = encode_der_int(&raw_sig[..half]);
    let s = encode_der_int(&raw_sig[half..]);
    let body_len = r.len() + s.len();
    let mut out = Vec::with_capacity(body_len + 4);
    out.push(0x30); // SEQUENCE
    if body_len < 128 {
        out.push(body_len as u8);
    } else {
        out.push(0x81);
        out.push(body_len as u8);
    }
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    Some(out)
}

fn encode_der_int(unsigned_be: &[u8]) -> Vec<u8> {
    let trimmed = strip_leading_zero(unsigned_be);
    let need_pad = trimmed[0] & 0x80 != 0;
    let len = trimmed.len() + usize::from(need_pad);
    let mut out = Vec::with_capacity(len + 2);
    out.push(0x02); // INTEGER
    out.push(len as u8);
    if need_pad {
        out.push(0x00);
    }
    out.extend_from_slice(&trimmed);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_der_raw_roundtrip() {
        let mut raw = vec![0u8; 64];
        raw[0] = 0xAB;
        raw[31] = 0x01;
        raw[32] = 0x00;
        raw[33] = 0x7F;
        raw[63] = 0xCD;
        let der = ecdsa_raw_to_der(&raw).expect("to der");
        let back = ecdsa_der_to_raw(&der, 32).expect("to raw");
        assert_eq!(raw, back);
    }
}
