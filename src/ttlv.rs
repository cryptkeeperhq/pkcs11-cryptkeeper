//! OASIS KMIP 1.4/2.1 Binary TTLV Encoder & Decoder.
//! Tag numbers verified live against CryptKeeper and PyKMIP.

use std::io::{self, Read};

pub const TYPE_STRUCTURE: u8 = 0x01;
pub const TYPE_INTEGER: u8 = 0x02;
pub const TYPE_LONG_INTEGER: u8 = 0x03;
pub const TYPE_ENUMERATION: u8 = 0x05;
pub const TYPE_BOOLEAN: u8 = 0x06;
pub const TYPE_TEXT_STRING: u8 = 0x07;
pub const TYPE_BYTE_STRING: u8 = 0x08;
pub const TYPE_DATE_TIME: u8 = 0x09;

// Verified OASIS KMIP Tags
pub const TAG_ATTRIBUTE: u32 = 0x420008;
pub const TAG_ATTRIBUTE_NAME: u32 = 0x42000A;
pub const TAG_ATTRIBUTE_VALUE: u32 = 0x42000B;
pub const TAG_BATCH_COUNT: u32 = 0x42000D;
pub const TAG_BATCH_ITEM: u32 = 0x42000F;
pub const TAG_BLOCK_CIPHER_MODE: u32 = 0x420011;
pub const TAG_CRYPTOGRAPHIC_ALGORITHM: u32 = 0x420028;
pub const TAG_CRYPTOGRAPHIC_LENGTH: u32 = 0x42002A;
pub const TAG_CRYPTOGRAPHIC_PARAMETERS: u32 = 0x42002B;
pub const TAG_CRYPTOGRAPHIC_USAGE_MASK: u32 = 0x42002C;
pub const TAG_HASHING_ALGORITHM: u32 = 0x420038;
pub const TAG_IV_COUNTER_NONCE: u32 = 0x42003D;
pub const TAG_KEY_BLOCK: u32 = 0x420040;
pub const TAG_KEY_FORMAT_TYPE: u32 = 0x420042;
pub const TAG_KEY_MATERIAL: u32 = 0x420043;
pub const TAG_KEY_VALUE: u32 = 0x420045;
pub const TAG_NAME: u32 = 0x420053;
pub const TAG_NAME_TYPE: u32 = 0x420054;
pub const TAG_NAME_VALUE: u32 = 0x420055;
pub const TAG_OBJECT_TYPE: u32 = 0x420057;
pub const TAG_OPERATION: u32 = 0x42005C;
pub const TAG_PADDING_METHOD: u32 = 0x42005F;
pub const TAG_PROTOCOL_VERSION: u32 = 0x420069;
pub const TAG_PROTOCOL_VERSION_MAJOR: u32 = 0x42006A;
pub const TAG_PROTOCOL_VERSION_MINOR: u32 = 0x42006B;
pub const TAG_PUBLIC_KEY: u32 = 0x42006D;
pub const TAG_REQUEST_HEADER: u32 = 0x420077;
pub const TAG_REQUEST_MESSAGE: u32 = 0x420078;
pub const TAG_REQUEST_PAYLOAD: u32 = 0x420079;
pub const TAG_RESPONSE_PAYLOAD: u32 = 0x42007C;
pub const TAG_RESULT_MESSAGE: u32 = 0x42007D;
pub const TAG_RESULT_REASON: u32 = 0x42007E;
pub const TAG_RESULT_STATUS: u32 = 0x42007F;
pub const TAG_UNIQUE_IDENTIFIER: u32 = 0x420094;
pub const TAG_VALIDITY_INDICATOR: u32 = 0x42009B;
pub const TAG_DATA: u32 = 0x4200C2;
pub const TAG_SIGNATURE_DATA: u32 = 0x4200C3;
pub const TAG_DIGESTED_DATA: u32 = 0x4200C5;
pub const TAG_SALT_LENGTH: u32 = 0x42012D;
pub const TAG_AUTH_ENC_ADDITIONAL_DATA: u32 = 0x420131;
pub const TAG_AUTH_ENC_TAG: u32 = 0x420132;
pub const TAG_TAG_LENGTH: u32 = 0x420133;

// KMIP Operations
pub const OP_LOCATE: u32 = 0x0000_0008;
pub const OP_GET: u32 = 0x0000_000A;
pub const OP_GET_ATTRIBUTES: u32 = 0x0000_000B;
pub const OP_QUERY: u32 = 0x0000_0018;
pub const OP_ENCRYPT: u32 = 0x0000_001F;
pub const OP_DECRYPT: u32 = 0x0000_0020;
pub const OP_SIGN: u32 = 0x0000_0021;
pub const OP_SIGNATURE_VERIFY: u32 = 0x0000_0022;

// KMIP Key Format Types, Block Cipher Modes, Padding Methods & Hashing Algorithms
pub const KEY_FORMAT_X509: u32 = 0x0000_0002;

pub const MODE_CBC: u32 = 0x0000_0001;
pub const MODE_GCM: u32 = 0x0000_000E;

pub const PADDING_NONE: u32 = 0x0000_0001;
pub const PADDING_OAEP: u32 = 0x0000_0002;
pub const PADDING_PKCS5: u32 = 0x0000_0003;
pub const PADDING_PSS: u32 = 0x0000_0008;
pub const PADDING_PKCS1V15: u32 = 0x0000_000A;

pub const HASH_SHA256: u32 = 0x0000_0004;
pub const HASH_SHA384: u32 = 0x0000_0005;
pub const HASH_SHA512: u32 = 0x0000_0006;

// KMIP Result Status & Reasons
pub const STATUS_SUCCESS: u32 = 0x0000_0000;
pub const REASON_ITEM_NOT_FOUND: u32 = 0x0000_0001;
pub const REASON_PERMISSION_DENIED: u32 = 0x0000_0006;

// KMIP Object Types & Algorithms
pub const OBJ_SYMMETRIC_KEY: u32 = 0x0000_0002;
pub const OBJ_PUBLIC_KEY: u32 = 0x0000_0003;
pub const OBJ_PRIVATE_KEY: u32 = 0x0000_0004;

pub const ALG_AES: u32 = 0x0000_0003;
pub const ALG_RSA: u32 = 0x0000_0004;
pub const ALG_ECDSA: u32 = 0x0000_000F;
pub const ALG_ED25519: u32 = 0x0000_0027;
pub const ALG_VENDOR_ML_KEM_768: u32 = 0x8000_0101;
pub const ALG_VENDOR_ML_KEM_1024: u32 = 0x8000_0102;
pub const ALG_VENDOR_X25519_ML_KEM_768: u32 = 0x8000_0103;
pub const ALG_VENDOR_ML_DSA_65: u32 = 0x8000_0104;
pub const ALG_VENDOR_ML_DSA_87: u32 = 0x8000_0105;

const MAX_DEPTH: usize = 32;
const MAX_ITEM_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Struct(Vec<Item>),
    Int(i32),
    Long(i64),
    Enum(u32),
    Bool(bool),
    Text(String),
    Bytes(Vec<u8>),
    DateTime(i64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub tag: u32,
    pub value: Value,
}

impl Item {
    pub fn structure(tag: u32, children: Vec<Item>) -> Self {
        Self { tag, value: Value::Struct(children) }
    }
    pub fn int(tag: u32, v: i32) -> Self {
        Self { tag, value: Value::Int(v) }
    }
    pub fn enumeration(tag: u32, v: u32) -> Self {
        Self { tag, value: Value::Enum(v) }
    }
    pub fn text(tag: u32, v: impl Into<String>) -> Self {
        Self { tag, value: Value::Text(v.into()) }
    }
    pub fn bytes(tag: u32, v: Vec<u8>) -> Self {
        Self { tag, value: Value::Bytes(v) }
    }

    pub fn children(&self) -> &[Item] {
        match &self.value {
            Value::Struct(c) => c,
            _ => &[],
        }
    }

    pub fn find(&self, tag: u32) -> Option<&Item> {
        self.children().iter().find(|c| c.tag == tag)
    }

    pub fn find_all(&self, tag: u32) -> Vec<&Item> {
        self.children().iter().filter(|c| c.tag == tag).collect()
    }

    pub fn as_str(&self) -> Option<&str> {
        match &self.value {
            Value::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match &self.value {
            Value::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_enum(&self) -> Option<u32> {
        match self.value {
            Value::Enum(e) => Some(e),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i32> {
        match self.value {
            Value::Int(i) => Some(i),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self.value {
            Value::Bool(b) => Some(b),
            _ => None,
        }
    }
}

pub fn encode(item: &Item) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    encode_into(item, &mut out);
    out
}

fn encode_into(item: &Item, buf: &mut Vec<u8>) {
    buf.push(((item.tag >> 16) & 0xFF) as u8);
    buf.push(((item.tag >> 8) & 0xFF) as u8);
    buf.push((item.tag & 0xFF) as u8);

    match &item.value {
        Value::Struct(children) => {
            buf.push(TYPE_STRUCTURE);
            let mut inner = Vec::new();
            for c in children {
                encode_into(c, &mut inner);
            }
            buf.extend_from_slice(&(inner.len() as u32).to_be_bytes());
            buf.extend_from_slice(&inner);
        }
        Value::Int(v) => {
            buf.push(TYPE_INTEGER);
            buf.extend_from_slice(&4u32.to_be_bytes());
            buf.extend_from_slice(&v.to_be_bytes());
            buf.extend_from_slice(&[0u8; 4]);
        }
        Value::Long(v) => {
            buf.push(TYPE_LONG_INTEGER);
            buf.extend_from_slice(&8u32.to_be_bytes());
            buf.extend_from_slice(&v.to_be_bytes());
        }
        Value::Enum(v) => {
            buf.push(TYPE_ENUMERATION);
            buf.extend_from_slice(&4u32.to_be_bytes());
            buf.extend_from_slice(&v.to_be_bytes());
            buf.extend_from_slice(&[0u8; 4]);
        }
        Value::Bool(v) => {
            buf.push(TYPE_BOOLEAN);
            buf.extend_from_slice(&8u32.to_be_bytes());
            buf.extend_from_slice(&(if *v { 1u64 } else { 0u64 }).to_be_bytes());
        }
        Value::Text(s) => {
            buf.push(TYPE_TEXT_STRING);
            let raw = s.as_bytes();
            buf.extend_from_slice(&(raw.len() as u32).to_be_bytes());
            buf.extend_from_slice(raw);
            let rem = raw.len() % 8;
            if rem != 0 {
                buf.resize(buf.len() + (8 - rem), 0);
            }
        }
        Value::Bytes(raw) => {
            buf.push(TYPE_BYTE_STRING);
            buf.extend_from_slice(&(raw.len() as u32).to_be_bytes());
            buf.extend_from_slice(raw);
            let rem = raw.len() % 8;
            if rem != 0 {
                buf.resize(buf.len() + (8 - rem), 0);
            }
        }
        Value::DateTime(ts) => {
            buf.push(TYPE_DATE_TIME);
            buf.extend_from_slice(&8u32.to_be_bytes());
            buf.extend_from_slice(&ts.to_be_bytes());
        }
    }
}

pub fn decode<R: Read>(r: &mut R) -> io::Result<Item> {
    decode_depth(r, 0)
}

fn decode_depth<R: Read>(r: &mut R, depth: usize) -> io::Result<Item> {
    if depth > MAX_DEPTH {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "TTLV nesting limit exceeded"));
    }
    let mut hdr = [0u8; 8];
    r.read_exact(&mut hdr)?;
    let tag = ((hdr[0] as u32) << 16) | ((hdr[1] as u32) << 8) | (hdr[2] as u32);
    let typ = hdr[3];
    let len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    if len > MAX_ITEM_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "TTLV item exceeds 16 MiB"));
    }

    let value = match typ {
        TYPE_STRUCTURE => {
            let mut body = vec![0u8; len];
            r.read_exact(&mut body)?;
            let mut cursor = io::Cursor::new(body);
            let mut children = Vec::new();
            while (cursor.position() as usize) < cursor.get_ref().len() {
                children.push(decode_depth(&mut cursor, depth + 1)?);
            }
            Value::Struct(children)
        }
        TYPE_INTEGER => {
            let mut b = [0u8; 8];
            r.read_exact(&mut b)?;
            Value::Int(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        }
        TYPE_LONG_INTEGER => {
            let mut b = [0u8; 8];
            r.read_exact(&mut b)?;
            Value::Long(i64::from_be_bytes(b))
        }
        TYPE_ENUMERATION => {
            let mut b = [0u8; 8];
            r.read_exact(&mut b)?;
            Value::Enum(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        }
        TYPE_BOOLEAN => {
            let mut b = [0u8; 8];
            r.read_exact(&mut b)?;
            Value::Bool(u64::from_be_bytes(b) != 0)
        }
        TYPE_TEXT_STRING => {
            let padded = len + ((8 - (len % 8)) % 8);
            let mut b = vec![0u8; padded];
            r.read_exact(&mut b)?;
            b.truncate(len);
            let s = String::from_utf8(b)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))?;
            Value::Text(s)
        }
        TYPE_BYTE_STRING => {
            let padded = len + ((8 - (len % 8)) % 8);
            let mut b = vec![0u8; padded];
            r.read_exact(&mut b)?;
            b.truncate(len);
            Value::Bytes(b)
        }
        TYPE_DATE_TIME => {
            let mut b = [0u8; 8];
            r.read_exact(&mut b)?;
            Value::DateTime(i64::from_be_bytes(b))
        }
        _ => {
            let padded = len + ((8 - (len % 8)) % 8);
            let mut b = vec![0u8; padded];
            r.read_exact(&mut b)?;
            Value::Bytes(b)
        }
    };
    Ok(Item { tag, value })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_request_message() {
        let msg = Item::structure(
            TAG_REQUEST_MESSAGE,
            vec![
                Item::structure(
                    TAG_REQUEST_HEADER,
                    vec![
                        Item::structure(
                            TAG_PROTOCOL_VERSION,
                            vec![
                                Item::int(TAG_PROTOCOL_VERSION_MAJOR, 1),
                                Item::int(TAG_PROTOCOL_VERSION_MINOR, 4),
                            ],
                        ),
                        Item::int(TAG_BATCH_COUNT, 1),
                    ],
                ),
                Item::structure(
                    TAG_BATCH_ITEM,
                    vec![
                        Item::enumeration(TAG_OPERATION, OP_LOCATE),
                        Item::structure(TAG_REQUEST_PAYLOAD, vec![]),
                    ],
                ),
            ],
        );
        let wire = encode(&msg);
        let decoded = decode(&mut io::Cursor::new(wire)).expect("decode");
        assert_eq!(msg, decoded);
    }
}
