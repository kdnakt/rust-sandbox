use aws_lc_rs::aead::{AES_128_GCM, UnboundKey};

use crate::tls13::{common::{ContentType, TlsVersion}, record::{TlsPlaintext, TlsInnerPlaintext}};

pub struct RecordProtection {
    unbound_key: UnboundKey,
    iv: Vec<u8>,
    seq: u64,
}

fn new_record_protection(key: Vec<u8>, iv: Vec<u8>) -> RecordProtection {
    let unbound_key = UnboundKey::new(&AES_128_GCM, &key).unwrap();
    RecordProtection {
        unbound_key,
        iv,
        seq: 0,
    }
}

fn additional_data(content_type: ContentType, version: TlsVersion, length: u16) -> Vec<u8> {
    let mut ad = Vec::new();
    ad.push(content_type as u8);
    ad.extend_from_slice(&version.to_be_bytes());
    ad.extend_from_slice(&length.to_be_bytes());
    ad
}

impl RecordProtection {
    fn decrypt(&mut self, rec: &TlsPlaintext) -> Result<TlsInnerPlaintext, &'static str> {
        todo!()
    }

    fn encrypt(&mut self, content_type: ContentType, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        todo!()
    }
}
