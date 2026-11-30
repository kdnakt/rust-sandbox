use aws_lc_rs::aead::{AES_128_GCM, Aad, OpeningKey, UnboundKey, nonce_sequence};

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
        // create aead opening key
        let nonce = nonce_sequence::Counter64Builder::new().identifier(self.seq.to_be_bytes()).build();
        let mut opening_key = OpeningKey::new(self.unbound_key, nonce);
        let aad = Aad::from(additional_data(rec.content_type, rec.version, rec.length));
        let mut buffer = Vec::new();
        opening_key.open_in_place(aad, &mut buffer).expect("Decryption failed");
        self.seq += 1;
        Ok(TlsInnerPlaintext {
            content_type: rec.content_type,
            payload: buffer,
        })
    }

    fn encrypt(&mut self, content_type: ContentType, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        todo!()
    }
}
