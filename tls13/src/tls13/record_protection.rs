use aws_lc_rs::{
    aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    cipher,
};

use crate::tls13::{
    common::{ContentType, TLS_VERSION_1_2, TlsVersion},
    key_schedule::hkdf_expand_label,
    record::{TlsInnerPlaintext, TlsPlaintext},
};

pub struct RecordProtection {
    key: LessSafeKey,
    iv: Vec<u8>,
    seq: u64,
}

pub fn new_record_protection(traffic_secret: &[u8]) -> RecordProtection {
    let (key, iv) = traffic_keys(traffic_secret);
    let unbound_key = UnboundKey::new(&AES_128_GCM, &key).unwrap();
    RecordProtection {
        key: LessSafeKey::new(unbound_key),
        iv,
        seq: 0,
    }
}

fn traffic_keys(secret: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let key = hkdf_expand_label(secret, "key", [].to_vec(), 16);
    let iv = hkdf_expand_label(secret, "iv", [].to_vec(), 12);
    (key, iv)
}

fn additional_data(content_type: ContentType, version: TlsVersion, length: u16) -> Vec<u8> {
    let mut ad = Vec::new();
    ad.push(content_type as u8);
    ad.extend_from_slice(&version.to_be_bytes());
    ad.extend_from_slice(&length.to_be_bytes());
    ad
}

impl RecordProtection {
    pub fn decrypt(&mut self, rec: &TlsPlaintext) -> Result<TlsInnerPlaintext, &'static str> {
        let nonce = self.next_nonce();
        let aad = Aad::from(additional_data(rec.content_type, rec.version, rec.length));
        let mut buffer = rec.payload.clone();
        let plaintext_len = self
            .key
            .open_in_place(nonce, aad, &mut buffer)
            .map_err(|_| "decryption failed")?
            .len();
        buffer.truncate(plaintext_len);
        self.seq += 1;
        Ok(TlsInnerPlaintext {
            content_type: rec.content_type,
            payload: buffer,
        })
    }

    pub fn encrypt(
        &mut self,
        content_type: ContentType,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        let nonce = self.next_nonce();
        let inner = TlsInnerPlaintext {
            content_type,
            payload: plaintext.to_vec(),
        };
        let mut buffer = inner.marshall();
        let ciphertext_len = buffer.len() as u16 + AES_128_GCM.tag_len() as u16;
        let aad = Aad::from(additional_data(
            content_type,
            TLS_VERSION_1_2,
            ciphertext_len,
        ));
        self.key
            .seal_in_place_append_tag(nonce, aad, &mut buffer)
            .map_err(|_| "encryption failed")?;
        self.seq += 1;
        Ok(buffer)
    }

    fn next_nonce(&mut self) -> Nonce {
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&self.iv[..12]);
        for (n, s) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *n ^= s;
        }
        Nonce::assume_unique_for_key(nonce)
    }
}
