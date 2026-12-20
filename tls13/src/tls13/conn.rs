use std::net::TcpStream;

use crate::tls13::common::{
    CONTENT_TYPE_ALERT, CONTENT_TYPE_APPLICATION_DATA, CONTENT_TYPE_CHANGE_CIPHER_SPEC,
    CONTENT_TYPE_HANDSHAKE,
};
use crate::tls13::handshake::{Handshake, unmarshall_handshake};
use crate::tls13::{
    record::{TlsPlaintext, read_record},
    record_protection::RecordProtection,
};

pub struct Conn {
    pub conn: TcpStream,
    pub record_protection: Option<RecordProtection>,
    handshake: Vec<u8>,
}

impl Conn {
    pub fn new(stream: TcpStream) -> Self {
        Conn {
            conn: stream,
            record_protection: None,
            handshake: Vec::new(),
        }
    }

    pub fn read_handshake(&mut self) -> Result<(Handshake, Vec<u8>), String> {
        while !has_complete_handshake(&self.handshake) {
            let rec = self.read_and_decrypt().unwrap();
            match rec.content_type {
                CONTENT_TYPE_HANDSHAKE => self.handshake.extend_from_slice(&rec.payload),
                CONTENT_TYPE_ALERT => return Err(format!("received alert: {:?}", rec.payload)),
                _ => return Err(format!("unexpected content type: {}", rec.content_type)),
            }
        }
        let n = 4 + handshake_body_len(&self.handshake);
        let raw = self.handshake.drain(..n).collect::<Vec<u8>>();
        let handshake = unmarshall_handshake(&raw)?;
        Ok((handshake, raw))
    }

    pub fn read_and_decrypt(&mut self) -> Result<TlsPlaintext, String> {
        let record = loop {
            let r = read_record(&mut self.conn)?;
            if r.content_type != CONTENT_TYPE_CHANGE_CIPHER_SPEC {
                break r;
            }
        };
        if self.record_protection.is_none() {
            return Ok(record);
        }
        if record.content_type != CONTENT_TYPE_APPLICATION_DATA {
            return Err(format!("unexpected content type: {}", record.content_type));
        }
        let p = self.record_protection.as_mut().unwrap();
        let decrypted = p.decrypt(&record)?;
        Ok(TlsPlaintext::new(
            decrypted.content_type,
            &decrypted.payload,
        ))
    }
}

fn has_complete_handshake(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let body_len = handshake_body_len(data);
    data.len() >= 4 + body_len
}

fn handshake_body_len(data: &[u8]) -> usize {
    let len_bytes = &data[1..4];
    let len =
        ((len_bytes[0] as usize) << 16) | ((len_bytes[1] as usize) << 8) | (len_bytes[2] as usize);
    len
}
