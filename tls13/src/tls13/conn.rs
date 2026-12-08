use std::net::TcpStream;

use crate::tls13::common::CONTENT_TYPE_APPLICATION_DATA;
use crate::tls13::{
    record::{TlsPlaintext, read_record},
    record_protection::RecordProtection,
};

pub struct Conn {
    conn: TcpStream,
    record_protection: Option<RecordProtection>,
    handshake: Vec<u8>,
}

impl Conn {
    pub fn read_and_decrypt(&mut self) -> Result<TlsPlaintext, String> {
        let record = read_record(&mut self.conn)?;
        if self.record_protection.is_none() {
            return Ok(record);
        }
        if record.content_type != CONTENT_TYPE_APPLICATION_DATA {
            return Err(format!("unexpected content type: {}", record.content_type));
        }
        let p = self.record_protection.as_mut().unwrap();
        let decrypted = p.decrypt(&record)?;
        Ok(TlsPlaintext::new(decrypted.content_type, decrypted.payload))
    }
}
