use std::net::TcpStream;

use crate::tls13::record_protection::RecordProtection;


pub struct Conn {
    conn: TcpStream,
    record_protection: RecordProtection,
    handshake: Vec<u8>,
}
