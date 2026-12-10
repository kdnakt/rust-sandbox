use aws_lc_rs::agreement::PrivateKey;

use crate::tls13::{conn::Conn, key_schedule::Transcript};


pub struct ClientHandshakeState {
    conn: Conn,
    server_name: String,
    transcript: Transcript,
    private_key: PrivateKey,
    server_public_key: Vec<u8>,
    shared_secret: Vec<u8>,
    client_handshake_traffic_secret: Vec<u8>,
    server_handshake_traffic_secret: Vec<u8>,
    handshake_secret: Vec<u8>,
}
