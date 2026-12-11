use std::net::TcpStream;

use aws_lc_rs::agreement::{PrivateKey, X25519};

use crate::tls13::{
    common::X25519,
    conn::Conn,
    key_schedule::{Transcript, new_transcript},
};

pub struct ClientHandshakeState {
    conn: Conn,
    server_name: String,
    transcript: Transcript,
    private_key: Option<PrivateKey>,
    server_public_key: Vec<u8>,
    shared_secret: Vec<u8>,
    client_handshake_traffic_secret: Vec<u8>,
    server_handshake_traffic_secret: Vec<u8>,
    handshake_secret: Vec<u8>,
}

impl ClientHandshakeState {
    pub fn new(stream: TcpStream, server_name: String) -> Self {
        ClientHandshakeState {
            conn: Conn::new(stream),
            server_name,
            transcript: new_transcript(),
            private_key: None,
            server_public_key: Vec::new(),
            shared_secret: Vec::new(),
            client_handshake_traffic_secret: Vec::new(),
            server_handshake_traffic_secret: Vec::new(),
            handshake_secret: Vec::new(),
        }
    }

    pub fn generate_keypair(&mut self) {
        let private_key = PrivateKey::generate(&X25519).unwrap();
        self.private_key = Some(private_key);
    }
}
