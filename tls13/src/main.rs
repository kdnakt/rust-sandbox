mod tls13;

use std::net::TcpStream;
use std::time::Duration;

use crate::tls13::handshake_client::ClientHandshakeState;

macro_rules! debug_println {
    ($($arg:tt)*) => {
        if cfg!(feature = "debug-print") {
            println!($($arg)*);
        }
    };
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    debug_println!("Hello, world!");

    // tcp connection to example.com:443
    let mut conn = TcpStream::connect("example.com:443").unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    let mut hs = ClientHandshakeState::new(conn, "example.com".to_string());
    hs.generate_keypair();
    hs.send_client_hello();
    hs.read_server_hello();
    hs.compute_shared_secret();
    hs.establish_handshake_keys();
    hs.read_encrypted_extensions();
    hs.read_certificate();
    hs.verify_certificate();
    hs.read_certificate_verify();
    hs.verify_certificate_verify();
    Ok(())
}
