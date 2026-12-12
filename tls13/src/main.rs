mod tls13;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use aws_lc_rs::agreement::*;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use crate::tls13::common::{TLS_AES_128_GCM_SHA256, TLS_VERSION_1_3};

macro_rules! debug_println {
    ($($arg:tt)*) => {
        if cfg!(feature = "debug-print") {
            println!($($arg)*);
        }
    };
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    debug_println!("Hello, world!");
    let rng = SystemRandom::new();
    let private_key = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
    // create a public key from the private key, as Vec<u8>
    let public_key = private_key.compute_public_key().unwrap().as_ref().to_vec();
    let mut random = [0u8; 32];
    rng.fill(&mut random).unwrap();

    let client_hello = tls13::client_hello::new_client_hello(
        random,
        vec![
            tls13::extensions::server_name_extension("example.com"),
            tls13::extensions::supported_versions_extension(),
            tls13::extensions::signature_algorithms_extension(),
            tls13::extensions::supported_groups_extension(),
            tls13::extensions::key_share_extension(public_key),
        ],
    );
    debug_println!("Client Hello: {:?}", client_hello);

    let h = tls13::handshake::Handshake::new(
        tls13::common::HSTYPE_CLIENT_HELLO,
        client_hello.marshall(),
    );
    debug_println!("Handshake: {:?}", h);

    let rec =
        tls13::record::TlsPlaintext::new(tls13::common::CONTENT_TYPE_HANDSHAKE, &h.marshall());
    debug_println!("Record: {:?}", rec);

    // tcp connection to example.com:443
    let mut conn = TcpStream::connect("example.com:443").unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    conn.write(&rec.marshall()).unwrap();
    let response = tls13::record::read_record(&mut conn)?;
    debug_println!("Response: {:?}", response);
    let msg = tls13::handshake::unmarshall_handshake(&response.payload)?;
    let server_hello = tls13::server_hello::unmarshall_server_hello(&msg.body)?;
    debug_println!("Server Hello: {:?}", server_hello);

    if server_hello.cipher_suite != TLS_AES_128_GCM_SHA256 {
        panic!(
            "Server selected unsupported cipher suite: {:?}",
            server_hello.cipher_suite
        );
    }
    let version = server_hello.selected_version().unwrap();
    if version != TLS_VERSION_1_3 {
        panic!("Server selected unsupported version: {:?}", version);
    }
    let (group, key_exchange) = server_hello.key_share().unwrap();
    if group != tls13::common::X25519 {
        panic!("Server selected unsupported group: {:?}", group);
    }
    debug_println!("Server key exchange: {:?}", key_exchange);

    let server_pubkey =
        aws_lc_rs::agreement::UnparsedPublicKey::new(&aws_lc_rs::agreement::X25519, key_exchange);
    let shared_secret =
        aws_lc_rs::agreement::agree_ephemeral(private_key, &server_pubkey, (), |key_material| {
            Ok(key_material.to_vec())
        })
        .unwrap();
    println!("Shared secret: {:?}", shared_secret);
    Ok(())
}
