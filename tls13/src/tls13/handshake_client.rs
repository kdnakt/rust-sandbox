use std::io::Write;
use std::net::TcpStream;

use aws_lc_rs::agreement::EphemeralPrivateKey;
use aws_lc_rs::rand::*;
use x509_certificate::{CapturedX509Certificate, X509Certificate};

use crate::tls13::certificate::{CertificateVerify, unmarshall_certificate, unmarshall_certificate_verify};
use crate::tls13::client_hello::{CLIENT_RANDOM_LENGTH, new_client_hello};
use crate::tls13::extensions::{
    key_share_extension, server_name_extension, signature_algorithms_extension,
    supported_groups_extension, supported_versions_extension,
};
use crate::tls13::handshake::Handshake;
use crate::tls13::key_schedule::{derive_handshake_secret, derive_secret};
use crate::tls13::record::TlsPlaintext;
use crate::tls13::record_protection::new_record_protection;
use crate::tls13::server_hello::unmarshall_server_hello;
use crate::tls13::{
    common::*,
    conn::Conn,
    key_schedule::{Transcript, new_transcript},
};

pub struct ClientHandshakeState {
    conn: Conn,
    server_name: String,
    roots: Vec<Vec<u8>>,
    transcript: Transcript,
    private_key: Option<EphemeralPrivateKey>,
    server_public_key: Vec<u8>,
    shared_secret: Vec<u8>,
    client_handshake_traffic_secret: Vec<u8>,
    server_handshake_traffic_secret: Vec<u8>,
    handshake_secret: Vec<u8>,
    peer_certificates: Option<Vec<X509Certificate>>,
    peer_certificate_verify: Option<CertificateVerify>,
    certificate_verify_transcript_hash: Vec<u8>,
}

impl ClientHandshakeState {
    pub fn new(stream: TcpStream, server_name: String) -> Self {
        let roots =
            rustls_native_certs::load_native_certs().expect("could not load platform certs");
        let roots = roots.iter().map(|r| r.to_vec()).collect();
        ClientHandshakeState {
            conn: Conn::new(stream),
            server_name,
            roots,
            transcript: new_transcript(),
            private_key: None,
            server_public_key: Vec::new(),
            shared_secret: Vec::new(),
            client_handshake_traffic_secret: Vec::new(),
            server_handshake_traffic_secret: Vec::new(),
            handshake_secret: Vec::new(),
            peer_certificates: None,
            peer_certificate_verify: None,
            certificate_verify_transcript_hash: Vec::new(),
        }
    }

    pub fn generate_keypair(&mut self) {
        let rng = SystemRandom::new();
        let private_key =
            EphemeralPrivateKey::generate(&aws_lc_rs::agreement::X25519, &rng).unwrap();
        self.private_key = Some(private_key);
    }

    pub fn send_client_hello(&mut self) {
        // create random bytes for client hello
        let rng = SystemRandom::new();
        let mut random = [0u8; CLIENT_RANDOM_LENGTH];
        rng.fill(&mut random).unwrap();
        let extensions = vec![
            supported_versions_extension(),
            server_name_extension(&self.server_name),
            signature_algorithms_extension(),
            supported_groups_extension(),
            key_share_extension(
                self.private_key
                    .as_ref()
                    .unwrap()
                    .compute_public_key()
                    .unwrap()
                    .as_ref()
                    .to_vec(),
            ),
        ];
        let ch = new_client_hello(random, extensions);
        let handshake = Handshake::new(HSTYPE_CLIENT_HELLO, ch.marshall());
        let raw = handshake.marshall();
        let record = TlsPlaintext::new(CONTENT_TYPE_HANDSHAKE, &raw);
        self.conn.conn.write_all(&record.marshall()).unwrap();
        self.transcript.write(&raw);
    }

    pub fn read_server_hello(&mut self) {
        let (handshake, raw) = self.conn.read_handshake().unwrap();
        if handshake.handshake_type != HSTYPE_SERVER_HELLO {
            panic!(
                "Expected ServerHello, got handshake type: {}",
                handshake.handshake_type
            );
        }
        let server_hello = unmarshall_server_hello(&handshake.body).unwrap();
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
        let (group, server_public_key) = server_hello.key_share().unwrap();
        if group != X25519 {
            panic!("Server selected unsupported group: {:?}", group);
        }
        self.server_public_key = server_public_key;
        self.transcript.write(&raw);
    }

    pub fn compute_shared_secret(&mut self) {
        let server_pubkey = aws_lc_rs::agreement::UnparsedPublicKey::new(
            &aws_lc_rs::agreement::X25519,
            &self.server_public_key,
        );
        let shared_secret = aws_lc_rs::agreement::agree_ephemeral(
            self.private_key.take().unwrap(),
            &server_pubkey,
            (),
            |key| Ok(key.to_vec()),
        )
        .unwrap();
        self.shared_secret = shared_secret;
    }

    pub fn establish_handshake_keys(&mut self) {
        self.handshake_secret = derive_handshake_secret(&self.shared_secret);
        let transcript_hash = self.transcript.sum();
        self.client_handshake_traffic_secret =
            derive_secret(&self.handshake_secret, "c hs traffic", &transcript_hash);
        self.server_handshake_traffic_secret =
            derive_secret(&self.handshake_secret, "s hs traffic", &transcript_hash);
        self.conn.record_protection =
            Some(new_record_protection(&self.server_handshake_traffic_secret));
    }

    pub fn read_encrypted_extensions(&mut self) {
        let (msg, raw) = self.conn.read_handshake().unwrap();
        if msg.handshake_type != HSTYPE_ENCRYPTED_EXTENSIONS {
            panic!(
                "Expected EncryptedExtensions, got handshake type: {}",
                msg.handshake_type
            );
        }
        println!("EncryptedExtensions: {:} bytes", msg.body.len());
        println!("EncryptedExtensions: {:02x?}", msg.body);
        self.transcript.write(&raw);
    }

    pub fn read_certificate(&mut self) {
        let (msg, raw) = self.conn.read_handshake().unwrap();
        if msg.handshake_type != HSTYPE_CERTIFICATE {
            panic!(
                "Expected Certificate, got handshake type: {}",
                msg.handshake_type
            );
        }
        println!("Certificate: {:} bytes", msg.body.len());
        println!("Certificate: {:02x?}", msg.body);
        let cert = unmarshall_certificate(&msg.body).unwrap();
        if cert.certificate_list.is_empty() {
            panic!("server sent no certificates");
        }
        let certs = cert
            .certificate_list
            .iter()
            .map(|c| X509Certificate::from_der(c).unwrap())
            .collect();
        self.peer_certificates = Some(certs);
        self.transcript.write(&raw);
    }

    pub fn read_certificate_verify(&mut self) {
        let (msg, raw) = self.conn.read_handshake().unwrap();
        if msg.handshake_type != HSTYPE_CERTIFICATE_VERIFY {
            panic!(
                "Expected CertificateVerify, got handshake type: {}",
                msg.handshake_type
            );
        }
        println!("CertificateVerify: {:} bytes", msg.body.len());
        println!("CertificateVerify: {:02x?}", msg.body);
        let cert_verify = unmarshall_certificate_verify(&msg.body).unwrap();
        self.peer_certificate_verify = Some(cert_verify);
        self.certificate_verify_transcript_hash.extend_from_slice(&self.transcript.sum());
        self.transcript.write(&raw);
    }

    pub fn verify_certificate(&mut self) {
        let certs = self.peer_certificates.as_ref().unwrap();
        let server_name = &self.server_name;
        let roots = &self.roots;
        let cert: CapturedX509Certificate =
            CapturedX509Certificate::from_ber(certs[0].encode_der().unwrap()).unwrap();
        if roots.iter().any(|r| {
            cert.verify_signed_by_certificate(
                CapturedX509Certificate::from_ber(r.to_vec()).unwrap(),
            )
            .is_ok()
        }) {
            panic!("certificate verification failed");
        }
        if &cert.subject_common_name().unwrap() != server_name {
            panic!("certificate common name does not match server name");
        }
        println!(
            "Certificate subject common name: {:?}",
            cert.subject_common_name()
        );
    }

    pub fn verify_certificate_verify(&mut self) {
        let cert_verify = self.peer_certificate_verify.as_ref().unwrap();
        let certs = self.peer_certificates.as_ref().unwrap();
        let cert = &certs[0];
        cert_verify.verify(cert, &self.certificate_verify_transcript_hash);
    }
}
