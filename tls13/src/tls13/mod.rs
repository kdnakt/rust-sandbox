pub mod bytes;
pub mod certificate;
pub mod client_hello;
pub mod common;
pub mod conn;
pub mod extensions;
pub mod handshake;
pub mod handshake_client;
pub mod key_schedule;
pub mod record;
pub mod record_protection;
pub mod server_hello;

#[derive(Debug)]
pub struct Conn {
    // Connection details would go here
}

pub fn dial(host_and_port: &str) -> Option<Conn> {
    println!("Dialing {}...", host_and_port);
    Some(Conn {})
}

impl Conn {
    pub fn write(&mut self, data: &str) -> Result<(), &'static str> {
        println!("Writing data: {}", data);
        Ok(())
    }

    pub fn read(&mut self) -> Result<String, &'static str> {
        println!("Reading data...");
        Ok("HTTP/1.1 200 OK\r\n\r\n".to_string())
    }
}
