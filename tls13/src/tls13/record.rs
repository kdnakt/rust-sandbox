use crate::tls13::common::*;

#[derive(Debug, Clone)]
pub struct TlsPlaintext {
    pub content_type: ContentType,
    pub version: TlsVersion,
    pub length: u16,
    pub payload: Vec<u8>,
}

impl TlsPlaintext {
    pub fn new(content_type: ContentType, payload: &[u8]) -> Self {
        let length = payload.len() as u16;
        TlsPlaintext {
            content_type,
            version: TLS_VERSION_1_2,
            length,
            payload: payload.to_vec(),
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 5 {
            return None;
        }
        let content_type = bytes[0];
        let version = u16::from_be_bytes([bytes[1], bytes[2]]);
        let length = u16::from_be_bytes([bytes[3], bytes[4]]);
        if bytes.len() < 5 + length as usize {
            return None;
        }
        let payload = bytes[5..5 + length as usize].to_vec();
        Some(TlsPlaintext {
            content_type,
            version,
            length,
            payload,
        })
    }

    pub fn marshall(&self) -> Vec<u8> {
        let mut buffer = Vec::new();
        buffer.push(self.content_type);
        buffer.extend_from_slice(&self.version.to_be_bytes());
        buffer.extend_from_slice(&self.length.to_be_bytes());
        buffer.extend_from_slice(&self.payload);
        buffer
    }
}

pub fn read_record(stream: &mut impl std::io::Read) -> Result<TlsPlaintext, &'static str> {
    let mut header = [0u8; 5];
    if stream.read_exact(&mut header).is_err() {
        return Err("Failed to read record header");
    }
    let content_type = header[0];
    let version = u16::from_be_bytes([header[1], header[2]]);
    let length = u16::from_be_bytes([header[3], header[4]]);
    if length as usize > MAX_PAYLOAD_LENGTH {
        return Err("Record payload too large");
    }
    let mut payload = vec![0u8; length as usize];
    if stream.read_exact(&mut payload).is_err() {
        return Err("Failed to read record payload");
    }
    Ok(TlsPlaintext {
        content_type,
        version,
        length,
        payload,
    })
}

pub struct TlsInnerPlaintext {
    pub payload: Vec<u8>,
    pub content_type: ContentType,
}

impl TlsInnerPlaintext {
    pub fn marshall(&self) -> Vec<u8> {
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&self.payload);
        buffer.push(self.content_type);
        buffer
    }
}

pub fn parse_tls_inner_plaintext(data: &[u8]) -> Result<TlsInnerPlaintext, &'static str> {
    let mut i = data.len() - 1;
    while 0 <= i && data[i] == 0 {
        i -= 1;
    }
    if i < 0 {
        return Err("TLS inner plaintext missing content type");
    }
    let content_type = data[i];
    let payload = data[..i].to_vec();
    Ok(TlsInnerPlaintext {
        payload,
        content_type,
    })
}
