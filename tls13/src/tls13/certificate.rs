pub struct Certificate {
    pub certificate_list: Vec<Vec<u8>>,
}

pub fn unmarshall_certificate(data: &[u8]) -> Result<Certificate, &'static str> {
    if data.len() < 4 {
        return Err("Insufficient bytes for certificate length");
    }
    let total_length = u32::from_be_bytes([0, data[1], data[2], data[3]]) as usize;
    if data.len() != 4 + total_length {
        return Err("Invalid certificate length");
    }

    let mut cursor = 4;
    let mut certificate_list = Vec::new();

    while cursor < data.len() {
        if cursor + 3 > data.len() {
            return Err("Insufficient bytes for individual certificate length");
        }
        let cert_length =
            u32::from_be_bytes([0, data[cursor], data[cursor + 1], data[cursor + 2]]) as usize;
        cursor += 3;

        if cursor + cert_length > data.len() {
            return Err("Insufficient bytes for individual certificate payload");
        }
        let cert_payload = data[cursor..cursor + cert_length].to_vec();
        cursor += cert_length;

        certificate_list.push(cert_payload);

        // Skip over any certificate extensions (if present)
        if cursor + 2 > data.len() {
            return Err("Insufficient bytes for certificate extensions length");
        }
        let extensions_length = u16::from_be_bytes([data[cursor], data[cursor + 1]]) as usize;
        cursor += 2;
        if cursor + extensions_length > data.len() {
            return Err("Insufficient bytes for certificate extensions payload");
        }
        cursor += extensions_length;
    }

    Ok(Certificate { certificate_list })
}
