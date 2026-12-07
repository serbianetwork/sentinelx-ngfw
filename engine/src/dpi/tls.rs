/// Metadata extracted from a TLS ClientHello handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHello {
    /// Legacy version field from the ClientHello.
    pub legacy_version: u16,
    /// TLS versions advertised by the client.
    pub supported_versions: Vec<u16>,
    /// Server hostname requested by the TLS client, if present.
    pub server_name: Option<String>,
}
/// Parse the Server Name Indication extension.
/// Returns None for malformed extension data.
/// Returns Some(None) when no host_name entry is present.
fn parse_server_name_extension(data: &[u8]) -> Option<Option<String>> {
    if data.len() < 2 {
        return None;
    }

    let list_length = usize::from(u16::from_be_bytes([data[0], data[1]]));

    if list_length != data.len() - 2 {
        return None;
    }

    let mut offset = 2;
    let mut server_name = None;

    while offset < data.len() {
        let header_end = offset.checked_add(3)?;

        if header_end > data.len() {
            return None;
        }

        let name_type = data[offset];
        let name_length = usize::from(u16::from_be_bytes([data[offset + 1], data[offset + 2]]));

        let name_end = header_end.checked_add(name_length)?;

        if name_end > data.len() {
            return None;
        }

        if name_type == 0 {
            if server_name.is_some() || name_length == 0 {
                return None;
            }

            let hostname = std::str::from_utf8(&data[header_end..name_end]).ok()?;

            if !hostname.is_ascii()
                || hostname
                    .bytes()
                    .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-'))
                || hostname.starts_with('.')
                || hostname.ends_with('.')
            {
                return None;
            }

            server_name = Some(hostname.to_owned());
        }

        offset = name_end;
    }

    Some(server_name)
}
/// Parse the Supported Versions TLS extension.
/// Returns None when the extension data is malformed.
fn parse_supported_versions_extension(data: &[u8]) -> Option<Vec<u16>> {
    if data.len() < 3 {
        return None;
    }

    let versions_length = usize::from(data[0]);

    if versions_length == 0 || versions_length % 2 != 0 || versions_length != data.len() - 1 {
        return None;
    }

    let mut versions = Vec::new();
    let mut offset = 1;

    while offset < data.len() {
        let version = u16::from_be_bytes([data[offset], data[offset + 1]]);

        versions.push(version);
        offset += 2;
    }

    Some(versions)
}
pub fn parse_tls_client_hello(data: &[u8]) -> Option<TlsClientHello> {
    const TLS_RECORD_HEADER_LENGTH: usize = 5;
    const HANDSHAKE_HEADER_LENGTH: usize = 4;
    const CONTENT_TYPE_HANDSHAKE: u8 = 22;
    const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 1;

    if data.len() < TLS_RECORD_HEADER_LENGTH + HANDSHAKE_HEADER_LENGTH {
        return None;
    }

    if data[0] != CONTENT_TYPE_HANDSHAKE {
        return None;
    }

    let record_version = u16::from_be_bytes([data[1], data[2]]);

    if !(0x0301..=0x0303).contains(&record_version) {
        return None;
    }

    let record_length = u16::from_be_bytes([data[3], data[4]]) as usize;
    let record_end = TLS_RECORD_HEADER_LENGTH.checked_add(record_length)?;

    if record_length < HANDSHAKE_HEADER_LENGTH || record_end > data.len() {
        return None;
    }

    let handshake = &data[TLS_RECORD_HEADER_LENGTH..record_end];

    if handshake[0] != HANDSHAKE_TYPE_CLIENT_HELLO {
        return None;
    }

    let handshake_length = (usize::from(handshake[1]) << 16)
        | (usize::from(handshake[2]) << 8)
        | usize::from(handshake[3]);

    if handshake_length > handshake.len() - HANDSHAKE_HEADER_LENGTH {
        return None;
    }

    if handshake_length < 34 {
        return None;
    }

    let client_hello_end = HANDSHAKE_HEADER_LENGTH.checked_add(handshake_length)?;
    let client_hello = &handshake[HANDSHAKE_HEADER_LENGTH..client_hello_end];

    let legacy_version = u16::from_be_bytes([client_hello[0], client_hello[1]]);

    if !(0x0301..=0x0303).contains(&legacy_version) {
        return None;
    }
    let session_id_length = usize::from(*client_hello.get(34)?);

    if session_id_length > 32 {
        return None;
    }

    let session_id_end = 35 + session_id_length;

    if session_id_end > client_hello.len() {
        return None;
    }
    let cipher_suites_length_offset = session_id_end;

    let cipher_suites_length = usize::from(u16::from_be_bytes([
        *client_hello.get(cipher_suites_length_offset)?,
        *client_hello.get(cipher_suites_length_offset.checked_add(1)?)?,
    ]));

    if cipher_suites_length < 2 || cipher_suites_length % 2 != 0 {
        return None;
    }

    let cipher_suites_end = cipher_suites_length_offset
        .checked_add(2)?
        .checked_add(cipher_suites_length)?;

    if cipher_suites_end > client_hello.len() {
        return None;
    }
    let compression_length = usize::from(*client_hello.get(cipher_suites_end)?);

    if compression_length == 0 {
        return None;
    }

    let compression_methods_end = cipher_suites_end
        .checked_add(1)?
        .checked_add(compression_length)?;

    if compression_methods_end > client_hello.len() {
        return None;
    }
    if compression_methods_end == client_hello.len() {
        return Some(TlsClientHello {
            legacy_version,
            supported_versions: Vec::new(),
            server_name: None,
        });
    }

    let extensions_length_offset = compression_methods_end;

    let extensions_length = usize::from(u16::from_be_bytes([
        *client_hello.get(extensions_length_offset)?,
        *client_hello.get(extensions_length_offset.checked_add(1)?)?,
    ]));

    let extensions_end = extensions_length_offset
        .checked_add(2)?
        .checked_add(extensions_length)?;

    if extensions_end != client_hello.len() {
        return None;
    }
    let mut extension_offset = extensions_length_offset + 2;
    let mut server_name = None;
    let mut supported_versions: Vec<u16> = Vec::new();
    while extension_offset < extensions_end {
        let extension_header_end = extension_offset.checked_add(4)?;

        if extension_header_end > extensions_end {
            return None;
        }
        let extension_type = u16::from_be_bytes([
            client_hello[extension_offset],
            client_hello[extension_offset + 1],
        ]);

        let extension_length = usize::from(u16::from_be_bytes([
            client_hello[extension_offset + 2],
            client_hello[extension_offset + 3],
        ]));

        let extension_end = extension_header_end.checked_add(extension_length)?;

        if extension_end > extensions_end {
            return None;
        }
        if extension_type == 0 {
            server_name =
                parse_server_name_extension(&client_hello[extension_header_end..extension_end])?;
        } else if extension_type == 43 {
            supported_versions = parse_supported_versions_extension(
                &client_hello[extension_header_end..extension_end],
            )?;
        }
        extension_offset = extension_end;
    }
    Some(TlsClientHello {
        legacy_version,
        supported_versions,
        server_name,
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello(record_version: u16, legacy_version: u16) -> Vec<u8> {
        build_client_hello_with_extensions(record_version, legacy_version, &[])
    }
    fn build_client_hello_with_extensions(
        record_version: u16,
        legacy_version: u16,
        extensions: &[u8],
    ) -> Vec<u8> {
        let mut body = Vec::new();

        // ClientHello legacy version.
        body.extend_from_slice(&legacy_version.to_be_bytes());

        // Random: 32 bytes.
        body.extend_from_slice(&[0x42; 32]);

        // Session ID: empty.
        body.push(0);

        // Cipher suites: one suite (TLS_AES_128_GCM_SHA256).
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);

        // Compression methods: one method (null).
        body.extend_from_slice(&[1, 0]);

        // Extensions.
        let extensions_length = extensions.len() as u16;
        body.extend_from_slice(&extensions_length.to_be_bytes());
        body.extend_from_slice(extensions);

        let body_length = body.len();

        let mut handshake = vec![
            1,
            ((body_length >> 16) & 0xff) as u8,
            ((body_length >> 8) & 0xff) as u8,
            (body_length & 0xff) as u8,
        ];
        handshake.extend_from_slice(&body);

        let mut record = vec![22];
        record.extend_from_slice(&record_version.to_be_bytes());
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);

        record
    }
    #[test]
    fn extracts_server_name_from_client_hello() {
        let hostname = b"example.com";

        let mut server_name_data = Vec::new();
        server_name_data.extend_from_slice(&((hostname.len() + 3) as u16).to_be_bytes());
        server_name_data.push(0);
        server_name_data.extend_from_slice(&(hostname.len() as u16).to_be_bytes());
        server_name_data.extend_from_slice(hostname);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend_from_slice(&(server_name_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&server_name_data);

        let data = build_client_hello_with_extensions(0x0303, 0x0303, &extensions);

        assert_eq!(
            parse_tls_client_hello(&data),
            Some(TlsClientHello {
                legacy_version: 0x0303,
                supported_versions: Vec::new(),
                server_name: Some("example.com".to_string()),
            })
        );
    }
    #[test]
    fn rejects_sni_hostname_length_exceeding_extension_data() {
        let server_name_data = [
            0x00, 0x05, // Server name list length: 5 bytes
            0x00, // Host name type
            0x00, 0x0b, // Hostname length: 11 bytes
            b'a', b'b', // Only 2 hostname bytes available
        ];

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend_from_slice(&(server_name_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&server_name_data);

        let data = build_client_hello_with_extensions(0x0303, 0x0303, &extensions);

        assert_eq!(parse_tls_client_hello(&data), None);
    }
    #[test]
    fn detects_tls_12_client_hello() {
        let data = build_client_hello(0x0303, 0x0303);

        assert_eq!(
            parse_tls_client_hello(&data),
            Some(TlsClientHello {
                legacy_version: 0x0303,
                supported_versions: Vec::new(),
                server_name: None,
            })
        );
    }
    #[test]
    fn rejects_duplicate_sni_host_name_entries() {
        let server_name_data = [
            0x00, 0x0c, // Server name list length: 12 bytes
            0x00, 0x00, 0x03, b'a', b'b', b'c', 0x00, 0x00, 0x03, b'd', b'e', b'f',
        ];

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend_from_slice(&(server_name_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&server_name_data);

        let data = build_client_hello_with_extensions(0x0303, 0x0303, &extensions);

        assert_eq!(parse_tls_client_hello(&data), None);
    }
    #[test]
    fn rejects_empty_sni_hostname() {
        let server_name_data = [
            0x00, 0x03, // Server name list length: 3 bytes
            0x00, // Host name type
            0x00, 0x00, // Hostname length: zero
        ];

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend_from_slice(&(server_name_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&server_name_data);

        let data = build_client_hello_with_extensions(0x0303, 0x0303, &extensions);

        assert_eq!(parse_tls_client_hello(&data), None);
    }
    #[test]
    fn rejects_invalid_sni_hostname_characters() {
        let hostname = b"bad_name.com";

        let mut server_name_data = Vec::new();
        server_name_data.extend_from_slice(&((hostname.len() + 3) as u16).to_be_bytes());
        server_name_data.push(0);
        server_name_data.extend_from_slice(&(hostname.len() as u16).to_be_bytes());
        server_name_data.extend_from_slice(hostname);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend_from_slice(&(server_name_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&server_name_data);

        let data = build_client_hello_with_extensions(0x0303, 0x0303, &extensions);

        assert_eq!(parse_tls_client_hello(&data), None);
    }
    #[test]
    fn detects_tls_13_supported_version() {
        let mut extensions = Vec::new();

        // Extension type: supported_versions (0x002B)
        extensions.extend_from_slice(&43_u16.to_be_bytes());

        // Extension data length: 3 bytes
        extensions.extend_from_slice(&3_u16.to_be_bytes());

        // Version list length: 2 bytes, TLS 1.3: 0x0304
        extensions.extend_from_slice(&[2, 0x03, 0x04]);

        let data = build_client_hello_with_extensions(0x0303, 0x0303, &extensions);

        assert_eq!(
            parse_tls_client_hello(&data),
            Some(TlsClientHello {
                legacy_version: 0x0303,
                supported_versions: vec![0x0304],
                server_name: None,
            })
        );
    }
    #[test]
    fn rejects_empty_supported_versions_extension() {
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&43_u16.to_be_bytes());
        extensions.extend_from_slice(&1_u16.to_be_bytes());
        extensions.extend_from_slice(&[0]);

        let data = build_client_hello_with_extensions(0x0303, 0x0303, &extensions);

        assert_eq!(parse_tls_client_hello(&data), None);
    }

    #[test]
    fn rejects_odd_supported_versions_length() {
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&43_u16.to_be_bytes());
        extensions.extend_from_slice(&2_u16.to_be_bytes());
        extensions.extend_from_slice(&[1, 0x03]);

        let data = build_client_hello_with_extensions(0x0303, 0x0303, &extensions);

        assert_eq!(parse_tls_client_hello(&data), None);
    }

    #[test]
    fn rejects_mismatched_supported_versions_length() {
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&43_u16.to_be_bytes());
        extensions.extend_from_slice(&3_u16.to_be_bytes());
        extensions.extend_from_slice(&[4, 0x03, 0x04]);

        let data = build_client_hello_with_extensions(0x0303, 0x0303, &extensions);

        assert_eq!(parse_tls_client_hello(&data), None);
    }
    #[test]
    fn rejects_non_handshake_record() {
        let mut data = build_client_hello(0x0303, 0x0303);
        data[0] = 23;

        assert_eq!(parse_tls_client_hello(&data), None);
    }

    #[test]
    fn rejects_invalid_record_version() {
        let data = build_client_hello(0x0304, 0x0303);

        assert_eq!(parse_tls_client_hello(&data), None);
    }

    #[test]
    fn rejects_non_client_hello_handshake() {
        let mut data = build_client_hello(0x0303, 0x0303);
        data[5] = 2;

        assert_eq!(parse_tls_client_hello(&data), None);
    }

    #[test]
    fn rejects_truncated_record() {
        let mut data = build_client_hello(0x0303, 0x0303);
        data.pop();

        assert_eq!(parse_tls_client_hello(&data), None);
    }

    #[test]
    fn rejects_oversized_handshake_length() {
        let mut data = build_client_hello(0x0303, 0x0303);
        data[6..9].copy_from_slice(&[0, 0, 10]);

        assert_eq!(parse_tls_client_hello(&data), None);
    }

    #[test]
    fn rejects_invalid_legacy_version() {
        let data = build_client_hello(0x0303, 0x0304);

        assert_eq!(parse_tls_client_hello(&data), None);
    }
    #[test]
    fn rejects_truncated_extension_header() {
        let mut data = build_client_hello(0x0303, 0x0303);

        // Remove the final byte of the empty Extensions length.
        data.pop();

        // Update TLS record length.
        let record_length = (data.len() - 5) as u16;
        data[3..5].copy_from_slice(&record_length.to_be_bytes());

        // Update ClientHello handshake length.
        let handshake_length = (data.len() - 9) as u32;
        data[6] = ((handshake_length >> 16) & 0xff) as u8;
        data[7] = ((handshake_length >> 8) & 0xff) as u8;
        data[8] = (handshake_length & 0xff) as u8;

        assert_eq!(parse_tls_client_hello(&data), None);
    }
    #[test]
    fn rejects_truncated_extension_entry_header() {
        let mut data = build_client_hello(0x0303, 0x0303);

        // Declare an Extensions block containing one byte.
        data[51] = 1;
        data.push(0);

        // Update TLS record length.
        let record_length = (data.len() - 5) as u16;
        data[3..5].copy_from_slice(&record_length.to_be_bytes());

        // Update ClientHello handshake length.
        let handshake_length = (data.len() - 9) as u32;
        data[6] = ((handshake_length >> 16) & 0xff) as u8;
        data[7] = ((handshake_length >> 8) & 0xff) as u8;
        data[8] = (handshake_length & 0xff) as u8;

        assert_eq!(parse_tls_client_hello(&data), None);
    }
    #[test]
    fn rejects_extension_payload_length_exceeding_block() {
        let mut data = build_client_hello(0x0303, 0x0303);

        // Extension type 0, declares 2 data bytes, supplies only 1.
        data[50..52].copy_from_slice(&5_u16.to_be_bytes());
        data.extend_from_slice(&[0, 0, 0, 2, 0]);

        // Update TLS record length.
        let record_length = (data.len() - 5) as u16;
        data[3..5].copy_from_slice(&record_length.to_be_bytes());

        // Update ClientHello handshake length.
        let handshake_length = (data.len() - 9) as u32;
        data[6] = ((handshake_length >> 16) & 0xff) as u8;
        data[7] = ((handshake_length >> 8) & 0xff) as u8;
        data[8] = (handshake_length & 0xff) as u8;

        assert_eq!(parse_tls_client_hello(&data), None);
    }
}
