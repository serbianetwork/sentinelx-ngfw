use super::dns::DnsMessage;
use super::http::{HttpMessageKind, detect_http_details};
use super::stream::TcpStream;
use super::tls::parse_tls_client_hello;

/// Application protocol identified from packet payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub enum ApplicationProtocol {
    Http,
    Tls,
    Dns,
    Unknown,
}

/// Metadata extracted during application identification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationMetadata {
    pub protocol: ApplicationProtocol,
    pub http_message_kind: Option<HttpMessageKind>,
    pub http_method: Option<String>,
    pub tls_server_name: Option<String>,
    pub tls_legacy_version: Option<u16>,
    pub tls_supported_versions: Vec<u16>,
    pub dns_message: Option<DnsMessage>,
}

impl ApplicationMetadata {
    /// Create metadata for an unidentified application.
    pub fn unknown() -> Self {
        Self {
            protocol: ApplicationProtocol::Unknown,
            http_message_kind: None,
            http_method: None,
            tls_server_name: None,
            tls_legacy_version: None,
            tls_supported_versions: Vec::new(),
            dns_message: None,
        }
    }
}

/// Identify an application protocol from its payload.
pub fn identify_application(data: &[u8]) -> ApplicationMetadata {
    if let Some(details) = detect_http_details(data) {
        return ApplicationMetadata {
            protocol: ApplicationProtocol::Http,
            http_message_kind: Some(details.kind),
            http_method: details.method,
            tls_server_name: None,
            tls_legacy_version: None,
            tls_supported_versions: Vec::new(),
            dns_message: None,
        };
    }

    if let Some(client_hello) = parse_tls_client_hello(data) {
        return ApplicationMetadata {
            protocol: ApplicationProtocol::Tls,
            http_message_kind: None,
            http_method: None,
            tls_server_name: client_hello.server_name,
            tls_legacy_version: Some(client_hello.legacy_version),
            tls_supported_versions: client_hello.supported_versions,
            dns_message: None,
        };
    }

    ApplicationMetadata::unknown()
}

/// Identify an application protocol from reassembled TCP stream data.
pub fn identify_stream_application(stream: &TcpStream) -> ApplicationMetadata {
    identify_application(stream.assembled_data())
}
pub fn identify_dns_application(
    payload: &super::payload::ApplicationPayload<'_>,
) -> ApplicationMetadata {
    if payload.protocol != super::super::packet::Protocol::Udp
        || (payload.source_port != 53 && payload.destination_port != 53)
    {
        return ApplicationMetadata::unknown();
    }

    let Some(parsed) = super::dns::parse_dns_message(payload.data) else {
        return ApplicationMetadata::unknown();
    };

    ApplicationMetadata {
        protocol: ApplicationProtocol::Dns,
        http_message_kind: None,
        http_method: None,
        tls_server_name: None,
        tls_legacy_version: None,
        tls_supported_versions: Vec::new(),
        dns_message: Some(parsed.header),
    }
}
#[cfg(test)]
mod tests {
    use super::super::stream::TcpSegment;
    use super::*;

    #[test]
    fn identifies_http_request() {
        let metadata = identify_application(b"GET / HTTP/1.1\r\nHost: example.com\r\n");

        assert_eq!(metadata.protocol, ApplicationProtocol::Http);
        assert_eq!(metadata.http_message_kind, Some(HttpMessageKind::Request));
        assert_eq!(metadata.tls_server_name, None);
        assert_eq!(metadata.dns_message, None);
    }
    /// Identify DNS from a validated UDP application payload.

    #[test]
    fn identifies_http_response() {
        let metadata = identify_application(b"HTTP/1.1 200 OK\r\n");

        assert_eq!(metadata.protocol, ApplicationProtocol::Http);
        assert_eq!(metadata.http_message_kind, Some(HttpMessageKind::Response));
    }

    #[test]
    fn identifies_unknown_payload() {
        let metadata = identify_application(b"\x01\x02\x03\x04");

        assert_eq!(metadata, ApplicationMetadata::unknown());
    }

    #[test]
    fn identifies_malformed_tls_record_as_unknown() {
        // TLS record declares five payload bytes but contains only one.
        let malformed_record = b"\x16\x03\x03\x00\x05\x01";

        let metadata = identify_application(malformed_record);

        assert_eq!(metadata, ApplicationMetadata::unknown());
    }

    #[test]
    fn identifies_tls_client_hello_with_sni_and_supported_versions() {
        let hostname = b"example.com";

        let mut sni_data = Vec::new();
        sni_data.extend_from_slice(&((hostname.len() + 3) as u16).to_be_bytes());
        sni_data.push(0);
        sni_data.extend_from_slice(&(hostname.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(hostname);

        let mut extensions = Vec::new();

        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_data);

        let supported_versions = [4, 0x03, 0x04, 0x03, 0x03];
        extensions.extend_from_slice(&43_u16.to_be_bytes());
        extensions.extend_from_slice(&(supported_versions.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&supported_versions);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303_u16.to_be_bytes());
        body.extend_from_slice(&[0x42; 32]);
        body.push(0);
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = vec![
            1,
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ];
        handshake.extend_from_slice(&body);

        let mut record = vec![22, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);

        let metadata = identify_application(&record);

        assert_eq!(metadata.protocol, ApplicationProtocol::Tls);
        assert_eq!(metadata.tls_server_name.as_deref(), Some("example.com"));
        assert_eq!(metadata.tls_legacy_version, Some(0x0303));
        assert_eq!(metadata.tls_supported_versions, vec![0x0304, 0x0303]);
        assert_eq!(metadata.http_message_kind, None);
        assert_eq!(metadata.dns_message, None);
    }

    #[test]
    fn identifies_http_request_across_tcp_segments() {
        let mut stream = TcpStream::new();

        let first = TcpSegment {
            sequence_number: 100,
            syn: false,
            fin: false,
            rst: false,
            payload: b"GE".to_vec(),
        };

        let second = TcpSegment {
            sequence_number: 102,
            syn: false,
            fin: false,
            rst: false,
            payload: b"T / HTTP/1.1\r\nHost: example.com\r\n".to_vec(),
        };

        stream.push_segment(&first).unwrap();
        stream.push_segment(&second).unwrap();

        let metadata = identify_stream_application(&stream);

        assert_eq!(metadata.protocol, ApplicationProtocol::Http);
        assert_eq!(metadata.http_message_kind, Some(HttpMessageKind::Request));
    }
    #[test]
    fn identifies_dns_query_over_udp() {
        let dns_data = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 3, b'w', b'w',
            b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ];

        let payload = super::super::payload::ApplicationPayload {
            protocol: crate::packet::Protocol::Udp,
            source_port: 53000,
            destination_port: 53,
            data: &dns_data,
        };

        let metadata = identify_dns_application(&payload);

        assert_eq!(metadata.protocol, ApplicationProtocol::Dns);

        let dns = metadata.dns_message.unwrap();
        assert_eq!(dns.transaction_id, 0x1234);
        assert_eq!(dns.kind, super::super::dns::DnsMessageKind::Query);
    }

    #[test]
    fn identifies_dns_response_over_udp() {
        let dns_data = [
            0xAB, 0xCD, 0x81, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];

        let payload = super::super::payload::ApplicationPayload {
            protocol: crate::packet::Protocol::Udp,
            source_port: 53,
            destination_port: 53000,
            data: &dns_data,
        };

        let metadata = identify_dns_application(&payload);

        assert_eq!(metadata.protocol, ApplicationProtocol::Dns);

        let dns = metadata.dns_message.unwrap();
        assert_eq!(dns.transaction_id, 0xABCD);
        assert_eq!(dns.kind, super::super::dns::DnsMessageKind::Response);
    }

    #[test]
    fn ignores_non_dns_udp_traffic() {
        let payload = super::super::payload::ApplicationPayload {
            protocol: crate::packet::Protocol::Udp,
            source_port: 53000,
            destination_port: 5353,
            data: b"not dns",
        };

        assert_eq!(
            identify_dns_application(&payload),
            ApplicationMetadata::unknown()
        );
    }

    #[test]
    fn rejects_tcp_and_malformed_dns_payloads() {
        let tcp_payload = super::super::payload::ApplicationPayload {
            protocol: crate::packet::Protocol::Tcp,
            source_port: 53000,
            destination_port: 53,
            data: b"\x12\x34",
        };

        let malformed_udp_payload = super::super::payload::ApplicationPayload {
            protocol: crate::packet::Protocol::Udp,
            source_port: 53000,
            destination_port: 53,
            data: b"\x12\x34",
        };

        assert_eq!(
            identify_dns_application(&tcp_payload),
            ApplicationMetadata::unknown()
        );

        assert_eq!(
            identify_dns_application(&malformed_udp_payload),
            ApplicationMetadata::unknown()
        );
    }
}
