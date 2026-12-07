use super::stream::TcpSegment;
use crate::packet::Protocol;
use crate::packet_parser::{
    PacketParseError, parse_ipv4_packet, parse_ipv6_payload, parse_tcp_packet, parse_udp_packet,
};
/// Application payload extracted from a validated TCP or UDP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationPayload<'a> {
    pub protocol: Protocol,
    pub source_port: u16,
    pub destination_port: u16,
    pub data: &'a [u8],
}

/// Extract application data from a complete IPv4 or IPv6 packet.
///
/// Fragmented packets are rejected because transport-layer reassembly
/// is not implemented yet.
pub fn extract_application_payload(
    packet: &[u8],
) -> Result<ApplicationPayload<'_>, PacketParseError> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => extract_ipv4_payload(packet),
        Some(6) => extract_ipv6_payload(packet),
        Some(_) => Err(PacketParseError::InvalidVersion),
        None => Err(PacketParseError::PacketTooShort),
    }
}
/// Extract TCP sequence information, control flags, and application data.
pub fn extract_tcp_segment(packet: &[u8]) -> Result<TcpSegment, PacketParseError> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            let ipv4 = parse_ipv4_packet(packet)?;

            if ipv4.more_fragments || ipv4.fragment_offset != 0 {
                return Err(PacketParseError::FragmentedPacket);
            }

            if ipv4.protocol_number != 6 {
                return Err(PacketParseError::UnsupportedProtocol(ipv4.protocol_number));
            }

            let transport_data = &packet[ipv4.header_length..ipv4.total_length];
            let tcp = parse_tcp_packet(transport_data)?;

            Ok(TcpSegment {
                sequence_number: tcp.sequence_number,
                syn: tcp.syn,
                fin: tcp.fin,
                rst: tcp.rst,
                payload: transport_data[tcp.header_length..].to_vec(),
            })
        }
        Some(6) => {
            let ipv6 = parse_ipv6_payload(packet)?;

            if ipv6.upper_layer_protocol != 6 {
                return Err(PacketParseError::UnsupportedProtocol(
                    ipv6.upper_layer_protocol,
                ));
            }

            let packet_end = 40 + ipv6.payload_length;
            let transport_data = &packet[ipv6.transport_offset..packet_end];
            let tcp = parse_tcp_packet(transport_data)?;

            Ok(TcpSegment {
                sequence_number: tcp.sequence_number,
                syn: tcp.syn,
                fin: tcp.fin,
                rst: tcp.rst,
                payload: transport_data[tcp.header_length..].to_vec(),
            })
        }
        Some(_) => Err(PacketParseError::InvalidVersion),
        None => Err(PacketParseError::PacketTooShort),
    }
}
fn extract_ipv4_payload(packet: &[u8]) -> Result<ApplicationPayload<'_>, PacketParseError> {
    let ipv4 = parse_ipv4_packet(packet)?;

    if ipv4.more_fragments || ipv4.fragment_offset != 0 {
        return Err(PacketParseError::FragmentedPacket);
    }

    let transport_data = &packet[ipv4.header_length..ipv4.total_length];

    extract_transport_payload(ipv4.protocol_number, transport_data)
}

fn extract_ipv6_payload(packet: &[u8]) -> Result<ApplicationPayload<'_>, PacketParseError> {
    let ipv6 = parse_ipv6_payload(packet)?;

    let packet_end = 40 + ipv6.payload_length;
    let transport_data = &packet[ipv6.transport_offset..packet_end];

    extract_transport_payload(ipv6.upper_layer_protocol, transport_data)
}

fn extract_transport_payload(
    protocol_number: u8,
    transport_data: &[u8],
) -> Result<ApplicationPayload<'_>, PacketParseError> {
    match protocol_number {
        6 => {
            let tcp = parse_tcp_packet(transport_data)?;

            Ok(ApplicationPayload {
                protocol: Protocol::Tcp,
                source_port: tcp.source_port,
                destination_port: tcp.destination_port,
                data: &transport_data[tcp.header_length..],
            })
        }
        17 => {
            let udp = parse_udp_packet(transport_data)?;

            if udp.length != transport_data.len() {
                return Err(PacketParseError::InvalidUdpLength);
            }

            Ok(ApplicationPayload {
                protocol: Protocol::Udp,
                source_port: udp.source_port,
                destination_port: udp.destination_port,
                data: &transport_data[8..udp.length],
            })
        }
        protocol => Err(PacketParseError::UnsupportedProtocol(protocol)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_packet(protocol: u8, transport: &[u8]) -> Vec<u8> {
        let total_length = 20 + transport.len();
        let mut packet = vec![0u8; 20];

        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_length as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&[192, 168, 1, 10]);
        packet[16..20].copy_from_slice(&[192, 168, 1, 20]);

        let mut sum = 0u32;
        let (chunks, _) = packet.as_chunks::<2>();
        for chunk in chunks {
            sum += u16::from_be_bytes(*chunk) as u32;
        }

        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        let checksum = !(sum as u16);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet.extend_from_slice(transport);
        packet
    }

    #[test]
    fn extracts_ipv4_tcp_application_payload() {
        let application_data = b"GET / HTTP/1.1\r\n";
        let mut tcp = vec![0u8; 20];

        tcp[0..2].copy_from_slice(&51514u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp.extend_from_slice(application_data);

        let packet = build_ipv4_packet(6, &tcp);
        let result = extract_application_payload(&packet).unwrap();

        assert_eq!(result.protocol, Protocol::Tcp);
        assert_eq!(result.source_port, 51514);
        assert_eq!(result.destination_port, 80);
        assert_eq!(result.data, application_data);
    }
    #[test]
    fn extracts_ipv4_tcp_segment_metadata_and_payload() {
        let application_data = b"GET / HTTP/1.1\r\n";
        let mut tcp = vec![0u8; 20];

        tcp[0..2].copy_from_slice(&51514u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&12345u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x19;
        tcp.extend_from_slice(application_data);

        let packet = build_ipv4_packet(6, &tcp);
        let segment = extract_tcp_segment(&packet).unwrap();

        assert_eq!(segment.sequence_number, 12345);
        assert!(!segment.syn);
        assert!(segment.fin);
        assert!(!segment.rst);
        assert_eq!(segment.payload, application_data);
    }
    #[test]
    fn extracts_ipv4_udp_application_payload() {
        let application_data = b"DNS";
        let udp_length = 8 + application_data.len();
        let mut udp = vec![0u8; 8];

        udp[0..2].copy_from_slice(&53000u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53u16.to_be_bytes());
        udp[4..6].copy_from_slice(&(udp_length as u16).to_be_bytes());
        udp.extend_from_slice(application_data);

        let packet = build_ipv4_packet(17, &udp);
        let result = extract_application_payload(&packet).unwrap();

        assert_eq!(result.protocol, Protocol::Udp);
        assert_eq!(result.source_port, 53000);
        assert_eq!(result.destination_port, 53);
        assert_eq!(result.data, application_data);
    }
    #[test]
    fn ignores_trailing_bytes_beyond_ipv4_total_length() {
        let application_data = b"HTTP";
        let mut tcp = vec![0u8; 20];

        tcp[0..2].copy_from_slice(&51514u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp.extend_from_slice(application_data);

        let mut packet = build_ipv4_packet(6, &tcp);
        packet.extend_from_slice(b"TRAILING");

        let result = extract_application_payload(&packet).unwrap();

        assert_eq!(result.data, application_data);
    }
    #[test]
    fn rejects_fragmented_ipv4_packets() {
        let mut tcp = vec![0u8; 20];
        tcp[12] = 0x50;
        tcp.extend_from_slice(&[0u8; 4]);

        let mut packet = build_ipv4_packet(6, &tcp);
        packet[6] = 0x20;
        packet[10..12].fill(0);

        let mut sum = 0u32;
        let (chunks, _) = packet[..20].as_chunks::<2>();
        for chunk in chunks {
            sum += u16::from_be_bytes(*chunk) as u32;
        }

        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());

        assert_eq!(
            extract_application_payload(&packet),
            Err(PacketParseError::FragmentedPacket)
        );
    }

    fn build_ipv6_packet(next_header: u8, transport: &[u8]) -> Vec<u8> {
        let payload_length = transport.len();
        let mut packet = vec![0u8; 40];

        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload_length as u16).to_be_bytes());
        packet[6] = next_header;
        packet[7] = 64;
        packet[8..24]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet[24..40]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

        packet.extend_from_slice(transport);
        packet
    }

    #[test]
    fn extracts_ipv6_tcp_application_payload() {
        let application_data = b"GET / HTTP/1.1\r\n";
        let mut tcp = vec![0u8; 20];

        tcp[0..2].copy_from_slice(&51514u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp.extend_from_slice(application_data);

        let packet = build_ipv6_packet(6, &tcp);
        let result = extract_application_payload(&packet).unwrap();

        assert_eq!(result.protocol, Protocol::Tcp);
        assert_eq!(result.source_port, 51514);
        assert_eq!(result.destination_port, 443);
        assert_eq!(result.data, application_data);
    }

    #[test]
    fn extracts_ipv6_tcp_segment_metadata_and_payload() {
        let application_data = b"GET / HTTP/1.1\r\n";
        let mut tcp = vec![0u8; 20];

        tcp[0..2].copy_from_slice(&51514u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&98765u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp.extend_from_slice(application_data);

        let packet = build_ipv6_packet(6, &tcp);
        let segment = extract_tcp_segment(&packet).unwrap();

        assert_eq!(segment.sequence_number, 98765);
        assert!(!segment.syn);
        assert!(!segment.fin);
        assert!(!segment.rst);
        assert_eq!(segment.payload, application_data);
    }

    #[test]
    fn extracts_ipv6_udp_application_payload() {
        let application_data = b"DNS";
        let udp_length = 8 + application_data.len();
        let mut udp = vec![0u8; 8];

        udp[0..2].copy_from_slice(&53000u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53u16.to_be_bytes());
        udp[4..6].copy_from_slice(&(udp_length as u16).to_be_bytes());
        udp.extend_from_slice(application_data);

        let packet = build_ipv6_packet(17, &udp);
        let result = extract_application_payload(&packet).unwrap();

        assert_eq!(result.protocol, Protocol::Udp);
        assert_eq!(result.source_port, 53000);
        assert_eq!(result.destination_port, 53);
        assert_eq!(result.data, application_data);
    }
    #[test]
    fn extracts_ipv6_tcp_payload_after_hop_by_hop_header() {
        let application_data = b"GET /dpi HTTP/1.1\r\n";
        let mut tcp = vec![0u8; 20];

        tcp[0..2].copy_from_slice(&51514u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp.extend_from_slice(application_data);

        let mut hop_by_hop = vec![0u8; 8];
        hop_by_hop[0] = 6;
        hop_by_hop[1] = 0;
        hop_by_hop.extend_from_slice(&tcp);

        let packet = build_ipv6_packet(0, &hop_by_hop);
        let result = extract_application_payload(&packet).unwrap();

        assert_eq!(result.protocol, Protocol::Tcp);
        assert_eq!(result.source_port, 51514);
        assert_eq!(result.destination_port, 443);
        assert_eq!(result.data, application_data);
    }
}
