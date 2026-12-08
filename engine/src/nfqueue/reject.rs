use crate::packet_parser::{PacketParseError, parse_ipv4_packet, parse_tcp_packet};
use std::net::Ipv4Addr;

/// Errors returned while constructing a TCP reset packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpResetError {
    Parse(PacketParseError),
    UnsupportedProtocol,
    FragmentedPacket,
    InvalidTcpChecksum,
    InvalidIpAddress,
    InvalidTcpFlags,
}
/// Check whether an IPv4 address is suitable for TCP reset generation.
fn is_valid_reset_address(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !ip.is_broadcast()
}
/// Calculate the Internet checksum.
pub(crate) fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;

    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };

        sum += u32::from(word);
    }

    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    !(sum as u16)
}

/// Calculate the IPv4 TCP checksum using the pseudo-header.
pub(crate) fn calculate_tcp_checksum_ipv4(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    tcp_segment: &[u8],
) -> u16 {
    let mut pseudo_packet = Vec::with_capacity(12 + tcp_segment.len());

    pseudo_packet.extend_from_slice(&source.octets());
    pseudo_packet.extend_from_slice(&destination.octets());
    pseudo_packet.push(0);
    pseudo_packet.push(6);
    pseudo_packet.extend_from_slice(&(tcp_segment.len() as u16).to_be_bytes());
    pseudo_packet.extend_from_slice(tcp_segment);

    internet_checksum(&pseudo_packet)
}

/// Build an IPv4 TCP RST response.
///
/// Returns `Ok(None)` when the incoming packet is already a TCP RST.
/// The caller is responsible for transmitting the response.
pub fn build_ipv4_tcp_reset(packet: &[u8]) -> Result<Option<Vec<u8>>, TcpResetError> {
    let ipv4 = parse_ipv4_packet(packet).map_err(TcpResetError::Parse)?;
    if !is_valid_reset_address(ipv4.source_ip) || !is_valid_reset_address(ipv4.destination_ip) {
        return Err(TcpResetError::InvalidIpAddress);
    }
    if ipv4.protocol_number != 6 {
        return Err(TcpResetError::UnsupportedProtocol);
    }

    if ipv4.more_fragments || ipv4.fragment_offset != 0 {
        return Err(TcpResetError::FragmentedPacket);
    }

    let tcp_segment = &packet[ipv4.header_length..ipv4.total_length];

    let tcp = parse_tcp_packet(tcp_segment).map_err(|error| match error {
        PacketParseError::InvalidTcpFlags => TcpResetError::InvalidTcpFlags,
        other => TcpResetError::Parse(other),
    })?;
    // Reject packets with an invalid incoming TCP checksum.
    if calculate_tcp_checksum_ipv4(ipv4.source_ip, ipv4.destination_ip, tcp_segment) != 0 {
        return Err(TcpResetError::InvalidTcpChecksum);
    }

    // Never generate a reset in response to another reset.
    if tcp.rst {
        return Ok(None);
    }

    let payload_length = tcp_segment.len() - tcp.header_length;
    let segment_length = payload_length as u32;

    let (sequence_number, acknowledgment_number, flags) = if tcp.ack {
        // RFC 9293: incoming ACK requires a reset using SEG.ACK.
        (tcp.acknowledgment_number, 0, 0x04)
    } else {
        // Only payload, SYN and FIN consume TCP sequence space.
        let acknowledgment = tcp
            .sequence_number
            .wrapping_add(segment_length)
            .wrapping_add(u32::from(tcp.syn))
            .wrapping_add(u32::from(tcp.fin));

        (0, acknowledgment, 0x14)
    };

    let mut response = vec![0u8; 40];

    // IPv4 header.
    response[0] = 0x45;
    response[2..4].copy_from_slice(&40u16.to_be_bytes());
    response[8] = 64;
    response[9] = 6;

    // Reverse the original IP addresses.
    response[12..16].copy_from_slice(&ipv4.destination_ip.octets());
    response[16..20].copy_from_slice(&ipv4.source_ip.octets());

    let ip_checksum = internet_checksum(&response[..20]);
    response[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    // TCP header.
    response[20..22].copy_from_slice(&tcp.destination_port.to_be_bytes());
    response[22..24].copy_from_slice(&tcp.source_port.to_be_bytes());

    response[24..28].copy_from_slice(&sequence_number.to_be_bytes());
    response[28..32].copy_from_slice(&acknowledgment_number.to_be_bytes());

    response[32] = 0x50;
    response[33] = flags;

    // Zero window and urgent pointer.
    response[34..38].fill(0);

    let tcp_checksum =
        calculate_tcp_checksum_ipv4(ipv4.destination_ip, ipv4.source_ip, &response[20..40]);

    response[36..38].copy_from_slice(&tcp_checksum.to_be_bytes());

    Ok(Some(response))
}
#[cfg(test)]
mod tests {
    use super::*;

    fn valid_ipv4_tcp_packet(flags: u8, sequence: u32, acknowledgment: u32) -> Vec<u8> {
        let mut packet = vec![0u8; 40];

        // IPv4 header.
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 20]);

        // TCP header.
        packet[20..22].copy_from_slice(&12345u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[24..28].copy_from_slice(&sequence.to_be_bytes());
        packet[28..32].copy_from_slice(&acknowledgment.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = flags;
        packet[34..36].copy_from_slice(&64240u16.to_be_bytes());

        let tcp_checksum = calculate_tcp_checksum_ipv4(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(198, 51, 100, 20),
            &packet[20..40],
        );

        packet[36..38].copy_from_slice(&tcp_checksum.to_be_bytes());

        let ip_checksum = internet_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

        packet
    }
    fn refresh_packet_checksums(packet: &mut [u8]) {
        let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
        let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);

        packet[36..38].fill(0);

        let tcp_checksum = calculate_tcp_checksum_ipv4(source, destination, &packet[20..40]);

        packet[36..38].copy_from_slice(&tcp_checksum.to_be_bytes());

        packet[10..12].fill(0);

        let ip_checksum = internet_checksum(&packet[..20]);

        packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    }
    #[test]
    fn test_build_ipv4_tcp_reset_for_syn() {
        let packet = valid_ipv4_tcp_packet(0x02, 1000, 0);

        let response = build_ipv4_tcp_reset(&packet).unwrap().unwrap();

        assert_eq!(response.len(), 40);
        assert_eq!(response[24..28], 0u32.to_be_bytes());
        assert_eq!(response[28..32], 1001u32.to_be_bytes());
        assert_eq!(response[33], 0x14);
    }

    #[test]
    fn test_build_ipv4_tcp_reset_for_ack() {
        let packet = valid_ipv4_tcp_packet(0x10, 5000, 9000);

        let response = build_ipv4_tcp_reset(&packet).unwrap().unwrap();

        assert_eq!(response[24..28], 9000u32.to_be_bytes());
        assert_eq!(response[28..32], 0u32.to_be_bytes());
        assert_eq!(response[33], 0x04);
    }

    #[test]
    fn test_reset_reverses_addresses_and_ports() {
        let packet = valid_ipv4_tcp_packet(0x02, 1000, 0);

        let response = build_ipv4_tcp_reset(&packet).unwrap().unwrap();

        assert_eq!(&response[12..16], &[198, 51, 100, 20]);
        assert_eq!(&response[16..20], &[192, 0, 2, 10]);

        assert_eq!(&response[20..22], &443u16.to_be_bytes());
        assert_eq!(&response[22..24], &12345u16.to_be_bytes());
    }

    #[test]
    fn test_generated_ipv4_checksum_is_valid() {
        let packet = valid_ipv4_tcp_packet(0x02, 1000, 0);

        let response = build_ipv4_tcp_reset(&packet).unwrap().unwrap();

        assert_eq!(internet_checksum(&response[..20]), 0);

        let source = Ipv4Addr::new(198, 51, 100, 20);
        let destination = Ipv4Addr::new(192, 0, 2, 10);

        assert_eq!(
            calculate_tcp_checksum_ipv4(source, destination, &response[20..]),
            0
        );
    }

    #[test]
    fn test_no_reset_response_to_existing_rst() {
        let packet = valid_ipv4_tcp_packet(0x04, 1000, 0);

        assert_eq!(build_ipv4_tcp_reset(&packet), Ok(None));
    }

    #[test]
    fn test_invalid_tcp_checksum_is_rejected() {
        let mut packet = valid_ipv4_tcp_packet(0x02, 1000, 0);

        packet[36] ^= 0xFF;

        assert_eq!(
            build_ipv4_tcp_reset(&packet),
            Err(TcpResetError::InvalidTcpChecksum)
        );
    }
    #[test]
    fn test_invalid_rst_checksum_is_rejected() {
        let mut packet = valid_ipv4_tcp_packet(0x04, 1000, 0);

        // Corrupt the incoming TCP checksum.
        packet[36] ^= 0xFF;

        assert_eq!(
            build_ipv4_tcp_reset(&packet),
            Err(TcpResetError::InvalidTcpChecksum)
        );
    }
    #[test]
    fn test_unspecified_source_address_is_rejected() {
        let mut packet = valid_ipv4_tcp_packet(0x02, 1000, 0);

        packet[12..16].copy_from_slice(&[0, 0, 0, 0]);
        refresh_packet_checksums(&mut packet);

        assert_eq!(
            build_ipv4_tcp_reset(&packet),
            Err(TcpResetError::InvalidIpAddress)
        );
    }

    #[test]
    fn test_loopback_source_address_is_rejected() {
        let mut packet = valid_ipv4_tcp_packet(0x02, 1000, 0);

        packet[12..16].copy_from_slice(&[127, 0, 0, 1]);
        refresh_packet_checksums(&mut packet);

        assert_eq!(
            build_ipv4_tcp_reset(&packet),
            Err(TcpResetError::InvalidIpAddress)
        );
    }

    #[test]
    fn test_multicast_destination_address_is_rejected() {
        let mut packet = valid_ipv4_tcp_packet(0x02, 1000, 0);

        packet[16..20].copy_from_slice(&[224, 0, 0, 1]);
        refresh_packet_checksums(&mut packet);

        assert_eq!(
            build_ipv4_tcp_reset(&packet),
            Err(TcpResetError::InvalidIpAddress)
        );
    }

    #[test]
    fn test_broadcast_destination_address_is_rejected() {
        let mut packet = valid_ipv4_tcp_packet(0x02, 1000, 0);

        packet[16..20].copy_from_slice(&[255, 255, 255, 255]);
        refresh_packet_checksums(&mut packet);

        assert_eq!(
            build_ipv4_tcp_reset(&packet),
            Err(TcpResetError::InvalidIpAddress)
        );
    }
    #[test]
    fn test_nonzero_tcp_reserved_bits_are_rejected() {
        let mut packet = valid_ipv4_tcp_packet(0x02, 1000, 0);
        packet[32] |= 0x02;
        refresh_packet_checksums(&mut packet);

        assert_eq!(
            build_ipv4_tcp_reset(&packet),
            Err(TcpResetError::InvalidTcpFlags)
        );
    }

    #[test]
    fn test_syn_fin_flags_are_rejected() {
        let mut packet = valid_ipv4_tcp_packet(0x03, 1000, 0);
        refresh_packet_checksums(&mut packet);

        assert_eq!(
            build_ipv4_tcp_reset(&packet),
            Err(TcpResetError::InvalidTcpFlags)
        );
    }

    #[test]
    fn test_syn_rst_flags_are_rejected() {
        let mut packet = valid_ipv4_tcp_packet(0x06, 1000, 0);
        refresh_packet_checksums(&mut packet);

        assert_eq!(
            build_ipv4_tcp_reset(&packet),
            Err(TcpResetError::InvalidTcpFlags)
        );
    }

    #[test]
    fn test_fin_rst_flags_are_rejected() {
        let mut packet = valid_ipv4_tcp_packet(0x05, 1000, 0);
        refresh_packet_checksums(&mut packet);

        assert_eq!(
            build_ipv4_tcp_reset(&packet),
            Err(TcpResetError::InvalidTcpFlags)
        );
    }
}
