use crate::packet::{PacketMetadata, Protocol, TcpFlags};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
/// Errors returned when parsing an IPv4 packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketParseError {
    PacketTooShort,
    InvalidVersion,
    InvalidHeaderLength,
    InvalidTotalLength,
    InvalidIpv4Flags,
    InvalidIpv4Options,
    InvalidIpv4Checksum,
    InvalidIcmpChecksum,
    InvalidTcpChecksum,
    InvalidUdpChecksum,
    TruncatedPacket,
    UnsupportedProtocol(u8),
    InvalidTcpHeaderLength,
    TruncatedTcpHeader,
    InvalidTcpFlags,
    InvalidTcpOptions,
    InvalidUdpLength,
    TruncatedUdpHeader,
    TruncatedUdpPacket,
    FragmentedPacket,
    InvalidIpv6PayloadLength,
    TruncatedIpv6Header,
    TruncatedIpv6Payload,
    UnsupportedIpv6ExtensionHeader(u8),
    InvalidIpv6ExtensionHeader,
    InvalidNeighborDiscovery,
}

/// Parsed IPv4 packet information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIpv4Packet {
    pub source_ip: Ipv4Addr,
    pub destination_ip: Ipv4Addr,
    pub protocol_number: u8,
    pub header_length: usize,
    pub total_length: usize,
    pub identification: u16,
    pub fragment_offset: u16,
    pub more_fragments: bool,
}
/// Parsed IPv6 base header information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIpv6Packet {
    pub source_ip: Ipv6Addr,
    pub destination_ip: Ipv6Addr,
    pub payload_length: usize,
    pub next_header: u8,
    pub hop_limit: u8,
}
/// Parsed IPv6 packet information after extension-header traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIpv6Payload {
    pub source_ip: Ipv6Addr,
    pub destination_ip: Ipv6Addr,
    pub payload_length: usize,
    pub upper_layer_protocol: u8,
    pub transport_offset: usize,
    pub hop_limit: u8,
}
/// Parsed TCP header information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTcpPacket {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence_number: u32,
    pub acknowledgment_number: u32,
    pub header_length: usize,
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub psh: bool,
    pub urg: bool,
    pub window_size: u16,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    pub sack_blocks: Vec<(u32, u32)>,
}
/// Parsed UDP header information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUdpPacket {
    pub source_port: u16,
    pub destination_port: u16,
    pub length: usize,
    pub checksum: u16,
}
/// Parsed ICMP header information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIcmpPacket {
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub checksum: u16,
}
/// Calculate the IPv4 header checksum, treating the checksum field as zero.
fn calculate_ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for (index, chunk) in header.as_chunks::<2>().0.iter().enumerate() {
        // Skip bytes 10–11, which contain the checksum field.
        if index == 5 {
            continue;
        }

        let word = u16::from_be_bytes([chunk[0], chunk[1]]);
        sum += u32::from(word);
    }

    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    !(sum as u16)
}
/// Calculate the Internet checksum over a complete message.
fn calculate_internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;

    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from(chunk[0]) << 8
        };

        sum += u32::from(word);
    }

    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    !(sum as u16)
}
/// Validate an ICMPv6 checksum using the IPv6 pseudo-header.
fn validate_icmpv6_checksum(source: Ipv6Addr, destination: Ipv6Addr, message: &[u8]) -> bool {
    let mut pseudo_header = Vec::with_capacity(40 + message.len());

    pseudo_header.extend_from_slice(&source.octets());
    pseudo_header.extend_from_slice(&destination.octets());
    pseudo_header.extend_from_slice(&(message.len() as u32).to_be_bytes());
    pseudo_header.extend_from_slice(&[0, 0, 0, 58]);
    pseudo_header.extend_from_slice(message);

    calculate_internet_checksum(&pseudo_header) == 0
}
/// Validate a TCP checksum using the IPv4 pseudo-header.
fn validate_tcp_ipv4_checksum(source: Ipv4Addr, destination: Ipv4Addr, segment: &[u8]) -> bool {
    let mut pseudo_header = Vec::with_capacity(12 + segment.len());

    pseudo_header.extend_from_slice(&source.octets());
    pseudo_header.extend_from_slice(&destination.octets());
    pseudo_header.extend_from_slice(&[0, 6]);
    pseudo_header.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo_header.extend_from_slice(segment);

    calculate_internet_checksum(&pseudo_header) == 0
}

/// Validate a TCP checksum using the IPv6 pseudo-header.
fn validate_tcp_ipv6_checksum(source: Ipv6Addr, destination: Ipv6Addr, segment: &[u8]) -> bool {
    let mut pseudo_header = Vec::with_capacity(40 + segment.len());

    pseudo_header.extend_from_slice(&source.octets());
    pseudo_header.extend_from_slice(&destination.octets());
    pseudo_header.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    pseudo_header.extend_from_slice(&[0, 0, 0, 6]);
    pseudo_header.extend_from_slice(segment);

    calculate_internet_checksum(&pseudo_header) == 0
}

/// Validate a nonzero UDP checksum using the IPv4 pseudo-header.
fn validate_udp_ipv4_checksum(source: Ipv4Addr, destination: Ipv4Addr, datagram: &[u8]) -> bool {
    let mut pseudo_header = Vec::with_capacity(12 + datagram.len());

    pseudo_header.extend_from_slice(&source.octets());
    pseudo_header.extend_from_slice(&destination.octets());
    pseudo_header.extend_from_slice(&[0, 17]);
    pseudo_header.extend_from_slice(&(datagram.len() as u16).to_be_bytes());
    pseudo_header.extend_from_slice(datagram);

    calculate_internet_checksum(&pseudo_header) == 0
}

/// Validate a UDP checksum using the IPv6 pseudo-header.
fn validate_udp_ipv6_checksum(source: Ipv6Addr, destination: Ipv6Addr, datagram: &[u8]) -> bool {
    let mut pseudo_header = Vec::with_capacity(40 + datagram.len());

    pseudo_header.extend_from_slice(&source.octets());
    pseudo_header.extend_from_slice(&destination.octets());
    pseudo_header.extend_from_slice(&(datagram.len() as u32).to_be_bytes());
    pseudo_header.extend_from_slice(&[0, 0, 0, 17]);
    pseudo_header.extend_from_slice(datagram);

    calculate_internet_checksum(&pseudo_header) == 0
}
/// Validate the structure of IPv4 options without interpreting option semantics.
fn validate_ipv4_options(options: &[u8]) -> Result<(), PacketParseError> {
    let mut offset = 0;

    while offset < options.len() {
        match options[offset] {
            // End of Option List: remaining padding bytes must be zero.
            0 => {
                if options[offset + 1..].iter().any(|byte| *byte != 0) {
                    return Err(PacketParseError::InvalidIpv4Options);
                }
                return Ok(());
            }

            // No Operation: one-byte option.
            1 => offset += 1,

            // All other option types have a length byte.
            _ => {
                if offset + 1 >= options.len() {
                    return Err(PacketParseError::InvalidIpv4Options);
                }

                let option_length = options[offset + 1] as usize;

                if option_length < 2 || option_length > options.len() - offset {
                    return Err(PacketParseError::InvalidIpv4Options);
                }

                offset += option_length;
            }
        }
    }

    Ok(())
}

/// Parse an IPv4 packet from raw bytes.
pub fn parse_ipv4_packet(data: &[u8]) -> Result<ParsedIpv4Packet, PacketParseError> {
    if data.len() < 20 {
        return Err(PacketParseError::PacketTooShort);
    }

    let version = data[0] >> 4;

    if version != 4 {
        return Err(PacketParseError::InvalidVersion);
    }

    let header_length = ((data[0] & 0x0F) as usize) * 4;

    if header_length < 20 {
        return Err(PacketParseError::InvalidHeaderLength);
    }

    if header_length > data.len() {
        return Err(PacketParseError::TruncatedPacket);
    }
    let total_length = u16::from_be_bytes([data[2], data[3]]) as usize;
    if total_length < header_length {
        return Err(PacketParseError::InvalidTotalLength);
    }
    if data.len() < total_length {
        return Err(PacketParseError::TruncatedPacket);
    }

    let header = &data[..header_length];

    if header_length > 20 {
        validate_ipv4_options(&header[20..])?;
    }

    let received_checksum = u16::from_be_bytes([data[10], data[11]]);

    if calculate_ipv4_checksum(header) != received_checksum {
        return Err(PacketParseError::InvalidIpv4Checksum);
    }

    let source_ip = Ipv4Addr::new(data[12], data[13], data[14], data[15]);

    let destination_ip = Ipv4Addr::new(data[16], data[17], data[18], data[19]);

    let protocol_number = data[9];

    let identification = u16::from_be_bytes([data[4], data[5]]);

    let flags_and_fragment_offset = u16::from_be_bytes([data[6], data[7]]);

    if flags_and_fragment_offset & 0x8000 != 0 {
        return Err(PacketParseError::InvalidIpv4Flags);
    }

    let dont_fragment = flags_and_fragment_offset & 0x4000 != 0;
    let more_fragments = flags_and_fragment_offset & 0x2000 != 0;
    let fragment_offset = flags_and_fragment_offset & 0x1FFF;

    // DF cannot be combined with MF or a nonzero fragment offset.
    if dont_fragment && (more_fragments || fragment_offset != 0) {
        return Err(PacketParseError::InvalidIpv4Flags);
    }

    // Validate payload boundaries for fragmented IPv4 datagrams.
    let fragment_payload_length = total_length - header_length;
    if more_fragments || fragment_offset != 0 {
        let fragment_start = usize::from(fragment_offset) * 8;
        let fragment_end = fragment_start
            .checked_add(fragment_payload_length)
            .ok_or(PacketParseError::InvalidIpv4Flags)?;

        if fragment_payload_length == 0 || fragment_end > 65_515 {
            return Err(PacketParseError::InvalidIpv4Flags);
        }
    }

    // Every non-final fragment must carry payload in 8-byte units.
    if more_fragments && !fragment_payload_length.is_multiple_of(8) {
        return Err(PacketParseError::InvalidIpv4Flags);
    }

    Ok(ParsedIpv4Packet {
        source_ip,
        destination_ip,
        protocol_number,
        header_length,
        total_length,
        identification,
        fragment_offset,
        more_fragments,
    })
}
/// Parse the fixed IPv6 base header from raw bytes.
pub fn parse_ipv6_packet(data: &[u8]) -> Result<ParsedIpv6Packet, PacketParseError> {
    const IPV6_HEADER_LENGTH: usize = 40;

    if data.len() < IPV6_HEADER_LENGTH {
        return Err(PacketParseError::TruncatedIpv6Header);
    }

    let version = data[0] >> 4;

    if version != 6 {
        return Err(PacketParseError::InvalidVersion);
    }

    let payload_length = u16::from_be_bytes([data[4], data[5]]) as usize;
    let total_length = IPV6_HEADER_LENGTH + payload_length;

    if data.len() < total_length {
        return Err(PacketParseError::TruncatedIpv6Payload);
    }

    let source_ip = Ipv6Addr::from(
        <[u8; 16]>::try_from(&data[8..24]).map_err(|_| PacketParseError::TruncatedIpv6Header)?,
    );

    let destination_ip = Ipv6Addr::from(
        <[u8; 16]>::try_from(&data[24..40]).map_err(|_| PacketParseError::TruncatedIpv6Header)?,
    );

    Ok(ParsedIpv6Packet {
        source_ip,
        destination_ip,
        payload_length,
        next_header: data[6],
        hop_limit: data[7],
    })
}
/// Validate IPv6 Hop-by-Hop and Destination Options TLVs.
pub(crate) fn validate_ipv6_options(options: &[u8]) -> Result<(), PacketParseError> {
    let mut offset = 0;

    while offset < options.len() {
        let option_type = options[offset];

        // Pad1 is a single-byte option.
        if option_type == 0 {
            offset += 1;
            continue;
        }

        // All other options contain a length byte.
        if offset + 1 >= options.len() {
            return Err(PacketParseError::InvalidIpv6ExtensionHeader);
        }

        let option_length = options[offset + 1] as usize;
        let option_end = offset
            .checked_add(2)
            .and_then(|value| value.checked_add(option_length))
            .ok_or(PacketParseError::InvalidIpv6ExtensionHeader)?;

        if option_end > options.len() {
            return Err(PacketParseError::InvalidIpv6ExtensionHeader);
        }

        // Reject options whose action bits require discarding the packet.
        if option_type & 0xC0 != 0 {
            return Err(PacketParseError::InvalidIpv6ExtensionHeader);
        }

        offset = option_end;
    }

    Ok(())
}

/// Parse IPv6 extension headers and locate the upper-layer payload.
pub fn parse_ipv6_payload(data: &[u8]) -> Result<ParsedIpv6Payload, PacketParseError> {
    const IPV6_HEADER_LENGTH: usize = 40;
    const MAX_EXTENSION_HEADERS: usize = 8;

    let ipv6 = parse_ipv6_packet(data)?;

    let packet_end = IPV6_HEADER_LENGTH + ipv6.payload_length;
    let mut next_header = ipv6.next_header;
    let mut offset = IPV6_HEADER_LENGTH;
    let mut extension_count = 0;
    let mut seen_routing = false;
    let mut seen_authentication = false;
    let mut seen_pre_routing_destination = false;
    let mut seen_final_destination = false;

    loop {
        match next_header {
            // Hop-by-Hop Options, Routing, Destination Options
            0 | 43 | 60 => {
                if next_header == 0 && offset != IPV6_HEADER_LENGTH {
                    return Err(PacketParseError::InvalidIpv6ExtensionHeader);
                }

                if next_header == 43 {
                    if seen_routing || seen_authentication || seen_final_destination {
                        return Err(PacketParseError::InvalidIpv6ExtensionHeader);
                    }
                    seen_routing = true;
                }

                if next_header == 60 {
                    if seen_final_destination {
                        return Err(PacketParseError::InvalidIpv6ExtensionHeader);
                    }

                    if seen_routing || seen_authentication {
                        seen_final_destination = true;
                    } else {
                        if seen_pre_routing_destination {
                            return Err(PacketParseError::InvalidIpv6ExtensionHeader);
                        }
                        seen_pre_routing_destination = true;
                    }
                }

                if extension_count >= MAX_EXTENSION_HEADERS {
                    return Err(PacketParseError::InvalidIpv6ExtensionHeader);
                }

                let minimum_header_end = offset
                    .checked_add(2)
                    .ok_or(PacketParseError::InvalidIpv6ExtensionHeader)?;

                if minimum_header_end > packet_end {
                    return Err(PacketParseError::InvalidIpv6ExtensionHeader);
                }

                let header_length = (data[offset + 1] as usize + 1) * 8;

                let header_end = offset
                    .checked_add(header_length)
                    .ok_or(PacketParseError::InvalidIpv6ExtensionHeader)?;

                if header_end > packet_end {
                    return Err(PacketParseError::InvalidIpv6ExtensionHeader);
                }

                if next_header == 0 || next_header == 60 {
                    validate_ipv6_options(&data[offset + 2..header_end])?;
                }

                next_header = data[offset];
                offset += header_length;
                extension_count += 1;
            }

            // Fragment header: rejected until fragment handling exists.
            44 => return Err(PacketParseError::FragmentedPacket),

            // Authentication Header (AH)
            51 => {
                if seen_authentication
                    || seen_final_destination
                    || (seen_pre_routing_destination && !seen_routing)
                {
                    return Err(PacketParseError::InvalidIpv6ExtensionHeader);
                }
                seen_authentication = true;

                if extension_count >= MAX_EXTENSION_HEADERS {
                    return Err(PacketParseError::InvalidIpv6ExtensionHeader);
                }

                let minimum_header_end = offset
                    .checked_add(2)
                    .ok_or(PacketParseError::InvalidIpv6ExtensionHeader)?;

                if minimum_header_end > packet_end {
                    return Err(PacketParseError::InvalidIpv6ExtensionHeader);
                }

                let header_length = (data[offset + 1] as usize + 2) * 4;

                let header_end = offset
                    .checked_add(header_length)
                    .ok_or(PacketParseError::InvalidIpv6ExtensionHeader)?;

                if header_length < 12 || header_end > packet_end {
                    return Err(PacketParseError::InvalidIpv6ExtensionHeader);
                }

                // The AH Reserved field must be zero.
                if data[offset + 2] != 0 || data[offset + 3] != 0 {
                    return Err(PacketParseError::InvalidIpv6ExtensionHeader);
                }

                next_header = data[offset];
                offset += header_length;
                extension_count += 1;
            }

            // ESP is encrypted; upper-layer headers cannot be inspected here.
            50 => return Err(PacketParseError::UnsupportedIpv6ExtensionHeader(50)),

            // No Next Header.
            59 => return Err(PacketParseError::UnsupportedProtocol(59)),

            // TCP, UDP, ICMPv6, or another upper-layer protocol.
            protocol => {
                return Ok(ParsedIpv6Payload {
                    source_ip: ipv6.source_ip,
                    destination_ip: ipv6.destination_ip,
                    payload_length: ipv6.payload_length,
                    upper_layer_protocol: protocol,
                    transport_offset: offset,
                    hop_limit: ipv6.hop_limit,
                });
            }
        }
    }
}
/// Parse a TCP header from raw bytes.
pub fn parse_tcp_packet(data: &[u8]) -> Result<ParsedTcpPacket, PacketParseError> {
    if data.len() < 20 {
        return Err(PacketParseError::TruncatedTcpHeader);
    }

    let source_port = u16::from_be_bytes([data[0], data[1]]);
    let destination_port = u16::from_be_bytes([data[2], data[3]]);

    let sequence_number = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);

    let acknowledgment_number = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);

    let header_length = ((data[12] >> 4) as usize) * 4;

    if header_length < 20 {
        return Err(PacketParseError::InvalidTcpHeaderLength);
    }

    if data.len() < header_length {
        return Err(PacketParseError::TruncatedTcpHeader);
    }

    // Reject nonzero reserved TCP header bits.
    if data[12] & 0x0E != 0 {
        return Err(PacketParseError::InvalidTcpFlags);
    }

    let flags = data[13];
    let syn = flags & 0x02 != 0;
    let fin = flags & 0x01 != 0;
    let rst = flags & 0x04 != 0;

    if (syn && fin) || (syn && rst) || (fin && rst) {
        return Err(PacketParseError::InvalidTcpFlags);
    }

    // Parse and validate recognized TCP options.
    let ack = flags & 0x10 != 0;
    let options = &data[20..header_length];
    let mut offset = 0;
    let mut window_scale = None;
    let mut sack_permitted = false;
    let mut sack_blocks = Vec::new();
    let mut seen_sack = false;

    while offset < options.len() {
        let kind = options[offset];

        match kind {
            0 => {
                if options[offset + 1..].iter().any(|byte| *byte != 0) {
                    return Err(PacketParseError::InvalidTcpOptions);
                }
                break;
            }
            1 => offset += 1,
            _ => {
                if offset + 1 >= options.len() {
                    return Err(PacketParseError::InvalidTcpOptions);
                }

                let length = options[offset + 1] as usize;
                if length < 2 || offset + length > options.len() {
                    return Err(PacketParseError::InvalidTcpOptions);
                }

                let option = &options[offset..offset + length];

                match kind {
                    3 => {
                        if length != 3 || !syn || window_scale.is_some() || option[2] > 14 {
                            return Err(PacketParseError::InvalidTcpOptions);
                        }
                        window_scale = Some(option[2]);
                    }
                    4 => {
                        if length != 2 || !syn || sack_permitted {
                            return Err(PacketParseError::InvalidTcpOptions);
                        }
                        sack_permitted = true;
                    }
                    5 => {
                        if syn
                            || !ack
                            || seen_sack
                            || !(10..=34).contains(&length)
                            || !(length - 2).is_multiple_of(8)
                        {
                            return Err(PacketParseError::InvalidTcpOptions);
                        }

                        seen_sack = true;
                        for block in option[2..].as_chunks::<8>().0 {
                            let left = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
                            let right =
                                u32::from_be_bytes([block[4], block[5], block[6], block[7]]);
                            let distance = right.wrapping_sub(left);

                            if distance == 0 || distance >= 0x8000_0000 {
                                return Err(PacketParseError::InvalidTcpOptions);
                            }
                            sack_blocks.push((left, right));
                        }
                    }
                    _ => {}
                }

                offset += length;
            }
        }
    }

    let window_size = u16::from_be_bytes([data[14], data[15]]);

    Ok(ParsedTcpPacket {
        source_port,
        destination_port,
        sequence_number,
        acknowledgment_number,
        header_length,
        syn,
        ack: flags & 0x10 != 0,
        fin,
        rst,
        psh: flags & 0x08 != 0,
        urg: flags & 0x20 != 0,
        window_size,
        window_scale,
        sack_permitted,
        sack_blocks,
    })
}
/// Parse a UDP header from raw bytes.
pub fn parse_udp_packet(data: &[u8]) -> Result<ParsedUdpPacket, PacketParseError> {
    if data.len() < 8 {
        return Err(PacketParseError::TruncatedUdpHeader);
    }

    let source_port = u16::from_be_bytes([data[0], data[1]]);
    let destination_port = u16::from_be_bytes([data[2], data[3]]);
    let length = u16::from_be_bytes([data[4], data[5]]) as usize;
    let checksum = u16::from_be_bytes([data[6], data[7]]);

    if length < 8 {
        return Err(PacketParseError::InvalidUdpLength);
    }

    if data.len() < length {
        return Err(PacketParseError::TruncatedUdpPacket);
    }

    Ok(ParsedUdpPacket {
        source_port,
        destination_port,
        length,
        checksum,
    })
}
/// Parse an ICMP header from raw bytes.
pub fn parse_icmp_packet(data: &[u8]) -> Result<ParsedIcmpPacket, PacketParseError> {
    if data.len() < 8 {
        return Err(PacketParseError::PacketTooShort);
    }

    let icmp_type = data[0];
    let icmp_code = data[1];
    let checksum = u16::from_be_bytes([data[2], data[3]]);

    Ok(ParsedIcmpPacket {
        icmp_type,
        icmp_code,
        checksum,
    })
}
/// Parse an IPv4 packet and convert its TCP/UDP headers into firewall metadata.
pub fn parse_ipv4_packet_metadata(data: &[u8]) -> Result<PacketMetadata, PacketParseError> {
    let ipv4 = parse_ipv4_packet(data)?;

    // Reject fragmented packets until IPv4 reassembly is implemented.
    if ipv4.more_fragments || ipv4.fragment_offset != 0 {
        return Err(PacketParseError::FragmentedPacket);
    }

    let transport_data = &data[ipv4.header_length..ipv4.total_length];

    let source_ip = IpAddr::V4(ipv4.source_ip);
    let destination_ip = IpAddr::V4(ipv4.destination_ip);

    match ipv4.protocol_number {
        6 => {
            let tcp = parse_tcp_packet(transport_data)?;

            if !validate_tcp_ipv4_checksum(ipv4.source_ip, ipv4.destination_ip, transport_data) {
                return Err(PacketParseError::InvalidTcpChecksum);
            }

            Ok(PacketMetadata::new(
                source_ip,
                destination_ip,
                Protocol::Tcp,
                Some(tcp.source_port),
                Some(tcp.destination_port),
            )
            .with_tcp_flags(TcpFlags {
                syn: tcp.syn,
                ack: tcp.ack,
                fin: tcp.fin,
                rst: tcp.rst,
            })
            .with_tcp_sequence_numbers(tcp.sequence_number, tcp.acknowledgment_number)
            .with_tcp_payload_length((transport_data.len() - tcp.header_length) as u32)
            .with_tcp_window_size(tcp.window_size)
            .with_tcp_options(tcp.window_scale, tcp.sack_permitted, tcp.sack_blocks))
        }
        17 => {
            let udp = parse_udp_packet(transport_data)?;
            if udp.length != transport_data.len() {
                return Err(PacketParseError::InvalidUdpLength);
            }

            if udp.checksum != 0
                && !validate_udp_ipv4_checksum(ipv4.source_ip, ipv4.destination_ip, transport_data)
            {
                return Err(PacketParseError::InvalidUdpChecksum);
            }

            Ok(PacketMetadata::new(
                source_ip,
                destination_ip,
                Protocol::Udp,
                Some(udp.source_port),
                Some(udp.destination_port),
            ))
        }
        1 => {
            let icmp = parse_icmp_packet(transport_data)?;
            if calculate_internet_checksum(transport_data) != 0 {
                return Err(PacketParseError::InvalidIcmpChecksum);
            }
            Ok(
                PacketMetadata::new(source_ip, destination_ip, Protocol::Icmp, None, None)
                    .with_icmp_details(icmp.icmp_type, icmp.icmp_code),
            )
        }

        protocol => Err(PacketParseError::UnsupportedProtocol(protocol)),
    }
}
/// Parse an IPv6 packet and convert its TCP/UDP headers into firewall metadata.
fn validate_dnssl_option(option: &[u8]) -> Result<(), PacketParseError> {
    if option.len() < 16 || usize::from(option[1]) * 8 != option.len() {
        return Err(PacketParseError::InvalidNeighborDiscovery);
    }

    let names = &option[8..];
    let mut offset = 0;
    let mut found_name = false;

    while offset < names.len() {
        let mut domain_length = 0;

        loop {
            if offset >= names.len() {
                return Err(PacketParseError::InvalidNeighborDiscovery);
            }

            let label_length = usize::from(names[offset]);
            offset += 1;

            if label_length == 0 {
                if domain_length == 0 {
                    return Err(PacketParseError::InvalidNeighborDiscovery);
                }

                found_name = true;
                break;
            }

            if label_length > 63
                || domain_length + 1 + label_length + 1 > 255
                || offset + label_length > names.len()
            {
                return Err(PacketParseError::InvalidNeighborDiscovery);
            }

            domain_length += 1 + label_length;
            offset += label_length;
        }

        if offset == names.len() {
            return Ok(());
        }

        let remaining = &names[offset..];

        if remaining.len() <= 7 && remaining.iter().all(|byte| *byte == 0) {
            return Ok(());
        }
    }

    if found_name {
        Ok(())
    } else {
        Err(PacketParseError::InvalidNeighborDiscovery)
    }
}

fn validate_neighbor_discovery_option_framing(
    message: &[u8],
    start: usize,
) -> Result<(), PacketParseError> {
    let mut offset = start;

    while offset < message.len() {
        let remaining = message.len() - offset;

        if remaining < 2 {
            return Err(PacketParseError::InvalidNeighborDiscovery);
        }

        let option_length = usize::from(message[offset + 1]) * 8;

        if option_length == 0 || option_length > remaining {
            return Err(PacketParseError::InvalidNeighborDiscovery);
        }

        offset += option_length;
    }

    Ok(())
}

pub fn parse_ipv6_packet_metadata(data: &[u8]) -> Result<PacketMetadata, PacketParseError> {
    let ipv6 = parse_ipv6_payload(data)?;

    const IPV6_HEADER_LENGTH: usize = 40;

    let packet_end = IPV6_HEADER_LENGTH + ipv6.payload_length;
    let transport_data = &data[ipv6.transport_offset..packet_end];

    let source_ip = IpAddr::V6(ipv6.source_ip);
    let destination_ip = IpAddr::V6(ipv6.destination_ip);

    match ipv6.upper_layer_protocol {
        6 => {
            let tcp = parse_tcp_packet(transport_data)?;

            if !validate_tcp_ipv6_checksum(ipv6.source_ip, ipv6.destination_ip, transport_data) {
                return Err(PacketParseError::InvalidTcpChecksum);
            }

            Ok(PacketMetadata::new(
                source_ip,
                destination_ip,
                Protocol::Tcp,
                Some(tcp.source_port),
                Some(tcp.destination_port),
            )
            .with_tcp_flags(TcpFlags {
                syn: tcp.syn,
                ack: tcp.ack,
                fin: tcp.fin,
                rst: tcp.rst,
            })
            .with_tcp_sequence_numbers(tcp.sequence_number, tcp.acknowledgment_number)
            .with_tcp_payload_length((transport_data.len() - tcp.header_length) as u32)
            .with_tcp_window_size(tcp.window_size)
            .with_tcp_options(tcp.window_scale, tcp.sack_permitted, tcp.sack_blocks))
        }
        17 => {
            let udp = parse_udp_packet(transport_data)?;

            if udp.length != transport_data.len() {
                return Err(PacketParseError::InvalidUdpLength);
            }

            if udp.checksum == 0
                || !validate_udp_ipv6_checksum(ipv6.source_ip, ipv6.destination_ip, transport_data)
            {
                return Err(PacketParseError::InvalidUdpChecksum);
            }

            Ok(PacketMetadata::new(
                source_ip,
                destination_ip,
                Protocol::Udp,
                Some(udp.source_port),
                Some(udp.destination_port),
            ))
        }
        58 => {
            let icmp = parse_icmp_packet(transport_data)?;
            if !validate_icmpv6_checksum(ipv6.source_ip, ipv6.destination_ip, transport_data) {
                return Err(PacketParseError::InvalidIcmpChecksum);
            }

            if matches!(icmp.icmp_type, 133..=137) {
                let minimum_length = match icmp.icmp_type {
                    133 => 8,
                    134 => 16,
                    135 | 136 => 24,
                    137 => 40,
                    _ => unreachable!(),
                };

                if ipv6.hop_limit != 255
                    || icmp.icmp_code != 0
                    || transport_data.len() < minimum_length
                {
                    return Err(PacketParseError::InvalidNeighborDiscovery);
                }

                validate_neighbor_discovery_option_framing(transport_data, minimum_length)?;
            }

            if matches!(icmp.icmp_type, 135 | 136) {
                if ipv6.hop_limit != 255 || icmp.icmp_code != 0 || transport_data.len() < 24 {
                    return Err(PacketParseError::InvalidNeighborDiscovery);
                }

                let invalid_reserved_bits = match icmp.icmp_type {
                    135 => transport_data[4..8].iter().any(|byte| *byte != 0),
                    136 => {
                        transport_data[4] & 0x1F != 0
                            || transport_data[5..8].iter().any(|byte| *byte != 0)
                    }
                    _ => false,
                };

                if invalid_reserved_bits {
                    return Err(PacketParseError::InvalidNeighborDiscovery);
                }

                let target = Ipv6Addr::from(
                    <[u8; 16]>::try_from(&transport_data[8..24])
                        .map_err(|_| PacketParseError::InvalidNeighborDiscovery)?,
                );

                if target.is_multicast() {
                    return Err(PacketParseError::InvalidNeighborDiscovery);
                }

                let source = ipv6.source_ip;
                let destination = ipv6.destination_ip;

                if destination.is_unspecified() {
                    return Err(PacketParseError::InvalidNeighborDiscovery);
                }

                match icmp.icmp_type {
                    135 => {
                        if source.is_multicast() {
                            return Err(PacketParseError::InvalidNeighborDiscovery);
                        }

                        let mut solicited_node_bytes = [0_u8; 16];
                        solicited_node_bytes[0] = 0xFF;
                        solicited_node_bytes[1] = 0x02;
                        solicited_node_bytes[11] = 0x01;
                        solicited_node_bytes[12] = 0xFF;
                        solicited_node_bytes[13..16].copy_from_slice(&target.octets()[13..16]);

                        let solicited_node = Ipv6Addr::from(solicited_node_bytes);

                        if source.is_unspecified() {
                            if destination != solicited_node {
                                return Err(PacketParseError::InvalidNeighborDiscovery);
                            }
                        } else if destination != target && destination != solicited_node {
                            return Err(PacketParseError::InvalidNeighborDiscovery);
                        }
                    }
                    136 if source.is_unspecified()
                        || source.is_multicast()
                        || (transport_data[4] & 0x40 != 0 && destination.is_multicast()) =>
                    {
                        return Err(PacketParseError::InvalidNeighborDiscovery);
                    }
                    136 => {}
                    _ => {}
                }
            }

            if matches!(icmp.icmp_type, 133..=137) {
                let minimum_length = match icmp.icmp_type {
                    133 => 8,
                    134 => 16,
                    135 | 136 => 24,
                    137 => 40,
                    _ => unreachable!(),
                };

                let mut option_offset = minimum_length;
                let mut seen_link_layer_option = false;
                let mut has_source_link_layer_option = false;

                while option_offset < transport_data.len() {
                    let option_type = transport_data[option_offset];
                    let option_length = usize::from(transport_data[option_offset + 1]) * 8;

                    let applicable_link_layer_option = matches!(
                        (icmp.icmp_type, option_type),
                        (133..=135, 1) | (136..=137, 2)
                    );

                    if applicable_link_layer_option {
                        if option_length != 8 || seen_link_layer_option {
                            return Err(PacketParseError::InvalidNeighborDiscovery);
                        }

                        seen_link_layer_option = true;
                        has_source_link_layer_option = option_type == 1;
                    }

                    match option_type {
                        3 if icmp.icmp_type == 134 => {
                            if option_length != 32 || transport_data[option_offset + 2] > 128 {
                                return Err(PacketParseError::InvalidNeighborDiscovery);
                            }

                            let valid_lifetime = u32::from_be_bytes(
                                transport_data[option_offset + 4..option_offset + 8]
                                    .try_into()
                                    .map_err(|_| PacketParseError::InvalidNeighborDiscovery)?,
                            );
                            let preferred_lifetime = u32::from_be_bytes(
                                transport_data[option_offset + 8..option_offset + 12]
                                    .try_into()
                                    .map_err(|_| PacketParseError::InvalidNeighborDiscovery)?,
                            );

                            if preferred_lifetime > valid_lifetime {
                                return Err(PacketParseError::InvalidNeighborDiscovery);
                            }
                        }
                        5 if icmp.icmp_type == 134 && option_length != 8 => {
                            return Err(PacketParseError::InvalidNeighborDiscovery);
                        }
                        24 if icmp.icmp_type == 134 => {
                            let prefix_length = transport_data[option_offset + 2];

                            let expected_length = match prefix_length {
                                0 => 8,
                                1..=64 => 16,
                                65..=128 => 24,
                                _ => {
                                    return Err(PacketParseError::InvalidNeighborDiscovery);
                                }
                            };

                            if option_length != expected_length {
                                return Err(PacketParseError::InvalidNeighborDiscovery);
                            }
                        }
                        25 if icmp.icmp_type == 134 => {
                            if option_length < 24 || option_length % 16 != 8 {
                                return Err(PacketParseError::InvalidNeighborDiscovery);
                            }

                            let addresses_start = option_offset + 8;
                            let addresses_end = option_offset + option_length;

                            for address_bytes in transport_data[addresses_start..addresses_end]
                                .as_chunks::<16>()
                                .0
                            {
                                let address = Ipv6Addr::from(*address_bytes);

                                if address.is_unspecified() || address.is_multicast() {
                                    return Err(PacketParseError::InvalidNeighborDiscovery);
                                }
                            }
                        }
                        31 if icmp.icmp_type == 134 => {
                            let option_end = option_offset + option_length;
                            validate_dnssl_option(&transport_data[option_offset..option_end])?;
                        }
                        13 if option_length != 16 => {
                            return Err(PacketParseError::InvalidNeighborDiscovery);
                        }
                        14 if option_length < 8 => {
                            return Err(PacketParseError::InvalidNeighborDiscovery);
                        }
                        _ => {}
                    }

                    option_offset += option_length;
                }

                if icmp.icmp_type == 135
                    && ipv6.source_ip.is_unspecified()
                    && has_source_link_layer_option
                {
                    return Err(PacketParseError::InvalidNeighborDiscovery);
                }

                let source = ipv6.source_ip;
                let destination = ipv6.destination_ip;

                match icmp.icmp_type {
                    133 => {
                        if transport_data[4..8].iter().any(|byte| *byte != 0)
                            || (!source.is_unspecified() && !source.is_unicast_link_local())
                            || destination.is_unspecified()
                            || destination.is_multicast()
                                && destination != "ff02::2".parse::<Ipv6Addr>().unwrap()
                            || source.is_unspecified()
                                && destination != "ff02::2".parse::<Ipv6Addr>().unwrap()
                        {
                            return Err(PacketParseError::InvalidNeighborDiscovery);
                        }
                    }
                    134 => {
                        if !source.is_unicast_link_local() || destination.is_unspecified() {
                            return Err(PacketParseError::InvalidNeighborDiscovery);
                        }
                    }
                    137 => {
                        let target = Ipv6Addr::from(
                            <[u8; 16]>::try_from(&transport_data[8..24])
                                .map_err(|_| PacketParseError::InvalidNeighborDiscovery)?,
                        );
                        let redirect_destination = Ipv6Addr::from(
                            <[u8; 16]>::try_from(&transport_data[24..40])
                                .map_err(|_| PacketParseError::InvalidNeighborDiscovery)?,
                        );

                        if transport_data[4..8].iter().any(|byte| *byte != 0)
                            || !source.is_unicast_link_local()
                            || target.is_multicast()
                            || redirect_destination.is_multicast()
                            || redirect_destination.is_unspecified()
                            || (!target.is_unicast_link_local() && target != redirect_destination)
                        {
                            return Err(PacketParseError::InvalidNeighborDiscovery);
                        }
                    }
                    _ => {}
                }
            }

            Ok(
                PacketMetadata::new(source_ip, destination_ip, Protocol::Icmpv6, None, None)
                    .with_icmp_details(icmp.icmp_type, icmp.icmp_code),
            )
        }
        protocol => Err(PacketParseError::UnsupportedProtocol(protocol)),
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn set_ipv4_checksum(packet: &mut [u8]) {
        packet[10] = 0;
        packet[11] = 0;

        let header_length = ((packet[0] & 0x0F) as usize) * 4;
        let checksum = calculate_ipv4_checksum(&packet[..header_length]);

        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    }

    fn valid_ipv4_packet() -> Vec<u8> {
        let mut packet = vec![
            0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 64, 6, 0x00, 0x00, 192, 168, 1, 10,
            192, 168, 1, 20,
        ];

        set_ipv4_checksum(&mut packet);
        packet
    }
    fn valid_ipv4_icmp_packet() -> Vec<u8> {
        let mut packet = valid_ipv4_packet();

        packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
        packet[9] = 1; // ICMP

        // ICMP Echo Request: type 8, code 0.
        packet.extend_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);

        let checksum = calculate_internet_checksum(&packet[20..28]);
        packet[22..24].copy_from_slice(&checksum.to_be_bytes());

        set_ipv4_checksum(&mut packet);
        packet
    }
    fn set_icmpv6_checksum(packet: &mut [u8]) {
        let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
        let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());

        let message_length = packet.len() - 40;
        let mut pseudo_header = Vec::with_capacity(40 + message_length);

        pseudo_header.extend_from_slice(&source.octets());
        pseudo_header.extend_from_slice(&destination.octets());
        pseudo_header.extend_from_slice(&(message_length as u32).to_be_bytes());
        pseudo_header.extend_from_slice(&[0, 0, 0, 58]);

        let mut message = packet[40..].to_vec();
        message[2] = 0;
        message[3] = 0;

        pseudo_header.extend_from_slice(&message);

        let checksum = calculate_internet_checksum(&pseudo_header);
        packet[42..44].copy_from_slice(&checksum.to_be_bytes());
    }
    fn set_udp_ipv4_checksum(packet: &mut [u8]) {
        let ip_header_length = ((packet[0] & 0x0F) as usize) * 4;
        let udp_length =
            u16::from_be_bytes([packet[ip_header_length + 4], packet[ip_header_length + 5]])
                as usize;
        packet[ip_header_length + 6] = 0;
        packet[ip_header_length + 7] = 0;

        let mut pseudo_header = Vec::with_capacity(12 + udp_length);
        pseudo_header.extend_from_slice(&packet[12..16]);
        pseudo_header.extend_from_slice(&packet[16..20]);
        pseudo_header.extend_from_slice(&[0, 17]);
        pseudo_header.extend_from_slice(&(udp_length as u16).to_be_bytes());
        pseudo_header.extend_from_slice(&packet[ip_header_length..ip_header_length + udp_length]);

        let mut checksum = calculate_internet_checksum(&pseudo_header);
        if checksum == 0 {
            checksum = 0xFFFF;
        }

        packet[ip_header_length + 6..ip_header_length + 8].copy_from_slice(&checksum.to_be_bytes());
    }

    fn set_udp_ipv6_checksum(packet: &mut [u8]) {
        let udp_length = packet.len() - 40;
        let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
        let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());

        packet[46] = 0;
        packet[47] = 0;

        let mut pseudo_header = Vec::with_capacity(40 + udp_length);
        pseudo_header.extend_from_slice(&source.octets());
        pseudo_header.extend_from_slice(&destination.octets());
        pseudo_header.extend_from_slice(&(udp_length as u32).to_be_bytes());
        pseudo_header.extend_from_slice(&[0, 0, 0, 17]);
        pseudo_header.extend_from_slice(&packet[40..]);

        let mut checksum = calculate_internet_checksum(&pseudo_header);
        if checksum == 0 {
            checksum = 0xFFFF;
        }

        packet[46..48].copy_from_slice(&checksum.to_be_bytes());
    }

    fn set_tcp_ipv4_checksum(packet: &mut [u8]) {
        let ip_header_length = ((packet[0] & 0x0F) as usize) * 4;
        let tcp_length = packet.len() - ip_header_length;

        packet[ip_header_length + 16] = 0;
        packet[ip_header_length + 17] = 0;

        let mut pseudo_header = Vec::with_capacity(12 + tcp_length);
        pseudo_header.extend_from_slice(&packet[12..16]);
        pseudo_header.extend_from_slice(&packet[16..20]);
        pseudo_header.extend_from_slice(&[0, 6]);
        pseudo_header.extend_from_slice(&(tcp_length as u16).to_be_bytes());
        pseudo_header.extend_from_slice(&packet[ip_header_length..]);

        let mut checksum = calculate_internet_checksum(&pseudo_header);
        if checksum == 0 {
            checksum = 0xFFFF;
        }

        packet[ip_header_length + 16..ip_header_length + 18]
            .copy_from_slice(&checksum.to_be_bytes());
    }

    fn set_tcp_ipv6_checksum(packet: &mut [u8]) {
        let tcp_length = packet.len() - 40;
        let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
        let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());

        packet[56] = 0;
        packet[57] = 0;

        let mut pseudo_header = Vec::with_capacity(40 + tcp_length);
        pseudo_header.extend_from_slice(&source.octets());
        pseudo_header.extend_from_slice(&destination.octets());
        pseudo_header.extend_from_slice(&(tcp_length as u32).to_be_bytes());
        pseudo_header.extend_from_slice(&[0, 0, 0, 6]);
        pseudo_header.extend_from_slice(&packet[40..]);

        let mut checksum = calculate_internet_checksum(&pseudo_header);
        if checksum == 0 {
            checksum = 0xFFFF;
        }

        packet[56..58].copy_from_slice(&checksum.to_be_bytes());
    }

    fn valid_ipv6_icmp_packet() -> Vec<u8> {
        let mut packet = valid_ipv6_packet();

        // IPv6 payload length: 8-byte ICMPv6 header.
        packet[4..6].copy_from_slice(&8_u16.to_be_bytes());

        // Next header: ICMPv6 (58).
        packet[6] = 58;

        // ICMPv6 Echo Request: type 128, code 0.
        packet.extend_from_slice(&[128, 0, 0, 0, 0, 1, 0, 1]);

        set_icmpv6_checksum(&mut packet);
        packet
    }
    fn valid_ipv6_neighbor_discovery_packet(icmp_type: u8) -> Vec<u8> {
        let message = match icmp_type {
            133 => vec![133, 0, 0, 0, 0, 0, 0, 0],
            134 => vec![134, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            135 | 136 => {
                let mut message = vec![icmp_type, 0, 0, 0, 0, 0, 0, 0];
                message.extend_from_slice(&"2001:db8::3".parse::<Ipv6Addr>().unwrap().octets());
                message
            }
            137 => {
                let mut message = vec![137, 0, 0, 0, 0, 0, 0, 0];
                message.extend_from_slice(&"2001:db8::4".parse::<Ipv6Addr>().unwrap().octets());
                message.extend_from_slice(&"2001:db8::4".parse::<Ipv6Addr>().unwrap().octets());
                message
            }
            _ => panic!("unsupported Neighbor Discovery test type: {icmp_type}"),
        };

        let mut packet = valid_ipv6_packet();

        match icmp_type {
            133 => {
                packet[8..24].copy_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
                packet[24..40].copy_from_slice(&"ff02::2".parse::<Ipv6Addr>().unwrap().octets());
            }
            134 => {
                packet[8..24].copy_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
                packet[24..40].copy_from_slice(&"ff02::1".parse::<Ipv6Addr>().unwrap().octets());
            }
            137 => {
                packet[8..24].copy_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
                packet[24..40]
                    .copy_from_slice(&"2001:db8::4".parse::<Ipv6Addr>().unwrap().octets());
            }
            _ => {}
        }

        packet[4..6].copy_from_slice(&(message.len() as u16).to_be_bytes());
        packet[6] = 58;
        packet[7] = 255;
        packet.extend_from_slice(&message);

        if icmp_type == 135 {
            packet[24..40].copy_from_slice(&"2001:db8::3".parse::<Ipv6Addr>().unwrap().octets());
        }

        set_icmpv6_checksum(&mut packet);
        packet
    }

    fn valid_ipv6_packet() -> Vec<u8> {
        vec![
            0x60, 0x00, 0x00, 0x00, // Version, traffic class, flow label
            0x00, 0x00, // Payload length
            6,    // Next header: TCP
            64,   // Hop limit
            0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, // Source
            0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x02, // Destination
        ]
    }
    fn ipv6_packet_with_extension(extension_type: u8, extension_header: &[u8]) -> Vec<u8> {
        let mut packet = valid_ipv6_packet();

        packet[4..6].copy_from_slice(&(extension_header.len() as u16).to_be_bytes());
        packet[6] = extension_type;
        packet.extend_from_slice(extension_header);

        packet
    }
    fn valid_ipv6_tcp_packet() -> Vec<u8> {
        let mut packet = valid_ipv6_packet();

        let tcp_header = [
            0x30, 0x39, // Source port: 12345
            0x01, 0xBB, // Destination port: 443
            0, 0, 0, 1, // Sequence number
            0, 0, 0, 0, // Acknowledgment number
            0x50, 0x02, // Header length: 20 bytes, SYN flag
            0x72, 0x10, // Window size
            0, 0, // Checksum placeholder
            0, 0, // Urgent pointer
        ];

        packet[4..6].copy_from_slice(&(tcp_header.len() as u16).to_be_bytes());
        packet[6] = 6;
        packet.extend_from_slice(&tcp_header);
        set_tcp_ipv6_checksum(&mut packet);

        packet
    }

    fn valid_ipv6_udp_packet() -> Vec<u8> {
        let mut packet = valid_ipv6_packet();

        let udp_header = [
            0x14, 0xE9, // Source port: 5353
            0x00, 0x35, // Destination port: 53
            0x00, 0x08, // UDP length: 8 bytes
            0x12, 0x34, // Checksum placeholder
        ];

        packet[4..6].copy_from_slice(&(udp_header.len() as u16).to_be_bytes());
        packet[6] = 17;
        packet.extend_from_slice(&udp_header);
        set_udp_ipv6_checksum(&mut packet);

        packet
    }
    fn ipv6_packet_with_hop_by_hop_transport(protocol: u8, transport_header: &[u8]) -> Vec<u8> {
        let mut packet = valid_ipv6_packet();

        let extension_header = [protocol, 0, 0, 0, 0, 0, 0, 0];

        let payload_length = extension_header.len() + transport_header.len();

        packet[4..6].copy_from_slice(&(payload_length as u16).to_be_bytes());
        packet[6] = 0;

        packet.extend_from_slice(&extension_header);
        packet.extend_from_slice(transport_header);

        packet
    }
    fn fragmented_ipv4_packet(more_fragments: bool, fragment_offset: u16) -> Vec<u8> {
        let mut packet = valid_ipv4_packet();

        // Supply an eight-byte payload so MF fixtures are valid by default.
        packet.extend_from_slice(&[0; 8]);
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());

        let mut flags_and_offset = fragment_offset & 0x1FFF;

        if more_fragments {
            flags_and_offset |= 0x2000;
        }

        packet[6..8].copy_from_slice(&flags_and_offset.to_be_bytes());
        set_ipv4_checksum(&mut packet);
        packet
    }
    #[test]
    fn test_parse_ipv6_hop_by_hop_extension() {
        // Hop-by-Hop header: Next Header = TCP, Header Extension Length = 0.
        let packet = ipv6_packet_with_extension(0, &[6, 0, 0, 0, 0, 0, 0, 0]);

        let result = parse_ipv6_payload(&packet).unwrap();

        assert_eq!(result.upper_layer_protocol, 6);
        assert_eq!(result.transport_offset, 48);
        assert_eq!(result.payload_length, 8);
        assert_eq!(result.hop_limit, 64);
    }
    #[test]
    fn test_parse_ipv6_valid_option_tlv() {
        // One two-byte-data option followed by two Pad1 options.
        let packet = ipv6_packet_with_extension(0, &[6, 0, 0x1E, 2, 0xAA, 0xBB, 0, 0]);

        assert_eq!(parse_ipv6_payload(&packet).unwrap().upper_layer_protocol, 6);
    }

    #[test]
    fn test_accept_ipv6_option_with_skip_action_bits() {
        let packet = ipv6_packet_with_extension(0, &[6, 0, 0x1E, 2, 0xAA, 0xBB, 0, 0]);

        assert_eq!(parse_ipv6_payload(&packet).unwrap().upper_layer_protocol, 6);
    }

    #[test]
    fn test_reject_ipv6_option_with_discard_action_bits() {
        for option_type in [0x40, 0x80, 0xC0] {
            let packet = ipv6_packet_with_extension(0, &[6, 0, option_type, 0, 0, 0, 0, 0]);

            assert_eq!(
                parse_ipv6_payload(&packet),
                Err(PacketParseError::InvalidIpv6ExtensionHeader),
                "option type {option_type:#04x} should be rejected"
            );
        }
    }

    #[test]
    fn test_reject_ipv6_option_missing_length_byte() {
        let packet = ipv6_packet_with_extension(0, &[6, 0, 0, 0, 0, 0, 0, 0x22]);

        assert_eq!(
            parse_ipv6_payload(&packet),
            Err(PacketParseError::InvalidIpv6ExtensionHeader)
        );
    }

    #[test]
    fn test_reject_ipv6_option_exceeding_header_boundary() {
        let packet = ipv6_packet_with_extension(0, &[6, 0, 0, 0, 0, 0x22, 3, 0]);

        assert_eq!(
            parse_ipv6_payload(&packet),
            Err(PacketParseError::InvalidIpv6ExtensionHeader)
        );
    }

    #[test]
    fn test_reject_malformed_ipv6_destination_option() {
        let packet = ipv6_packet_with_extension(60, &[6, 0, 0, 0, 0, 0, 0x22, 1]);

        assert_eq!(
            parse_ipv6_payload(&packet),
            Err(PacketParseError::InvalidIpv6ExtensionHeader)
        );
    }

    #[test]
    fn test_parse_ipv6_chained_extension_headers() {
        // Hop-by-Hop -> Routing -> Destination Options -> TCP.
        let extensions = vec![
            43, 0, 0, 0, 0, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0,
        ];

        let packet = ipv6_packet_with_extension(0, &extensions);
        let result = parse_ipv6_payload(&packet).unwrap();

        assert_eq!(result.upper_layer_protocol, 6);
        assert_eq!(result.transport_offset, 64);
        assert_eq!(result.payload_length, 24);
    }
    #[test]
    fn test_accept_ipv6_destination_options_before_and_after_routing() {
        let extensions = vec![
            43, 0, 0, 0, 0, 0, 0, 0, 51, 0, 0, 0, 0, 0, 0, 0, 60, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 0, 0, 0, 0, 0, 0, 0,
        ];
        let packet = ipv6_packet_with_extension(60, &extensions);

        let result = parse_ipv6_payload(&packet).unwrap();
        assert_eq!(result.upper_layer_protocol, 6);
        assert_eq!(result.transport_offset, 76);
    }

    #[test]
    fn test_reject_duplicate_pre_routing_destination_options() {
        let extensions = vec![
            60, 0, 0, 0, 0, 0, 0, 0, 43, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0,
        ];
        let packet = ipv6_packet_with_extension(60, &extensions);

        assert_eq!(
            parse_ipv6_payload(&packet),
            Err(PacketParseError::InvalidIpv6ExtensionHeader)
        );
    }

    #[test]
    fn test_accept_final_destination_options_without_routing() {
        let packet = ipv6_packet_with_extension(60, &[6, 0, 0, 0, 0, 0, 0, 0]);

        let result = parse_ipv6_payload(&packet).unwrap();
        assert_eq!(result.upper_layer_protocol, 6);
        assert_eq!(result.transport_offset, 48);
    }

    #[test]
    fn test_reject_destination_options_before_authentication_header() {
        let extensions = vec![
            60, 0, 0, 0, 0, 0, 0, 0, 51, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0,
        ];
        let packet = ipv6_packet_with_extension(43, &extensions);

        assert_eq!(
            parse_ipv6_payload(&packet),
            Err(PacketParseError::InvalidIpv6ExtensionHeader)
        );
    }

    #[test]
    fn test_reject_duplicate_final_destination_options() {
        let extensions = vec![
            51, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0,
        ];
        let packet = ipv6_packet_with_extension(43, &extensions);

        assert_eq!(
            parse_ipv6_payload(&packet),
            Err(PacketParseError::InvalidIpv6ExtensionHeader)
        );
    }

    #[test]
    fn test_parse_ipv6_authentication_header() {
        // AH header: Next Header = TCP, Payload Len = 1 (12-byte AH header).
        let packet = ipv6_packet_with_extension(51, &[6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

        let result = parse_ipv6_payload(&packet).unwrap();

        assert_eq!(result.upper_layer_protocol, 6);
        assert_eq!(result.transport_offset, 52);
        assert_eq!(result.payload_length, 12);
    }
    #[test]
    fn test_reject_ipv6_authentication_header_nonzero_reserved_field() {
        let packet = ipv6_packet_with_extension(51, &[6, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);

        assert_eq!(
            parse_ipv6_payload(&packet),
            Err(PacketParseError::InvalidIpv6ExtensionHeader)
        );
    }

    #[test]
    fn test_parse_ipv6_fragment_header_rejected() {
        // Fragment header: Next Header = TCP, fixed length = 8 bytes.
        let packet = ipv6_packet_with_extension(44, &[6, 0, 0, 0, 0, 0, 0, 1]);

        let result = parse_ipv6_payload(&packet);

        assert_eq!(result, Err(PacketParseError::FragmentedPacket));
    }
    #[test]
    fn test_parse_ipv6_invalid_extension_header_length() {
        // Header claims 16 bytes, but only 8 bytes are present.
        let packet = ipv6_packet_with_extension(0, &[6, 1, 0, 0, 0, 0, 0, 0]);

        let result = parse_ipv6_payload(&packet);

        assert_eq!(result, Err(PacketParseError::InvalidIpv6ExtensionHeader));
    }
    #[test]
    fn test_parse_ipv6_too_many_extension_headers() {
        // Nine chained Hop-by-Hop-style headers exceed the parser's limit of eight.
        let mut extensions = Vec::new();

        for _ in 0..9 {
            extensions.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        }

        // The final extension points to TCP.
        let final_header_index = extensions.len() - 8;
        extensions[final_header_index] = 6;
        let packet = ipv6_packet_with_extension(0, &extensions);

        let result = parse_ipv6_payload(&packet);

        assert_eq!(result, Err(PacketParseError::InvalidIpv6ExtensionHeader));
    }
    #[test]
    fn test_parse_ipv6_hop_by_hop_not_first() {
        // Routing header followed by Hop-by-Hop Options: invalid ordering.
        let extensions = vec![
            0, 0, 0, 0, 0, 0, 0, 0, // Routing header points to Hop-by-Hop
            6, 0, 0, 0, 0, 0, 0, 0, // Hop-by-Hop points to TCP
        ];

        let packet = ipv6_packet_with_extension(43, &extensions);

        let result = parse_ipv6_payload(&packet);

        assert_eq!(result, Err(PacketParseError::InvalidIpv6ExtensionHeader));
    }
    #[test]
    fn test_reject_duplicate_ipv6_routing_headers() {
        let extensions = vec![43, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0];
        let packet = ipv6_packet_with_extension(43, &extensions);

        assert_eq!(
            parse_ipv6_payload(&packet),
            Err(PacketParseError::InvalidIpv6ExtensionHeader)
        );
    }

    #[test]
    fn test_reject_ipv6_routing_header_after_ah() {
        let extensions = vec![43, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0];
        let packet = ipv6_packet_with_extension(51, &extensions);

        assert_eq!(
            parse_ipv6_payload(&packet),
            Err(PacketParseError::InvalidIpv6ExtensionHeader)
        );
    }

    #[test]
    fn test_reject_duplicate_ipv6_authentication_headers() {
        let extensions = vec![
            51, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let packet = ipv6_packet_with_extension(51, &extensions);

        assert_eq!(
            parse_ipv6_payload(&packet),
            Err(PacketParseError::InvalidIpv6ExtensionHeader)
        );
    }

    #[test]
    fn test_parse_ipv6_tcp_packet_metadata() {
        let packet = valid_ipv6_tcp_packet();

        let result = parse_ipv6_packet_metadata(&packet).unwrap();

        assert_eq!(result.source_ip, IpAddr::V6("2001:db8::1".parse().unwrap()));
        assert_eq!(
            result.destination_ip,
            IpAddr::V6("2001:db8::2".parse().unwrap())
        );
        assert_eq!(result.protocol, Protocol::Tcp);
        assert_eq!(result.source_port, Some(12345));
        assert_eq!(result.destination_port, Some(443));
        assert_eq!(result.tcp_sequence_number, Some(1));
        assert_eq!(result.tcp_acknowledgment_number, Some(0));
        assert_eq!(result.tcp_payload_length, Some(0));
        assert!(result.tcp_flags.unwrap().syn);
    }
    #[test]
    fn test_reject_invalid_ipv6_tcp_checksum() {
        let mut packet = valid_ipv6_tcp_packet();
        packet[56] ^= 0x01;

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidTcpChecksum)
        );
    }

    #[test]
    fn test_parse_ipv6_tcp_metadata_with_hop_by_hop_extension() {
        let tcp_packet = valid_ipv6_tcp_packet();
        let tcp_header = &tcp_packet[40..];

        let packet = ipv6_packet_with_hop_by_hop_transport(6, tcp_header);

        let result = parse_ipv6_packet_metadata(&packet).unwrap();

        assert_eq!(result.protocol, Protocol::Tcp);
        assert_eq!(result.source_port, Some(12345));
        assert_eq!(result.destination_port, Some(443));
        assert!(result.tcp_flags.unwrap().syn);
    }
    #[test]
    fn test_parse_ipv6_udp_metadata_with_hop_by_hop_extension() {
        let udp_packet = valid_ipv6_udp_packet();
        let udp_header = &udp_packet[40..];

        let packet = ipv6_packet_with_hop_by_hop_transport(17, udp_header);

        let result = parse_ipv6_packet_metadata(&packet).unwrap();

        assert_eq!(result.protocol, Protocol::Udp);
        assert_eq!(result.source_port, Some(5353));
        assert_eq!(result.destination_port, Some(53));
    }
    #[test]
    fn test_parse_ipv6_udp_packet_metadata() {
        let packet = valid_ipv6_udp_packet();

        let result = parse_ipv6_packet_metadata(&packet).unwrap();

        assert_eq!(result.source_ip, IpAddr::V6("2001:db8::1".parse().unwrap()));
        assert_eq!(
            result.destination_ip,
            IpAddr::V6("2001:db8::2".parse().unwrap())
        );
        assert_eq!(result.protocol, Protocol::Udp);
        assert_eq!(result.source_port, Some(5353));
        assert_eq!(result.destination_port, Some(53));
    }
    #[test]
    fn test_reject_invalid_ipv6_udp_checksum() {
        let mut packet = valid_ipv6_udp_packet();
        packet[46] ^= 0x01;

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidUdpChecksum)
        );
    }

    #[test]
    fn test_reject_zero_ipv6_udp_checksum() {
        let mut packet = valid_ipv6_udp_packet();
        packet[46] = 0;
        packet[47] = 0;

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidUdpChecksum)
        );
    }

    #[test]
    fn test_parse_valid_ipv6_icmp_packet() {
        let packet = valid_ipv6_icmp_packet();

        let metadata = parse_ipv6_packet_metadata(&packet).unwrap();

        assert_eq!(metadata.protocol, Protocol::Icmpv6);
        assert_eq!(metadata.icmp_type, Some(128));
        assert_eq!(metadata.icmp_code, Some(0));
    }

    #[test]
    fn test_parse_valid_ipv6_router_solicitation() {
        let packet = valid_ipv6_neighbor_discovery_packet(133);
        let metadata = parse_ipv6_packet_metadata(&packet).unwrap();

        assert_eq!(metadata.icmp_type, Some(133));
        assert_eq!(metadata.icmp_code, Some(0));
    }

    #[test]
    fn test_parse_valid_ipv6_router_advertisement() {
        let packet = valid_ipv6_neighbor_discovery_packet(134);
        let metadata = parse_ipv6_packet_metadata(&packet).unwrap();

        assert_eq!(metadata.icmp_type, Some(134));
        assert_eq!(metadata.icmp_code, Some(0));
    }

    fn router_advertisement_with_option(option: &[u8]) -> Vec<u8> {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        let message_length = 16 + option.len();
        packet[4..6].copy_from_slice(&(message_length as u16).to_be_bytes());
        packet.extend_from_slice(option);
        set_icmpv6_checksum(&mut packet);
        packet
    }

    #[test]
    fn test_parse_router_advertisement_with_dnssl_option() {
        let mut option = vec![31, 3, 0, 0, 0, 0, 0, 0];
        option.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        option.extend_from_slice(&[0; 3]);

        let packet = router_advertisement_with_option(&option);
        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_parse_router_advertisement_with_multiple_dnssl_names() {
        let mut option = vec![31, 5, 0, 0, 0, 0, 0, 0];
        option.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'n', b'e', b't', 0,
        ]);
        option.extend_from_slice(&[0; 6]);

        let packet = router_advertisement_with_option(&option);
        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_reject_router_advertisement_with_empty_dnssl_option() {
        let option = [31, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

        let packet = router_advertisement_with_option(&option);
        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_router_advertisement_with_excessive_dnssl_padding() {
        let mut option = vec![31, 3, 0, 0, 0, 0, 0, 0];
        option.extend_from_slice(&[1, b'a', 0]);
        option.extend_from_slice(&[0; 13]);

        let packet = router_advertisement_with_option(&option);
        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_router_advertisement_with_dnssl_compression_pointer() {
        let option = [31, 2, 0, 0, 0, 0, 0, 0, 0xC0, 0];

        let packet = router_advertisement_with_option(&option);
        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_router_advertisement_with_truncated_dnssl_label() {
        let option = [
            31, 2, 0, 0, 0, 0, 0, 0, 8, b't', b'e', b's', b't', b'i', b'n', b'g',
        ];

        let packet = router_advertisement_with_option(&option);
        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_parse_router_advertisement_with_maximum_length_dnssl_name() {
        let mut option = vec![31, 33, 0, 0, 0, 0, 0, 0];

        for label_length in [63, 63, 63, 61] {
            option.push(label_length);
            option.extend(std::iter::repeat_n(b'a', label_length as usize));
        }

        option.push(0);
        option.push(0);

        let packet = router_advertisement_with_option(&option);
        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_reject_router_advertisement_with_oversized_dnssl_name() {
        let mut option = vec![31, 33, 0, 0, 0, 0, 0, 0];

        for _ in 0..4 {
            option.push(63);
            option.extend_from_slice(&[b'a'; 63]);
        }

        option.push(0);
        option.resize(33 * 8, 0);

        let packet = router_advertisement_with_option(&option);
        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_parse_router_advertisement_with_prefix_information() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet[4..6].copy_from_slice(&48_u16.to_be_bytes());

        let mut option = vec![3, 4, 64, 0, 0, 0, 0x0E, 0x10, 0, 0, 0x07, 0x08, 0, 0, 0, 0];
        option.extend_from_slice(&"2001:db8:1::".parse::<Ipv6Addr>().unwrap().octets());
        packet.extend_from_slice(&option);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_parse_router_advertisement_with_route_information_options() {
        for (prefix_length, option_length) in [(0, 8), (64, 16), (128, 24)] {
            let mut packet = valid_ipv6_neighbor_discovery_packet(134);
            let message_length = 16 + option_length;
            packet[4..6].copy_from_slice(&(message_length as u16).to_be_bytes());

            let mut option = vec![24, (option_length / 8) as u8, prefix_length, 0];
            option.resize(option_length, 0);
            packet.extend_from_slice(&option);
            set_icmpv6_checksum(&mut packet);

            assert!(
                parse_ipv6_packet_metadata(&packet).is_ok(),
                "prefix length {prefix_length}, option length {option_length}"
            );
        }
    }

    #[test]
    fn test_reject_router_advertisement_with_invalid_route_information_length() {
        for (prefix_length, option_length) in [(0, 16), (64, 8), (128, 16)] {
            let mut packet = valid_ipv6_neighbor_discovery_packet(134);
            let message_length = 16 + option_length;
            packet[4..6].copy_from_slice(&(message_length as u16).to_be_bytes());

            let mut option = vec![24, (option_length / 8) as u8, prefix_length, 0];
            option.resize(option_length, 0);
            packet.extend_from_slice(&option);
            set_icmpv6_checksum(&mut packet);

            assert_eq!(
                parse_ipv6_packet_metadata(&packet),
                Err(PacketParseError::InvalidNeighborDiscovery),
                "prefix length {prefix_length}, option length {option_length}"
            );
        }
    }

    #[test]
    fn test_reject_router_advertisement_with_route_prefix_length_above_128() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet[4..6].copy_from_slice(&40_u16.to_be_bytes());

        let mut option = vec![24, 3, 129, 0];
        option.resize(24, 0);
        packet.extend_from_slice(&option);
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_parse_router_advertisement_with_rdnss_option() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet[4..6].copy_from_slice(&40_u16.to_be_bytes());
        packet.extend_from_slice(&[25, 3, 0, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&"2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap().octets());
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_parse_router_advertisement_with_multiple_rdnss_addresses() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet[4..6].copy_from_slice(&56_u16.to_be_bytes());
        packet.extend_from_slice(&[25, 5, 0, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&"2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap().octets());
        packet.extend_from_slice(&"2001:4860:4860::8844".parse::<Ipv6Addr>().unwrap().octets());
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_reject_router_advertisement_with_invalid_rdnss_length() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet[4..6].copy_from_slice(&48_u16.to_be_bytes());
        packet.extend_from_slice(&[25, 4, 0, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&"2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap().octets());
        packet.extend_from_slice(&[0; 8]);
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_router_advertisement_with_unspecified_rdnss_address() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet[4..6].copy_from_slice(&40_u16.to_be_bytes());
        packet.extend_from_slice(&[25, 3, 0, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_router_advertisement_with_multicast_rdnss_address() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet[4..6].copy_from_slice(&40_u16.to_be_bytes());
        packet.extend_from_slice(&[25, 3, 0, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&"ff02::1".parse::<Ipv6Addr>().unwrap().octets());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_parse_router_advertisement_with_mtu_option() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet[4..6].copy_from_slice(&24_u16.to_be_bytes());
        packet.extend_from_slice(&[5, 1, 0, 0, 0, 0, 0x05, 0xDC]);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_reject_router_advertisement_with_invalid_mtu_option_length() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet[4..6].copy_from_slice(&24_u16.to_be_bytes());
        packet.extend_from_slice(&[5, 2, 0, 0, 0, 0, 0x05, 0xDC]);
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_parse_router_advertisement_with_mtu_below_minimum() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet[4..6].copy_from_slice(&24_u16.to_be_bytes());
        packet.extend_from_slice(&[5, 1, 0, 0, 0, 0, 0x04, 0xFF]);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_reject_router_advertisement_with_prefix_length_above_128() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet[4..6].copy_from_slice(&48_u16.to_be_bytes());

        let mut option = vec![3, 4, 129, 0, 0, 0, 0x0E, 0x10, 0, 0, 0x07, 0x08, 0, 0, 0, 0];
        option.extend_from_slice(&"2001:db8:1::".parse::<Ipv6Addr>().unwrap().octets());
        packet.extend_from_slice(&option);
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_router_advertisement_with_preferred_lifetime_above_valid() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet[4..6].copy_from_slice(&48_u16.to_be_bytes());

        let mut option = vec![3, 4, 64, 0, 0, 0, 0x07, 0x08, 0, 0, 0x0E, 0x10, 0, 0, 0, 0];
        option.extend_from_slice(&"2001:db8:1::".parse::<Ipv6Addr>().unwrap().octets());
        packet.extend_from_slice(&option);
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_parse_redirect_with_redirected_header_option() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(137);
        packet[4..6].copy_from_slice(&48_u16.to_be_bytes());
        packet.extend_from_slice(&[4, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_reject_redirect_with_zero_length_option() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(137);
        packet[4..6].copy_from_slice(&48_u16.to_be_bytes());
        packet.extend_from_slice(&[4, 0, 0, 0, 0, 0, 0, 0]);
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_redirect_with_truncated_redirected_header_option() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(137);
        packet[4..6].copy_from_slice(&48_u16.to_be_bytes());
        packet.extend_from_slice(&[4, 2, 0, 0, 0, 0, 0, 0]);
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_parse_valid_ipv6_redirect() {
        let packet = valid_ipv6_neighbor_discovery_packet(137);
        let metadata = parse_ipv6_packet_metadata(&packet).unwrap();

        assert_eq!(metadata.icmp_type, Some(137));
        assert_eq!(metadata.icmp_code, Some(0));
    }

    #[test]
    fn test_reject_truncated_router_solicitation() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(133);
        packet.truncate(47);
        packet[4..6].copy_from_slice(&7_u16.to_be_bytes());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::PacketTooShort)
        );
    }

    #[test]
    fn test_reject_truncated_router_advertisement() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet.truncate(55);
        packet[4..6].copy_from_slice(&15_u16.to_be_bytes());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_truncated_redirect() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(137);
        packet.truncate(79);
        packet[4..6].copy_from_slice(&39_u16.to_be_bytes());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_router_solicitation_with_global_source() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(133);
        packet[8..24].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_router_solicitation_with_wrong_multicast_destination() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(133);
        packet[24..40].copy_from_slice(&"ff02::1".parse::<Ipv6Addr>().unwrap().octets());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_router_solicitation_with_nonzero_reserved_field() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(133);
        packet[44] = 1;
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_router_advertisement_with_global_source() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(134);
        packet[8..24].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_redirect_with_global_source() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(137);
        packet[8..24].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_redirect_with_multicast_destination() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(137);
        packet[24..40].copy_from_slice(&"ff02::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[64..80].copy_from_slice(&"ff02::1".parse::<Ipv6Addr>().unwrap().octets());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_redirect_with_invalid_target_address() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(137);
        packet[48..64].copy_from_slice(&"2001:db8::5".parse::<Ipv6Addr>().unwrap().octets());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_redirect_with_nonzero_reserved_field() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(137);
        packet[44] = 1;
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_parse_valid_ipv6_neighbor_solicitation() {
        let packet = valid_ipv6_neighbor_discovery_packet(135);
        let metadata = parse_ipv6_packet_metadata(&packet).unwrap();

        assert_eq!(metadata.protocol, Protocol::Icmpv6);
        assert_eq!(metadata.icmp_type, Some(135));
        assert_eq!(metadata.icmp_code, Some(0));
    }

    #[test]
    fn test_parse_valid_ipv6_neighbor_advertisement() {
        let packet = valid_ipv6_neighbor_discovery_packet(136);
        let metadata = parse_ipv6_packet_metadata(&packet).unwrap();

        assert_eq!(metadata.protocol, Protocol::Icmpv6);
        assert_eq!(metadata.icmp_type, Some(136));
        assert_eq!(metadata.icmp_code, Some(0));
    }

    #[test]
    fn test_parse_neighbor_solicitation_with_source_link_layer_option() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[4..6].copy_from_slice(&32_u16.to_be_bytes());
        packet.extend_from_slice(&[1, 1, 0, 1, 2, 3, 4, 5]);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_parse_neighbor_advertisement_with_target_link_layer_option() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(136);
        packet[4..6].copy_from_slice(&32_u16.to_be_bytes());
        packet.extend_from_slice(&[2, 1, 0, 1, 2, 3, 4, 5]);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_ignore_target_link_layer_option_in_neighbor_solicitation() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[4..6].copy_from_slice(&32_u16.to_be_bytes());
        packet.extend_from_slice(&[2, 1, 0, 1, 2, 3, 4, 5]);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_ignore_source_link_layer_option_in_neighbor_advertisement() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(136);
        packet[4..6].copy_from_slice(&32_u16.to_be_bytes());
        packet.extend_from_slice(&[1, 1, 0, 1, 2, 3, 4, 5]);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_reject_duplicate_neighbor_discovery_link_layer_options() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[4..6].copy_from_slice(&40_u16.to_be_bytes());
        packet.extend_from_slice(&[1, 1, 0, 1, 2, 3, 4, 5, 1, 1, 6, 7, 8, 9, 10, 11]);
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_duplicate_address_detection_with_source_link_layer_option() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[4..6].copy_from_slice(&32_u16.to_be_bytes());
        packet[8..24].fill(0);
        packet[24..40].copy_from_slice(&"ff02::1:ff00:3".parse::<Ipv6Addr>().unwrap().octets());
        packet.extend_from_slice(&[1, 1, 0, 1, 2, 3, 4, 5]);
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_parse_neighbor_solicitation_with_nonce_option() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[4..6].copy_from_slice(&32_u16.to_be_bytes());
        packet.extend_from_slice(&[14, 1, 1, 2, 3, 4, 5, 6]);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_parse_neighbor_advertisement_with_timestamp_option() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(136);
        packet[4..6].copy_from_slice(&40_u16.to_be_bytes());
        packet.extend_from_slice(&[13, 2, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_reject_neighbor_advertisement_with_invalid_timestamp_length() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(136);
        packet[4..6].copy_from_slice(&32_u16.to_be_bytes());
        packet.extend_from_slice(&[13, 1, 0, 0, 0, 0, 0, 0]);
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_parse_duplicate_neighbor_solicitation_nonce_options() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[4..6].copy_from_slice(&40_u16.to_be_bytes());
        packet.extend_from_slice(&[14, 1, 1, 2, 3, 4, 5, 6, 14, 1, 7, 8, 9, 10, 11, 12]);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_parse_duplicate_neighbor_advertisement_timestamp_options() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(136);
        packet[4..6].copy_from_slice(&56_u16.to_be_bytes());
        packet.extend_from_slice(&[
            13, 2, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 13, 2, 0, 0, 0, 0, 0, 0, 9, 10, 11,
            12, 13, 14, 15, 16,
        ]);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_parse_neighbor_solicitation_with_extended_nonce_option() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[4..6].copy_from_slice(&48_u16.to_be_bytes());
        packet.extend_from_slice(&[
            14, 3, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
        ]);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_parse_neighbor_solicitation_with_unknown_option() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[4..6].copy_from_slice(&32_u16.to_be_bytes());
        packet.extend_from_slice(&[250, 1, 1, 2, 3, 4, 5, 6]);
        set_icmpv6_checksum(&mut packet);

        assert!(parse_ipv6_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_parse_valid_duplicate_address_detection_solicitation() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[8..24].fill(0);
        packet[24..40].copy_from_slice(&"ff02::1:ff00:3".parse::<Ipv6Addr>().unwrap().octets());
        set_icmpv6_checksum(&mut packet);

        let metadata = parse_ipv6_packet_metadata(&packet).unwrap();
        assert_eq!(metadata.icmp_type, Some(135));
    }

    #[test]
    fn test_reject_duplicate_address_detection_with_wrong_destination() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[8..24].fill(0);
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_neighbor_solicitation_with_multicast_source() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[8..24].copy_from_slice(&"ff02::1".parse::<Ipv6Addr>().unwrap().octets());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_neighbor_advertisement_with_unspecified_source() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(136);
        packet[8..24].fill(0);
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_neighbor_advertisement_with_multicast_source() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(136);
        packet[8..24].copy_from_slice(&"ff02::1".parse::<Ipv6Addr>().unwrap().octets());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_solicited_neighbor_advertisement_to_multicast_destination() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(136);
        packet[24..40].copy_from_slice(&"ff02::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[44] = 0x40;
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_neighbor_solicitation_with_nonzero_reserved_field() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[44] = 1;
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_neighbor_advertisement_with_nonzero_reserved_bits() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(136);
        packet[44] = 0x01;
        packet[45] = 0x01;
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_neighbor_discovery_with_invalid_hop_limit() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(136);
        packet[7] = 64;

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_neighbor_discovery_with_nonzero_code() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[41] = 1;
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_truncated_neighbor_discovery_target() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(136);
        packet.truncate(48);
        packet[4..6].copy_from_slice(&8_u16.to_be_bytes());
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_multicast_neighbor_discovery_target() {
        let mut packet = valid_ipv6_neighbor_discovery_packet(135);
        packet[8 + 40] = 0xFF;
        set_icmpv6_checksum(&mut packet);

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidNeighborDiscovery)
        );
    }

    #[test]
    fn test_reject_invalid_ipv6_icmp_checksum() {
        let mut packet = valid_ipv6_icmp_packet();

        // Corrupt the ICMPv6 checksum.
        packet[42] ^= 0x01;

        assert_eq!(
            parse_ipv6_packet_metadata(&packet),
            Err(PacketParseError::InvalidIcmpChecksum)
        );
    }
    #[test]
    fn test_reject_ipv6_udp_length_smaller_than_payload() {
        let mut packet = valid_ipv6_udp_packet();

        // Append extra payload beyond the UDP length.
        packet.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);

        // Update IPv6 payload length to include the extra bytes.
        packet[4..6].copy_from_slice(&12_u16.to_be_bytes());

        let result = parse_ipv6_packet_metadata(&packet);

        assert_eq!(result, Err(PacketParseError::InvalidUdpLength));
    }
    #[test]
    fn test_reject_ipv6_udp_length_larger_than_payload() {
        let mut packet = valid_ipv6_udp_packet();

        // UDP header starts at byte 40; length field is bytes 44–45.
        packet[44..46].copy_from_slice(&12_u16.to_be_bytes());

        let result = parse_ipv6_packet_metadata(&packet);

        assert_eq!(result, Err(PacketParseError::TruncatedUdpPacket));
    }
    #[test]
    fn test_reject_truncated_ipv6_tcp_header() {
        let mut packet = valid_ipv6_packet();

        // IPv6 payload contains only 10 bytes of a TCP header.
        packet[4..6].copy_from_slice(&10_u16.to_be_bytes());
        packet[6] = 6;
        packet.extend_from_slice(&[0x30; 10]);

        let result = parse_ipv6_packet_metadata(&packet);

        assert_eq!(result, Err(PacketParseError::TruncatedTcpHeader));
    }
    #[test]
    fn test_reject_truncated_ipv6_udp_header() {
        let mut packet = valid_ipv6_packet();

        // IPv6 payload contains only 4 bytes of a UDP header.
        packet[4..6].copy_from_slice(&4_u16.to_be_bytes());
        packet[6] = 17;
        packet.extend_from_slice(&[0x14, 0xE9, 0x00, 0x35]);

        let result = parse_ipv6_packet_metadata(&packet);

        assert_eq!(result, Err(PacketParseError::TruncatedUdpHeader));
    }
    #[test]
    fn test_reject_unsupported_ipv6_protocol() {
        let mut packet = valid_ipv6_packet();

        // Protocol number 99 is unsupported.
        packet[6] = 99;

        let result = parse_ipv6_packet_metadata(&packet);

        assert_eq!(result, Err(PacketParseError::UnsupportedProtocol(99)));
    }
    #[test]
    fn test_parse_valid_ipv6_packet() {
        let packet = valid_ipv6_packet();
        let result = parse_ipv6_packet(&packet).unwrap();

        assert_eq!(result.source_ip, "2001:db8::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(
            result.destination_ip,
            "2001:db8::2".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(result.payload_length, 0);
        assert_eq!(result.next_header, 6);
        assert_eq!(result.hop_limit, 64);
    }
    #[test]
    fn test_parse_truncated_ipv6_header() {
        let packet = vec![0x60; 39];

        let result = parse_ipv6_packet(&packet);

        assert_eq!(result, Err(PacketParseError::TruncatedIpv6Header));
    }
    #[test]
    fn test_parse_invalid_ipv6_version() {
        let mut packet = valid_ipv6_packet();

        packet[0] = 0x40; // Version 4 instead of 6

        let result = parse_ipv6_packet(&packet);

        assert_eq!(result, Err(PacketParseError::InvalidVersion));
    }
    #[test]
    fn test_parse_truncated_ipv6_payload() {
        let mut packet = valid_ipv6_packet();

        // Declare an 8-byte payload but provide none.
        packet[4] = 0x00;
        packet[5] = 0x08;

        let result = parse_ipv6_packet(&packet);

        assert_eq!(result, Err(PacketParseError::TruncatedIpv6Payload));
    }
    #[test]
    fn test_parse_valid_ipv4_packet() {
        let packet = valid_ipv4_packet();
        let result = parse_ipv4_packet(&packet).unwrap();

        assert_eq!(result.source_ip, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(result.destination_ip, Ipv4Addr::new(192, 168, 1, 20));
        assert_eq!(result.protocol_number, 6);
        assert_eq!(result.header_length, 20);
        assert_eq!(result.total_length, 20);
    }
    #[test]
    fn test_parse_valid_ipv4_icmp_packet() {
        let packet = valid_ipv4_icmp_packet();

        let metadata = parse_ipv4_packet_metadata(&packet).unwrap();

        assert_eq!(metadata.protocol, Protocol::Icmp);
        assert_eq!(metadata.icmp_type, Some(8));
        assert_eq!(metadata.icmp_code, Some(0));
    }

    #[test]
    fn test_reject_invalid_ipv4_icmp_checksum() {
        let mut packet = valid_ipv4_icmp_packet();

        // Corrupt the ICMP checksum.
        packet[22] ^= 0x01;

        assert_eq!(
            parse_ipv4_packet_metadata(&packet),
            Err(PacketParseError::InvalidIcmpChecksum)
        );
    }
    #[test]
    fn test_validate_ipv4_header_checksum() {
        let packet = valid_ipv4_packet();

        assert_eq!(parse_ipv4_packet(&packet).unwrap().header_length, 20);
    }
    #[test]
    fn test_validate_ipv4_checksum_with_options() {
        let mut packet = valid_ipv4_packet();

        // Set IPv4 header length to 24 bytes.
        packet[0] = 0x46;

        // Set total packet length to 24 bytes.
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());

        // Add four NOP option bytes.
        packet.extend_from_slice(&[1, 1, 1, 1]);

        set_ipv4_checksum(&mut packet);

        let result = parse_ipv4_packet(&packet).unwrap();

        assert_eq!(result.header_length, 24);
        assert_eq!(result.total_length, 24);
    }
    #[test]
    fn test_parse_ipv4_length_based_option() {
        let mut packet = valid_ipv4_packet();
        packet[0] = 0x46;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        packet.extend_from_slice(&[7, 4, 0x12, 0x34]);
        set_ipv4_checksum(&mut packet);

        assert_eq!(parse_ipv4_packet(&packet).unwrap().header_length, 24);
    }

    #[test]
    fn test_parse_ipv4_unknown_option_with_valid_length() {
        let mut packet = valid_ipv4_packet();
        packet[0] = 0x46;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        packet.extend_from_slice(&[0x9E, 4, 0, 0]);
        set_ipv4_checksum(&mut packet);

        assert!(parse_ipv4_packet(&packet).is_ok());
    }

    #[test]
    fn test_parse_ipv4_end_of_options_zero_padding() {
        let mut packet = valid_ipv4_packet();
        packet[0] = 0x46;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0]);
        set_ipv4_checksum(&mut packet);

        assert!(parse_ipv4_packet(&packet).is_ok());
    }

    #[test]
    fn test_reject_ipv4_option_length_smaller_than_two() {
        let mut packet = valid_ipv4_packet();
        packet[0] = 0x46;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        packet.extend_from_slice(&[7, 1, 0, 0]);
        set_ipv4_checksum(&mut packet);

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidIpv4Options)
        );
    }

    #[test]
    fn test_reject_ipv4_option_exceeding_header_boundary() {
        let mut packet = valid_ipv4_packet();
        packet[0] = 0x46;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        packet.extend_from_slice(&[7, 5, 0, 0]);
        set_ipv4_checksum(&mut packet);

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidIpv4Options)
        );
    }

    #[test]
    fn test_reject_truncated_ipv4_option_length_byte() {
        let mut packet = valid_ipv4_packet();
        packet[0] = 0x46;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        packet.extend_from_slice(&[1, 1, 1, 7]);
        set_ipv4_checksum(&mut packet);

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidIpv4Options)
        );
    }

    #[test]
    fn test_reject_nonzero_ipv4_end_of_options_padding() {
        let mut packet = valid_ipv4_packet();
        packet[0] = 0x46;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 1, 0]);
        set_ipv4_checksum(&mut packet);

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidIpv4Options)
        );
    }

    #[test]
    fn test_reject_invalid_ipv4_checksum() {
        let mut packet = valid_ipv4_packet();

        // Corrupt one byte of the IPv4 header checksum.
        packet[10] ^= 0xFF;

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidIpv4Checksum)
        );
    }
    #[test]
    fn test_reject_ipv4_reserved_flag() {
        let mut packet = valid_ipv4_packet();

        // Set the reserved IPv4 flag (bit 15).
        packet[6] = 0x80;
        set_ipv4_checksum(&mut packet);

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidIpv4Flags)
        );
    }

    #[test]
    fn test_reject_truncated_ipv4_options() {
        let mut packet = valid_ipv4_packet();
        packet[0] = 0x46; // IHL: 24 bytes, but only 20 captured

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::TruncatedPacket)
        );
    }

    #[test]
    fn test_parse_ipv4_more_fragments_flag() {
        let packet = fragmented_ipv4_packet(true, 0);
        let result = parse_ipv4_packet(&packet).unwrap();

        assert!(result.more_fragments);
        assert_eq!(result.fragment_offset, 0);
    }

    #[test]
    fn test_parse_ipv4_non_initial_fragment() {
        let packet = fragmented_ipv4_packet(false, 5);
        let result = parse_ipv4_packet(&packet).unwrap();

        assert!(!result.more_fragments);
        assert_eq!(result.fragment_offset, 5);
    }

    #[test]
    fn test_reject_ipv4_df_with_more_fragments() {
        let mut packet = fragmented_ipv4_packet(true, 0);
        packet[6..8].copy_from_slice(&0x6000u16.to_be_bytes());
        set_ipv4_checksum(&mut packet);

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidIpv4Flags)
        );
    }

    #[test]
    fn test_reject_ipv4_df_with_fragment_offset() {
        let mut packet = fragmented_ipv4_packet(false, 5);
        packet[6..8].copy_from_slice(&0x4005u16.to_be_bytes());
        set_ipv4_checksum(&mut packet);

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidIpv4Flags)
        );
    }

    #[test]
    fn test_reject_ipv4_non_final_fragment_with_empty_payload() {
        let mut packet = fragmented_ipv4_packet(true, 0);
        packet.truncate(20);
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        set_ipv4_checksum(&mut packet);

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidIpv4Flags)
        );
    }

    #[test]
    fn test_reject_ipv4_non_final_fragment_with_unaligned_payload() {
        let mut packet = fragmented_ipv4_packet(true, 0);
        packet.truncate(27);
        packet[2..4].copy_from_slice(&27u16.to_be_bytes());
        set_ipv4_checksum(&mut packet);

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidIpv4Flags)
        );
    }

    #[test]
    fn test_accept_ipv4_final_fragment_with_nonzero_offset() {
        let packet = fragmented_ipv4_packet(false, 5);
        let parsed = parse_ipv4_packet(&packet).unwrap();

        assert!(!parsed.more_fragments);
        assert_eq!(parsed.fragment_offset, 5);
    }

    #[test]
    fn test_reject_ipv4_fragment_range_exceeding_maximum_payload() {
        let packet = fragmented_ipv4_packet(false, 8191);

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidIpv4Flags)
        );
    }

    #[test]
    fn test_reject_ipv4_empty_final_fragment() {
        let mut packet = fragmented_ipv4_packet(false, 5);
        packet.truncate(20);
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        set_ipv4_checksum(&mut packet);

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidIpv4Flags)
        );
    }

    #[test]
    fn test_accept_ipv4_df_without_fragmentation() {
        let mut packet = valid_ipv4_packet();
        packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        set_ipv4_checksum(&mut packet);

        assert!(parse_ipv4_packet(&packet).is_ok());
    }

    #[test]
    fn test_parse_ipv4_identification() {
        let mut packet = valid_ipv4_packet();

        packet[4] = 0x12;
        packet[5] = 0x34;
        set_ipv4_checksum(&mut packet);

        let result = parse_ipv4_packet(&packet).unwrap();

        assert_eq!(result.identification, 0x1234);
    }

    fn valid_tcp_packet() -> Vec<u8> {
        vec![
            0xC0, 0x00, // Source port: 49152
            0x01, 0xBB, // Destination port: 443
            0x00, 0x00, 0x00, 0x01, // Sequence number
            0x00, 0x00, 0x00, 0x02, // Acknowledgment number
            0x50, // Data offset: 20 bytes
            0x12, // SYN + ACK flags
            0xFA, 0xF0, // Window size
            0x00, 0x00, // Checksum (not validated yet)
            0x00, 0x00, // Urgent pointer
        ]
    }
    #[test]
    fn test_parse_valid_tcp_packet() {
        let packet = valid_tcp_packet();
        let result = parse_tcp_packet(&packet).unwrap();

        assert_eq!(result.source_port, 49152);
        assert_eq!(result.destination_port, 443);
        assert_eq!(result.sequence_number, 1);
        assert_eq!(result.acknowledgment_number, 2);
        assert_eq!(result.header_length, 20);
        assert!(result.syn);
        assert!(result.ack);
        assert!(!result.fin);
        assert!(!result.rst);
        assert!(!result.psh);
        assert!(!result.urg);
        assert_eq!(result.window_size, 64240);
    }
    #[test]
    fn test_reject_truncated_tcp_header() {
        let packet = vec![0x00; 10];

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::TruncatedTcpHeader)
        );
    }
    #[test]
    fn test_reject_invalid_tcp_header_length() {
        let mut packet = valid_tcp_packet();

        packet[12] = 0x40; // Data offset: 4 (16 bytes)

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpHeaderLength)
        );
    }
    #[test]
    fn test_reject_truncated_tcp_options() {
        let mut packet = valid_tcp_packet();

        packet[12] = 0xF0; // Data offset: 15 (60 bytes)
        packet.truncate(20);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::TruncatedTcpHeader)
        );
    }
    #[test]
    fn test_parse_valid_tcp_options() {
        let mut packet = valid_tcp_packet();
        packet[12] = 0x70;
        packet.extend_from_slice(&[1, 2, 4, 0x05, 0xB4, 1, 1, 0]);

        let parsed = parse_tcp_packet(&packet).unwrap();
        assert_eq!(parsed.header_length, 28);
    }

    #[test]
    fn test_parse_tcp_window_scale_option() {
        let mut packet = valid_tcp_packet();
        packet[12] = 0x60;
        packet.extend_from_slice(&[3, 3, 7, 0]);

        let parsed = parse_tcp_packet(&packet).unwrap();
        assert_eq!(parsed.window_scale, Some(7));
        assert!(!parsed.sack_permitted);
    }

    #[test]
    fn test_parse_tcp_sack_permitted_option() {
        let mut packet = valid_tcp_packet();
        packet[12] = 0x60;
        packet.extend_from_slice(&[4, 2, 0, 0]);

        let parsed = parse_tcp_packet(&packet).unwrap();
        assert!(parsed.sack_permitted);
        assert!(parsed.sack_blocks.is_empty());
    }

    #[test]
    fn test_parse_tcp_sack_block_option() {
        let mut packet = valid_tcp_packet();
        packet[13] = 0x10;
        packet[12] = 0x80;
        packet.extend_from_slice(&[5, 10, 0, 0, 0, 10, 0, 0, 0, 20, 1, 1]);

        let parsed = parse_tcp_packet(&packet).unwrap();
        assert_eq!(parsed.sack_blocks, vec![(10, 20)]);
    }

    #[test]
    fn test_parse_tcp_sack_blocks_across_sequence_wraparound() {
        let mut packet = valid_tcp_packet();
        packet[13] = 0x10;
        packet[12] = 0x80;
        packet.extend_from_slice(&[5, 10, 0xFF, 0xFF, 0xFF, 0xF0, 0, 0, 0, 0x10, 1, 1]);

        let parsed = parse_tcp_packet(&packet).unwrap();
        assert_eq!(parsed.sack_blocks, vec![(0xFFFFFFF0, 0x10)]);
    }

    #[test]
    fn test_reject_tcp_window_scale_above_fourteen() {
        let mut packet = valid_tcp_packet();
        packet[12] = 0x60;
        packet.extend_from_slice(&[3, 3, 15, 0]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_reject_duplicate_tcp_window_scale_options() {
        let mut packet = valid_tcp_packet();
        packet[12] = 0x70;
        packet.extend_from_slice(&[3, 3, 7, 3, 3, 7, 0, 0]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_reject_tcp_window_scale_outside_syn() {
        let mut packet = valid_tcp_packet();
        packet[13] = 0x10;
        packet[12] = 0x60;
        packet.extend_from_slice(&[3, 3, 7, 0]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_reject_duplicate_tcp_sack_permitted_options() {
        let mut packet = valid_tcp_packet();
        packet[12] = 0x70;
        packet.extend_from_slice(&[4, 2, 4, 2, 0, 0, 0, 0]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_reject_tcp_sack_permitted_outside_syn() {
        let mut packet = valid_tcp_packet();
        packet[13] = 0x10;
        packet[12] = 0x60;
        packet.extend_from_slice(&[4, 2, 0, 0]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_reject_tcp_sack_block_without_ack() {
        let mut packet = valid_tcp_packet();
        packet[13] = 0x02;
        packet[12] = 0x80;
        packet.extend_from_slice(&[5, 10, 0, 0, 0, 10, 0, 0, 0, 20, 1, 1]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_reject_tcp_sack_block_with_empty_range() {
        let mut packet = valid_tcp_packet();
        packet[13] = 0x10;
        packet[12] = 0x80;
        packet.extend_from_slice(&[5, 10, 0, 0, 0, 10, 0, 0, 0, 10, 1, 1]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_reject_duplicate_tcp_sack_options() {
        let mut packet = valid_tcp_packet();
        packet[13] = 0x10;
        packet[12] = 0xA0;
        packet.extend_from_slice(&[
            5, 10, 0, 0, 0, 10, 0, 0, 0, 20, 5, 10, 0, 0, 0, 30, 0, 0, 0, 40,
        ]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_parse_tcp_sack_maximum_four_blocks() {
        let mut packet = valid_tcp_packet();
        packet[13] = 0x10;
        packet[12] = 0xF0;
        packet.extend_from_slice(&[
            5, 34, 0, 0, 0, 10, 0, 0, 0, 20, 0, 0, 0, 30, 0, 0, 0, 40, 0, 0, 0, 50, 0, 0, 0, 60, 0,
            0, 0, 70, 0, 0, 0, 80, 1, 1, 1, 1, 1, 1,
        ]);

        let parsed = parse_tcp_packet(&packet).unwrap();
        assert_eq!(
            parsed.sack_blocks,
            vec![(10, 20), (30, 40), (50, 60), (70, 80)]
        );
    }

    #[test]
    fn test_reject_tcp_sack_option_with_invalid_block_length() {
        let mut packet = valid_tcp_packet();
        packet[13] = 0x10;
        packet[12] = 0x80;
        packet.extend_from_slice(&[5, 11, 0, 0, 0, 10, 0, 0, 0, 20, 1, 1]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_reject_tcp_sack_block_spanning_half_sequence_space() {
        let mut packet = valid_tcp_packet();
        packet[13] = 0x10;
        packet[12] = 0x80;
        packet.extend_from_slice(&[5, 10, 0, 0, 0, 0, 0x80, 0, 0, 0, 1, 1]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_reject_tcp_window_scale_with_invalid_length() {
        let mut packet = valid_tcp_packet();
        packet[12] = 0x60;
        packet.extend_from_slice(&[3, 2, 7, 0]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_parse_unknown_tcp_option_with_valid_length() {
        let mut packet = valid_tcp_packet();
        packet[12] = 0x60;
        packet.extend_from_slice(&[30, 2, 0, 0]);

        assert!(parse_tcp_packet(&packet).is_ok());
    }

    #[test]
    fn test_parse_tcp_end_of_options_padding() {
        let mut packet = valid_tcp_packet();
        packet[12] = 0x70;
        packet.extend_from_slice(&[2, 4, 0x05, 0xB4, 0, 0, 0, 0]);

        assert!(parse_tcp_packet(&packet).is_ok());
    }

    #[test]
    fn test_reject_tcp_option_length_smaller_than_two() {
        let mut packet = valid_tcp_packet();
        packet[12] = 0x60;
        packet.extend_from_slice(&[30, 1, 0, 0]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_reject_truncated_tcp_header_before_option_validation() {
        let mut packet = valid_tcp_packet();
        packet[12] = 0x60;
        packet.extend_from_slice(&[30, 0]);
        packet.truncate(22);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::TruncatedTcpHeader)
        );
    }

    #[test]
    fn test_reject_tcp_option_exceeding_header_boundary() {
        let mut packet = valid_tcp_packet();
        packet[12] = 0x60;
        packet.extend_from_slice(&[30, 5, 0, 0]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_reject_nonzero_tcp_option_padding_after_eol() {
        let mut packet = valid_tcp_packet();
        packet[12] = 0x60;
        packet.extend_from_slice(&[0, 1, 0, 0]);

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpOptions)
        );
    }

    #[test]
    fn test_reject_nonzero_tcp_reserved_bits() {
        let mut packet = valid_tcp_packet();
        packet[12] |= 0x02;

        assert_eq!(
            parse_tcp_packet(&packet),
            Err(PacketParseError::InvalidTcpFlags)
        );
    }

    #[test]
    fn test_reject_invalid_tcp_flag_combinations() {
        for flags in [0x03, 0x06, 0x05] {
            let mut packet = valid_tcp_packet();
            packet[13] = flags;

            assert_eq!(
                parse_tcp_packet(&packet),
                Err(PacketParseError::InvalidTcpFlags)
            );
        }
    }

    #[test]
    fn test_reject_packet_too_short() {
        let packet = vec![0x45; 10];

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::PacketTooShort)
        );
    }

    #[test]
    fn test_reject_invalid_ip_version() {
        let mut packet = valid_ipv4_packet();
        packet[0] = 0x65;

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidVersion)
        );
    }

    #[test]
    fn test_reject_invalid_header_length() {
        let mut packet = valid_ipv4_packet();
        packet[0] = 0x44;

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidHeaderLength)
        );
    }

    #[test]
    fn test_reject_invalid_total_length() {
        let mut packet = valid_ipv4_packet();
        packet[2] = 0x00;
        packet[3] = 0x10;

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidTotalLength)
        );
    }
    #[test]
    fn test_reject_header_length_exceeding_total_length() {
        let mut packet = valid_ipv4_packet();

        packet.resize(24, 0x00);
        packet[0] = 0x46; // IPv4 header length: 24 bytes
        packet[2] = 0x00;
        packet[3] = 0x14; // Total length: 20 bytes

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::InvalidTotalLength)
        );
    }
    #[test]
    fn test_reject_truncated_packet() {
        let mut packet = valid_ipv4_packet();
        packet[3] = 0x28;

        assert_eq!(
            parse_ipv4_packet(&packet),
            Err(PacketParseError::TruncatedPacket)
        );
    }
    fn valid_udp_packet() -> Vec<u8> {
        vec![
            0xC0, 0x00, // Source port: 49152
            0x00, 0x35, // Destination port: 53
            0x00, 0x10, // UDP length: 16 bytes
            0x12, 0x34, // Checksum
            0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, // Payload
        ]
    }

    #[test]
    fn test_parse_valid_udp_packet() {
        let packet = valid_udp_packet();
        let result = parse_udp_packet(&packet).unwrap();

        assert_eq!(result.source_port, 49152);
        assert_eq!(result.destination_port, 53);
        assert_eq!(result.length, 16);
        assert_eq!(result.checksum, 0x1234);
    }

    #[test]
    fn test_reject_truncated_udp_header() {
        let packet = vec![0x00; 7];

        assert_eq!(
            parse_udp_packet(&packet),
            Err(PacketParseError::TruncatedUdpHeader)
        );
    }

    #[test]
    fn test_reject_invalid_udp_length() {
        let mut packet = valid_udp_packet();
        packet[4] = 0x00;
        packet[5] = 0x07;

        assert_eq!(
            parse_udp_packet(&packet),
            Err(PacketParseError::InvalidUdpLength)
        );
    }

    #[test]
    fn test_reject_truncated_udp_packet() {
        let mut packet = valid_udp_packet();
        packet.truncate(12);

        assert_eq!(
            parse_udp_packet(&packet),
            Err(PacketParseError::TruncatedUdpPacket)
        );
    }
    fn valid_ipv4_tcp_packet() -> Vec<u8> {
        let mut packet = valid_ipv4_packet();
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[9] = 6;
        set_ipv4_checksum(&mut packet);
        packet.extend_from_slice(&valid_tcp_packet());
        set_tcp_ipv4_checksum(&mut packet);
        packet
    }

    fn valid_ipv4_udp_packet() -> Vec<u8> {
        let mut packet = valid_ipv4_packet();
        packet[2..4].copy_from_slice(&36u16.to_be_bytes());
        packet[9] = 17;
        set_ipv4_checksum(&mut packet);
        packet.extend_from_slice(&valid_udp_packet());
        set_udp_ipv4_checksum(&mut packet);
        packet
    }

    #[test]
    fn test_parse_ipv4_tcp_packet_metadata() {
        let packet = valid_ipv4_tcp_packet();
        let result = parse_ipv4_packet_metadata(&packet).unwrap();

        let expected = PacketMetadata::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            Protocol::Tcp,
            Some(49152),
            Some(443),
        )
        .with_tcp_flags(TcpFlags {
            syn: true,
            ack: true,
            fin: false,
            rst: false,
        })
        .with_tcp_sequence_numbers(1, 2)
        .with_tcp_payload_length(0)
        .with_tcp_window_size(64240);
        assert_eq!(result, expected);
    }

    #[test]
    fn test_reject_invalid_ipv4_tcp_checksum() {
        let mut packet = valid_ipv4_tcp_packet();
        packet[36] ^= 0x01;

        assert_eq!(
            parse_ipv4_packet_metadata(&packet),
            Err(PacketParseError::InvalidTcpChecksum)
        );
    }

    #[test]
    fn test_parse_ipv4_udp_packet_metadata() {
        let packet = valid_ipv4_udp_packet();
        let result = parse_ipv4_packet_metadata(&packet).unwrap();

        let expected = PacketMetadata::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            Protocol::Udp,
            Some(49152),
            Some(53),
        );

        assert_eq!(result, expected);
        assert_eq!(result.tcp_flags, None);
    }

    #[test]
    fn test_reject_invalid_ipv4_udp_checksum() {
        let mut packet = valid_ipv4_udp_packet();
        packet[26] ^= 0x01;

        assert_eq!(
            parse_ipv4_packet_metadata(&packet),
            Err(PacketParseError::InvalidUdpChecksum)
        );
    }

    #[test]
    fn test_accept_zero_ipv4_udp_checksum() {
        let mut packet = valid_ipv4_udp_packet();
        packet[26] = 0;
        packet[27] = 0;

        assert!(parse_ipv4_packet_metadata(&packet).is_ok());
    }

    #[test]
    fn test_reject_udp_length_mismatch_with_ipv4_payload() {
        let mut packet = valid_ipv4_udp_packet();

        // Claim an 8-byte UDP datagram while the IPv4 payload is 16 bytes.
        packet[24..26].copy_from_slice(&8u16.to_be_bytes());

        assert_eq!(
            parse_ipv4_packet_metadata(&packet),
            Err(PacketParseError::InvalidUdpLength)
        );
    }

    #[test]
    fn test_reject_fragmented_ipv4_packet_metadata() {
        let packet = fragmented_ipv4_packet(true, 0);

        assert_eq!(
            parse_ipv4_packet_metadata(&packet),
            Err(PacketParseError::FragmentedPacket)
        );
    }

    #[test]
    fn test_reject_unsupported_ipv4_protocol() {
        let mut packet = valid_ipv4_packet();
        packet[9] = 99;
        set_ipv4_checksum(&mut packet);

        assert_eq!(
            parse_ipv4_packet_metadata(&packet),
            Err(PacketParseError::UnsupportedProtocol(99))
        );
    }
}
