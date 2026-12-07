//! Bounded IPv4 and IPv6 fragment reassembly.
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::packet_parser::{
    parse_icmp_packet, parse_ipv6_payload, parse_tcp_packet, validate_ipv6_options,
};

pub const MAX_DATAGRAMS: usize = 256;
pub const MAX_FRAGMENTS_PER_DATAGRAM: usize = 64;
pub const MAX_TOTAL_FRAGMENTS: usize = 4096;
pub const MAX_REASSEMBLY_BYTES: usize = 4 * 1024 * 1024;
pub const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FragmentIngress {
    pub hook: u8,
    pub input_ifindex: u32,
    pub physical_input_ifindex: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReassemblyError {
    InvalidPacket,
    InvalidHeaderChecksum,
    InvalidOptions,
    InvalidFragment,
    FragmentedNeighborDiscovery,
    InconsistentHeader,
    InconsistentEcn,
    ConflictingFinalLength,
    Overlap,
    TooManyFragments,
    ResourceLimit,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReassemblyResult {
    Pending,
    Complete {
        packet_ids: Vec<u32>,
        packet: Vec<u8>,
    },
    Rejected {
        packet_ids: Vec<u32>,
        error: ReassemblyError,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Ipv4FragmentKey {
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    identification: u16,
    ingress: FragmentIngress,
}

#[derive(Debug)]
struct Ipv4Fragment {
    start: usize,
    end: usize,
    more: bool,
    payload: Vec<u8>,
    packet_id: u32,
}

#[derive(Debug)]
struct Ipv4Datagram {
    first_header: Option<Vec<u8>>,
    copied_options: Option<Vec<u8>>,
    dscp: Option<u8>,
    ecn_mask: u8,
    final_length: Option<usize>,
    fragments: Vec<Ipv4Fragment>,
    bytes: usize,
    created: Instant,
}

pub(crate) enum Ipv6FragmentIdentity {
    Identified(Ipv6FragmentKey, bool),
    NotFragment,
    Unidentifiable,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Ipv6FragmentKey {
    source: [u8; 16],
    destination: [u8; 16],
    identification: u32,
    ingress: FragmentIngress,
}

#[derive(Debug)]
struct Ipv6Fragment {
    start: usize,
    end: usize,
    more: bool,
    payload: Vec<u8>,
    packet_id: u32,
}

#[derive(Debug)]
struct Ipv6Datagram {
    unfragmentable_header: Vec<u8>,
    previous_next_header_offset: usize,
    fragment_next_header: u8,
    dscp: u8,
    ecn_mask: u8,
    final_length: Option<usize>,
    fragments: Vec<Ipv6Fragment>,
    bytes: usize,
    created: Instant,
}

#[derive(Debug, Default)]
pub struct FragmentReassembler {
    ipv4: HashMap<Ipv4FragmentKey, Ipv4Datagram>,
    ipv6: HashMap<Ipv6FragmentKey, Ipv6Datagram>,
    total_bytes: usize,
    total_fragments: usize,
}

struct ParsedIpv6Fragment<'a> {
    key: Ipv6FragmentKey,
    unfragmentable_header: &'a [u8],
    previous_next_header_offset: usize,
    fragment_next_header: u8,
    payload: &'a [u8],
    start: usize,
    end: usize,
    more: bool,
    dscp: u8,
    ecn: u8,
    atomic: bool,
}

struct ParsedIpv4Fragment<'a> {
    key: Ipv4FragmentKey,
    header: &'a [u8],
    payload: &'a [u8],
    start: usize,
    end: usize,
    more: bool,
    copied_options: Vec<u8>,
}

fn reassembled_ecn(ecn_mask: u8) -> Result<u8, ReassemblyError> {
    match ecn_mask {
        0b0001 => Ok(0),
        0b0010 => Ok(1),
        0b0100 => Ok(2),
        0b1000 | 0b1010 | 0b1100 => Ok(3),
        _ => Err(ReassemblyError::InconsistentEcn),
    }
}

fn set_ipv6_ecn(header: &mut [u8], ecn: u8) {
    let traffic_class = ((header[0] & 0x0f) << 4) | (header[1] >> 4);
    let updated = (traffic_class & 0xfc) | (ecn & 0x03);

    header[0] = (header[0] & 0xf0) | (updated >> 4);
    header[1] = (header[1] & 0x0f) | ((updated & 0x0f) << 4);
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, _) = header.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn parse_ipv4_options(options: &[u8], non_initial: bool) -> Result<Vec<u8>, ReassemblyError> {
    let mut offset = 0usize;
    let mut copied = Vec::new();

    while offset < options.len() {
        let kind = options[offset];

        match kind {
            0 => {
                if options[offset + 1..].iter().any(|byte| *byte != 0) {
                    return Err(ReassemblyError::InvalidOptions);
                }
                break;
            }
            1 => {
                offset += 1;
            }
            _ => {
                if offset + 1 >= options.len() {
                    return Err(ReassemblyError::InvalidOptions);
                }
                let length = usize::from(options[offset + 1]);
                if length < 2 || length > options.len() - offset {
                    return Err(ReassemblyError::InvalidOptions);
                }
                if kind & 0x80 != 0 {
                    copied.extend_from_slice(&options[offset..offset + length]);
                } else if non_initial {
                    return Err(ReassemblyError::InvalidOptions);
                }
                offset += length;
            }
        }
    }

    Ok(copied)
}

fn ipv6_fragment_identity(packet: &[u8], ingress: FragmentIngress) -> Ipv6FragmentIdentity {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return Ipv6FragmentIdentity::Unidentifiable;
    }

    let payload_length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload_length == 0 {
        return Ipv6FragmentIdentity::Unidentifiable;
    }

    let Some(packet_length) = 40usize.checked_add(payload_length) else {
        return Ipv6FragmentIdentity::Unidentifiable;
    };
    if packet_length > packet.len() {
        return Ipv6FragmentIdentity::Unidentifiable;
    }

    let packet = &packet[..packet_length];
    let mut next_header = packet[6];
    let mut offset = 40usize;
    let mut extension_count = 0usize;

    loop {
        if next_header == 44 {
            if offset.checked_add(8).is_none_or(|end| end > packet.len()) {
                return Ipv6FragmentIdentity::Unidentifiable;
            }

            let fragment_header = &packet[offset..offset + 8];
            let offset_flags = u16::from_be_bytes([fragment_header[2], fragment_header[3]]);
            let atomic = offset_flags & 0xfff9 == 0;

            return Ipv6FragmentIdentity::Identified(
                Ipv6FragmentKey {
                    source: packet[8..24].try_into().unwrap(),
                    destination: packet[24..40].try_into().unwrap(),
                    identification: u32::from_be_bytes(fragment_header[4..8].try_into().unwrap()),
                    ingress,
                },
                atomic,
            );
        }

        if !matches!(next_header, 0 | 43 | 60 | 51) {
            return if matches!(next_header, 6 | 17 | 50 | 58 | 59 | 132) {
                Ipv6FragmentIdentity::NotFragment
            } else {
                Ipv6FragmentIdentity::Unidentifiable
            };
        }

        extension_count += 1;
        if extension_count > 8 || offset.checked_add(2).is_none_or(|end| end > packet.len()) {
            return Ipv6FragmentIdentity::Unidentifiable;
        }

        let current_header = next_header;
        let following_header = packet[offset];
        let header_length = if current_header == 51 {
            (usize::from(packet[offset + 1]) + 2) * 4
        } else {
            (usize::from(packet[offset + 1]) + 1) * 8
        };

        if header_length < 8
            || offset
                .checked_add(header_length)
                .is_none_or(|end| end > packet.len())
        {
            return Ipv6FragmentIdentity::Unidentifiable;
        }

        next_header = following_header;
        offset += header_length;
    }
}

pub(crate) fn ipv6_fragment_candidate(
    packet: &[u8],
    ingress: FragmentIngress,
) -> Ipv6FragmentIdentity {
    ipv6_fragment_identity(packet, ingress)
}

fn parse_ipv6_fragment<'a>(
    packet: &'a [u8],
    ingress: FragmentIngress,
) -> Result<ParsedIpv6Fragment<'a>, ReassemblyError> {
    if packet.len() < 48 || packet[0] >> 4 != 6 {
        return Err(ReassemblyError::InvalidPacket);
    }

    let payload_length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let packet_length = 40usize
        .checked_add(payload_length)
        .ok_or(ReassemblyError::InvalidPacket)?;

    if payload_length == 0 || packet_length > packet.len() {
        return Err(ReassemblyError::InvalidPacket);
    }

    let packet = &packet[..packet_length];
    let mut next_header = packet[6];
    let mut offset = 40usize;
    let mut previous_next_header_offset = 6usize;
    let mut extension_count = 0usize;
    let mut seen_routing = false;
    let mut seen_authentication = false;

    while next_header != 44 {
        if !matches!(next_header, 0 | 43 | 60 | 51) {
            return Err(ReassemblyError::InvalidFragment);
        }

        if next_header == 0 && offset != 40 {
            return Err(ReassemblyError::InvalidFragment);
        }

        if next_header == 43 {
            if seen_routing || seen_authentication {
                return Err(ReassemblyError::InvalidFragment);
            }
            seen_routing = true;
        }

        if next_header == 51 {
            if seen_authentication {
                return Err(ReassemblyError::InvalidFragment);
            }
            seen_authentication = true;
        }

        extension_count += 1;
        if extension_count > 8 || offset.checked_add(2).is_none_or(|end| end > packet.len()) {
            return Err(ReassemblyError::InvalidFragment);
        }

        let current_header = next_header;
        let following_header = packet[offset];
        let header_length = if current_header == 51 {
            (usize::from(packet[offset + 1]) + 2)
                .checked_mul(4)
                .ok_or(ReassemblyError::InvalidFragment)?
        } else {
            (usize::from(packet[offset + 1]) + 1)
                .checked_mul(8)
                .ok_or(ReassemblyError::InvalidFragment)?
        };

        if header_length < 8 || header_length > packet.len() - offset {
            return Err(ReassemblyError::InvalidFragment);
        }

        if current_header == 0 || current_header == 60 {
            validate_ipv6_options(&packet[offset + 2..offset + header_length])
                .map_err(|_| ReassemblyError::InvalidOptions)?;
        }

        if current_header == 51
            && (header_length < 12 || packet[offset + 2] != 0 || packet[offset + 3] != 0)
        {
            return Err(ReassemblyError::InvalidFragment);
        }

        previous_next_header_offset = offset;
        next_header = following_header;
        offset += header_length;
    }

    if offset >= packet.len() {
        return Err(ReassemblyError::InvalidPacket);
    }

    if packet[offset] == 44 {
        return Err(ReassemblyError::InvalidFragment);
    }

    let fragment_header_offset = offset;
    if offset + 8 > packet.len() {
        return Err(ReassemblyError::InvalidPacket);
    }

    let fragment_header = &packet[offset..offset + 8];

    if fragment_header[1] != 0 {
        return Err(ReassemblyError::InvalidFragment);
    }

    let offset_flags = u16::from_be_bytes([fragment_header[2], fragment_header[3]]);
    if offset_flags & 0x0006 != 0 {
        return Err(ReassemblyError::InvalidFragment);
    }

    let start = usize::from((offset_flags & 0xfff8) >> 3) * 8;
    let more = offset_flags & 1 != 0;
    let payload = &packet[offset + 8..];

    if (more && (payload.is_empty() || !payload.len().is_multiple_of(8)))
        || (start != 0 && payload.is_empty())
    {
        return Err(ReassemblyError::InvalidFragment);
    }

    let end = start
        .checked_add(payload.len())
        .ok_or(ReassemblyError::InvalidFragment)?;

    let unfragmentable_payload_length = fragment_header_offset - 40;
    if unfragmentable_payload_length
        .checked_add(end)
        .is_none_or(|length| length > u16::MAX as usize)
    {
        return Err(ReassemblyError::InvalidFragment);
    }

    let traffic_class = ((packet[0] & 0x0f) << 4) | (packet[1] >> 4);
    let atomic = start == 0 && !more;

    Ok(ParsedIpv6Fragment {
        key: Ipv6FragmentKey {
            source: packet[8..24].try_into().unwrap(),
            destination: packet[24..40].try_into().unwrap(),
            identification: u32::from_be_bytes(fragment_header[4..8].try_into().unwrap()),
            ingress,
        },
        unfragmentable_header: &packet[..fragment_header_offset],
        previous_next_header_offset,
        fragment_next_header: fragment_header[0],
        payload,
        start,
        end,
        more,
        dscp: traffic_class >> 2,
        ecn: traffic_class & 0x03,
        atomic,
    })
}

fn is_ipv6_neighbor_discovery(packet: &[u8]) -> bool {
    let Ok(parsed) = parse_ipv6_payload(packet) else {
        return false;
    };

    if parsed.upper_layer_protocol != 58 {
        return false;
    }

    let Some(end) = 40usize.checked_add(parsed.payload_length) else {
        return false;
    };

    packet
        .get(parsed.transport_offset..end)
        .and_then(|payload| payload.first())
        .is_some_and(|message_type| matches!(*message_type, 133..=137))
}

fn validate_ipv6_first_fragment(parsed: &ParsedIpv6Fragment<'_>) -> Result<(), ReassemblyError> {
    let mut probe = parsed.unfragmentable_header.to_vec();
    let payload_length = probe
        .len()
        .checked_sub(40)
        .and_then(|length| length.checked_add(parsed.payload.len()))
        .ok_or(ReassemblyError::InvalidFragment)?;

    if payload_length > u16::MAX as usize {
        return Err(ReassemblyError::InvalidFragment);
    }

    probe[parsed.previous_next_header_offset] = parsed.fragment_next_header;
    probe[4..6].copy_from_slice(&(payload_length as u16).to_be_bytes());
    probe.extend_from_slice(parsed.payload);

    let ipv6 = parse_ipv6_payload(&probe).map_err(|_| ReassemblyError::InvalidFragment)?;
    let packet_end = 40usize
        .checked_add(ipv6.payload_length)
        .ok_or(ReassemblyError::InvalidFragment)?;
    let transport = probe
        .get(ipv6.transport_offset..packet_end)
        .ok_or(ReassemblyError::InvalidFragment)?;

    match ipv6.upper_layer_protocol {
        6 => {
            parse_tcp_packet(transport).map_err(|_| ReassemblyError::InvalidFragment)?;
        }
        17 => {
            if transport.len() < 8
                || u16::from_be_bytes([transport[4], transport[5]]) < 8
                || transport[6..8] == [0, 0]
            {
                return Err(ReassemblyError::InvalidFragment);
            }
        }
        58 => {
            parse_icmp_packet(transport).map_err(|_| ReassemblyError::InvalidFragment)?;
        }
        _ => return Err(ReassemblyError::InvalidFragment),
    }

    Ok(())
}

fn parse_ipv4_fragment<'a>(
    packet: &'a [u8],
    ingress: FragmentIngress,
) -> Result<ParsedIpv4Fragment<'a>, ReassemblyError> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return Err(ReassemblyError::InvalidPacket);
    }

    let header_length = usize::from(packet[0] & 0x0f) * 4;
    let total_length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));

    if !(20..=60).contains(&header_length)
        || header_length > packet.len()
        || total_length < header_length
        || total_length > packet.len()
    {
        return Err(ReassemblyError::InvalidPacket);
    }

    let header = &packet[..header_length];
    if ipv4_checksum(header) != 0 {
        return Err(ReassemblyError::InvalidHeaderChecksum);
    }

    let flags_offset = u16::from_be_bytes([packet[6], packet[7]]);
    if flags_offset & 0x8000 != 0 {
        return Err(ReassemblyError::InvalidFragment);
    }

    let offset_units = usize::from(flags_offset & 0x1fff);
    let more = flags_offset & 0x2000 != 0;
    let dont_fragment = flags_offset & 0x4000 != 0;

    if dont_fragment && (more || offset_units != 0) {
        return Err(ReassemblyError::InvalidFragment);
    }

    if !more && offset_units == 0 {
        return Err(ReassemblyError::InvalidFragment);
    }

    let payload = &packet[header_length..total_length];
    if payload.is_empty() || (more && !payload.len().is_multiple_of(8)) {
        return Err(ReassemblyError::InvalidFragment);
    }

    let start = offset_units
        .checked_mul(8)
        .ok_or(ReassemblyError::InvalidFragment)?;
    let end = start
        .checked_add(payload.len())
        .ok_or(ReassemblyError::InvalidFragment)?;

    if end > 65_515 {
        return Err(ReassemblyError::InvalidFragment);
    }

    let copied_options = parse_ipv4_options(&header[20..], offset_units != 0)?;

    Ok(ParsedIpv4Fragment {
        key: Ipv4FragmentKey {
            source: packet[12..16].try_into().unwrap(),
            destination: packet[16..20].try_into().unwrap(),
            protocol: packet[9],
            identification: u16::from_be_bytes([packet[4], packet[5]]),
            ingress,
        },
        header,
        payload,
        start,
        end,
        more,
        copied_options,
    })
}

impl FragmentReassembler {
    pub fn insert_ipv6(
        &mut self,
        packet: &[u8],
        packet_id: u32,
        ingress: FragmentIngress,
        now: Instant,
    ) -> ReassemblyResult {
        let parsed = match parse_ipv6_fragment(packet, ingress) {
            Ok(parsed) => parsed,
            Err(error) => {
                let mut packet_ids = match ipv6_fragment_identity(packet, ingress) {
                    Ipv6FragmentIdentity::Identified(key, false) => self.remove_ipv6_datagram(&key),
                    Ipv6FragmentIdentity::Identified(_, true)
                    | Ipv6FragmentIdentity::NotFragment
                    | Ipv6FragmentIdentity::Unidentifiable => Vec::new(),
                };

                packet_ids.push(packet_id);
                packet_ids.sort_unstable();
                packet_ids.dedup();

                return ReassemblyResult::Rejected { packet_ids, error };
            }
        };

        let key = parsed.key.clone();

        if parsed.start == 0
            && !parsed.atomic
            && let Err(error) = validate_ipv6_first_fragment(&parsed)
        {
            let mut packet_ids = self.remove_ipv6_datagram(&key);
            packet_ids.push(packet_id);
            packet_ids.sort_unstable();
            packet_ids.dedup();

            return ReassemblyResult::Rejected { packet_ids, error };
        }

        // RFC 6946: atomic fragments are processed independently.
        if parsed.atomic {
            let mut reconstructed = parsed.unfragmentable_header.to_vec();
            reconstructed[parsed.previous_next_header_offset] = parsed.fragment_next_header;

            let payload_length = reconstructed.len() - 40 + parsed.payload.len();

            if payload_length > u16::MAX as usize {
                return ReassemblyResult::Rejected {
                    packet_ids: vec![packet_id],
                    error: ReassemblyError::InvalidFragment,
                };
            }

            reconstructed[4..6].copy_from_slice(&(payload_length as u16).to_be_bytes());
            set_ipv6_ecn(&mut reconstructed, parsed.ecn);
            reconstructed.extend_from_slice(parsed.payload);

            if is_ipv6_neighbor_discovery(&reconstructed) {
                return ReassemblyResult::Rejected {
                    packet_ids: vec![packet_id],
                    error: ReassemblyError::FragmentedNeighborDiscovery,
                };
            }

            return ReassemblyResult::Complete {
                packet_ids: vec![packet_id],
                packet: reconstructed,
            };
        }

        if !self.ipv6.contains_key(&key) && self.ipv4.len() + self.ipv6.len() >= MAX_DATAGRAMS {
            return ReassemblyResult::Rejected {
                packet_ids: vec![packet_id],
                error: ReassemblyError::ResourceLimit,
            };
        }

        let mut failure = None;
        let mut added_bytes = 0usize;

        {
            let datagram = self
                .ipv6
                .entry(key.clone())
                .or_insert_with(|| Ipv6Datagram {
                    unfragmentable_header: parsed.unfragmentable_header.to_vec(),
                    previous_next_header_offset: parsed.previous_next_header_offset,
                    fragment_next_header: parsed.fragment_next_header,
                    dscp: parsed.dscp,
                    ecn_mask: 0,
                    final_length: None,
                    fragments: Vec::new(),
                    bytes: 0,
                    created: now,
                });

            if datagram.dscp != parsed.dscp {
                failure = Some(ReassemblyError::InconsistentHeader);
            }

            if failure.is_none() {
                datagram.ecn_mask |= 1 << parsed.ecn;
            }

            if failure.is_none()
                && let Some(final_length) = datagram.final_length
                && parsed.end > final_length
            {
                failure = Some(ReassemblyError::ConflictingFinalLength);
            }

            if failure.is_none() && !parsed.more {
                if datagram
                    .final_length
                    .is_some_and(|length| length != parsed.end)
                    || datagram
                        .fragments
                        .iter()
                        .any(|fragment| fragment.end > parsed.end)
                {
                    failure = Some(ReassemblyError::ConflictingFinalLength);
                } else {
                    datagram.final_length = Some(parsed.end);
                }
            }

            let mut duplicate = false;

            if failure.is_none() {
                for existing in &datagram.fragments {
                    if existing.start == parsed.start && existing.end == parsed.end {
                        if existing.more == parsed.more
                            && existing.payload.as_slice() == parsed.payload
                        {
                            duplicate = true;
                            break;
                        }

                        failure = Some(ReassemblyError::Overlap);
                        break;
                    }

                    if parsed.start < existing.end && existing.start < parsed.end {
                        failure = Some(ReassemblyError::Overlap);
                        break;
                    }
                }
            }

            if failure.is_none() && datagram.fragments.len() >= MAX_FRAGMENTS_PER_DATAGRAM {
                failure = Some(ReassemblyError::TooManyFragments);
            }

            if failure.is_none() && self.total_fragments >= MAX_TOTAL_FRAGMENTS {
                failure = Some(ReassemblyError::ResourceLimit);
            }

            if failure.is_none() && !duplicate {
                if self.total_bytes.saturating_add(parsed.payload.len()) > MAX_REASSEMBLY_BYTES {
                    failure = Some(ReassemblyError::ResourceLimit);
                } else {
                    added_bytes = parsed.payload.len();
                    datagram.bytes += added_bytes;
                }
            }

            if failure.is_none() {
                // Retain the per-fragment headers supplied by offset zero.
                // A duplicate must not replace the first accepted header.
                if parsed.start == 0 && !duplicate {
                    datagram.unfragmentable_header = parsed.unfragmentable_header.to_vec();
                    datagram.previous_next_header_offset = parsed.previous_next_header_offset;
                    datagram.fragment_next_header = parsed.fragment_next_header;
                }

                datagram.fragments.push(Ipv6Fragment {
                    start: parsed.start,
                    end: parsed.end,
                    more: parsed.more,
                    payload: if duplicate {
                        Vec::new()
                    } else {
                        parsed.payload.to_vec()
                    },
                    packet_id,
                });
            }
        }

        if let Some(error) = failure {
            let mut packet_ids = self.remove_ipv6_datagram(&key);
            packet_ids.push(packet_id);
            packet_ids.sort_unstable();
            packet_ids.dedup();

            return ReassemblyResult::Rejected { packet_ids, error };
        }

        self.total_bytes += added_bytes;
        self.total_fragments += 1;

        let complete = self.ipv6.get(&key).is_some_and(|datagram| {
            let Some(final_length) = datagram.final_length else {
                return false;
            };

            let mut ranges: Vec<_> = datagram.fragments.iter().collect();
            ranges.sort_by_key(|fragment| (fragment.start, fragment.end));

            let mut cursor = 0usize;

            for fragment in ranges {
                if fragment.start == cursor {
                    cursor = fragment.end;
                } else if fragment.end <= cursor {
                    continue;
                } else {
                    return false;
                }
            }

            cursor == final_length
        });

        if !complete {
            return ReassemblyResult::Pending;
        }

        let datagram = self
            .ipv6
            .remove(&key)
            .expect("completed IPv6 datagram exists");

        self.total_bytes = self.total_bytes.saturating_sub(datagram.bytes);
        self.total_fragments = self
            .total_fragments
            .saturating_sub(datagram.fragments.len());

        let ecn = match reassembled_ecn(datagram.ecn_mask) {
            Ok(ecn) => ecn,
            Err(error) => {
                let mut packet_ids: Vec<_> = datagram
                    .fragments
                    .iter()
                    .map(|fragment| fragment.packet_id)
                    .collect();
                packet_ids.sort_unstable();
                packet_ids.dedup();

                return ReassemblyResult::Rejected { packet_ids, error };
            }
        };

        let final_length = datagram
            .final_length
            .expect("complete IPv6 datagram has final length");

        let mut fragments: Vec<_> = datagram.fragments.iter().collect();
        fragments.sort_by_key(|fragment| (fragment.start, fragment.end));

        let mut payload = Vec::with_capacity(final_length);
        let mut cursor = 0usize;

        for fragment in fragments {
            if fragment.start == cursor {
                payload.extend_from_slice(&fragment.payload);
                cursor = fragment.end;
            }
        }

        let mut reconstructed = datagram.unfragmentable_header;
        reconstructed[datagram.previous_next_header_offset] = datagram.fragment_next_header;

        let payload_length = reconstructed.len() - 40 + payload.len();

        if payload_length > u16::MAX as usize {
            let mut packet_ids: Vec<_> = datagram
                .fragments
                .iter()
                .map(|fragment| fragment.packet_id)
                .collect();
            packet_ids.sort_unstable();
            packet_ids.dedup();

            return ReassemblyResult::Rejected {
                packet_ids,
                error: ReassemblyError::InvalidFragment,
            };
        }

        reconstructed[4..6].copy_from_slice(&(payload_length as u16).to_be_bytes());
        set_ipv6_ecn(&mut reconstructed, ecn);
        reconstructed.extend_from_slice(&payload);

        let mut packet_ids: Vec<_> = datagram
            .fragments
            .iter()
            .map(|fragment| fragment.packet_id)
            .collect();
        packet_ids.sort_unstable();
        packet_ids.dedup();

        if is_ipv6_neighbor_discovery(&reconstructed) {
            return ReassemblyResult::Rejected {
                packet_ids,
                error: ReassemblyError::FragmentedNeighborDiscovery,
            };
        }

        ReassemblyResult::Complete {
            packet_ids,
            packet: reconstructed,
        }
    }

    fn remove_ipv6_datagram(&mut self, key: &Ipv6FragmentKey) -> Vec<u32> {
        let Some(datagram) = self.ipv6.remove(key) else {
            return Vec::new();
        };

        self.total_bytes = self.total_bytes.saturating_sub(datagram.bytes);
        self.total_fragments = self
            .total_fragments
            .saturating_sub(datagram.fragments.len());

        datagram
            .fragments
            .into_iter()
            .map(|fragment| fragment.packet_id)
            .collect()
    }

    pub fn insert_ipv4(
        &mut self,
        packet: &[u8],
        packet_id: u32,
        ingress: FragmentIngress,
        now: Instant,
    ) -> ReassemblyResult {
        let parsed = match parse_ipv4_fragment(packet, ingress) {
            Ok(parsed) => parsed,
            Err(error) => {
                let mut packet_ids = if packet.len() >= 20 && packet[0] >> 4 == 4 {
                    let key = Ipv4FragmentKey {
                        source: packet[12..16].try_into().unwrap(),
                        destination: packet[16..20].try_into().unwrap(),
                        protocol: packet[9],
                        identification: u16::from_be_bytes([packet[4], packet[5]]),
                        ingress,
                    };
                    self.remove_ipv4_datagram(&key)
                } else {
                    Vec::new()
                };

                packet_ids.push(packet_id);
                packet_ids.sort_unstable();
                packet_ids.dedup();

                return ReassemblyResult::Rejected { packet_ids, error };
            }
        };

        let key = parsed.key.clone();

        if !self.ipv4.contains_key(&key) && self.ipv4.len() + self.ipv6.len() >= MAX_DATAGRAMS {
            return ReassemblyResult::Rejected {
                packet_ids: vec![packet_id],
                error: ReassemblyError::ResourceLimit,
            };
        }

        let mut failure = None;
        let mut added_bytes = 0usize;
        let mut added_fragments = 0usize;
        let mut duplicate_fragment = false;

        {
            let datagram = self
                .ipv4
                .entry(key.clone())
                .or_insert_with(|| Ipv4Datagram {
                    first_header: None,
                    copied_options: None,
                    dscp: None,
                    ecn_mask: 0,
                    final_length: None,
                    fragments: Vec::new(),
                    bytes: 0,
                    created: now,
                });

            let fragment_dscp = parsed.header[1] >> 2;
            let fragment_ecn = parsed.header[1] & 0x03;

            if datagram.dscp.is_some_and(|dscp| dscp != fragment_dscp) {
                failure = Some(ReassemblyError::InconsistentHeader);
            } else if datagram.dscp.is_none() {
                datagram.dscp = Some(fragment_dscp);
            }

            if failure.is_none() {
                datagram.ecn_mask |= 1 << fragment_ecn;
            }

            if failure.is_none()
                && datagram
                    .copied_options
                    .as_ref()
                    .is_some_and(|options| options.as_slice() != parsed.copied_options.as_slice())
            {
                failure = Some(ReassemblyError::InconsistentHeader);
            } else if datagram.copied_options.is_none() {
                datagram.copied_options = Some(parsed.copied_options.clone());
            }

            if failure.is_none() && parsed.start == 0 {
                if let Some(existing) = &datagram.first_header {
                    let mut old = existing.clone();
                    let mut new = parsed.header.to_vec();

                    for header in [&mut old, &mut new] {
                        header[1] = 0;
                        header[2..4].fill(0);
                        header[6..8].fill(0);
                        header[8] = 0;
                        header[10..12].fill(0);
                    }

                    if old != new {
                        failure = Some(ReassemblyError::InconsistentHeader);
                    }
                } else {
                    datagram.first_header = Some(parsed.header.to_vec());
                }
            }

            if failure.is_none()
                && let Some(final_length) = datagram.final_length
                && parsed.end > final_length
            {
                failure = Some(ReassemblyError::ConflictingFinalLength);
            }

            if failure.is_none() && !parsed.more {
                if datagram
                    .final_length
                    .is_some_and(|length| length != parsed.end)
                    || datagram
                        .fragments
                        .iter()
                        .any(|fragment| fragment.end > parsed.end)
                {
                    failure = Some(ReassemblyError::ConflictingFinalLength);
                } else {
                    datagram.final_length = Some(parsed.end);
                }
            }

            let mut duplicate = false;

            if failure.is_none() {
                for existing in &datagram.fragments {
                    let exact_duplicate = existing.start == parsed.start
                        && existing.end == parsed.end
                        && existing.more == parsed.more
                        && existing.payload.as_slice() == parsed.payload;

                    if exact_duplicate {
                        duplicate = true;
                        duplicate_fragment = true;
                        break;
                    }

                    if parsed.start < existing.end && existing.start < parsed.end {
                        failure = Some(ReassemblyError::Overlap);
                        break;
                    }
                }
            }

            if failure.is_none() && datagram.fragments.len() >= MAX_FRAGMENTS_PER_DATAGRAM {
                failure = Some(ReassemblyError::TooManyFragments);
            }

            if failure.is_none() && self.total_fragments >= MAX_TOTAL_FRAGMENTS {
                failure = Some(ReassemblyError::ResourceLimit);
            }

            if failure.is_none() && !duplicate {
                if self.total_bytes.saturating_add(parsed.payload.len()) > MAX_REASSEMBLY_BYTES {
                    failure = Some(ReassemblyError::ResourceLimit);
                } else {
                    added_bytes = parsed.payload.len();
                    datagram.bytes += added_bytes;
                }
            }

            if failure.is_none() {
                datagram.fragments.push(Ipv4Fragment {
                    start: parsed.start,
                    end: parsed.end,
                    more: parsed.more,
                    payload: if duplicate_fragment {
                        Vec::new()
                    } else {
                        parsed.payload.to_vec()
                    },
                    packet_id,
                });
                added_fragments = 1;
            }
        }

        if let Some(error) = failure {
            let packet_ids = self.remove_ipv4_datagram(&key);
            let mut packet_ids = packet_ids;
            packet_ids.push(packet_id);
            packet_ids.sort_unstable();
            packet_ids.dedup();

            return ReassemblyResult::Rejected { packet_ids, error };
        }

        self.total_bytes += added_bytes;
        self.total_fragments += added_fragments;

        let complete = self.ipv4.get(&key).is_some_and(|datagram| {
            let Some(final_length) = datagram.final_length else {
                return false;
            };

            if datagram.first_header.is_none() {
                return false;
            }

            let mut ranges: Vec<_> = datagram.fragments.iter().collect();
            ranges.sort_by_key(|fragment| (fragment.start, fragment.end));

            let mut cursor = 0usize;
            for fragment in ranges {
                if fragment.start == cursor {
                    cursor = fragment.end;
                } else if fragment.end <= cursor {
                    continue;
                } else {
                    return false;
                }
            }

            cursor == final_length
        });

        if !complete {
            return ReassemblyResult::Pending;
        }

        let datagram = self.ipv4.remove(&key).expect("completed datagram exists");
        self.total_bytes = self.total_bytes.saturating_sub(datagram.bytes);
        self.total_fragments = self
            .total_fragments
            .saturating_sub(datagram.fragments.len());

        let mut fragments: Vec<_> = datagram.fragments.iter().collect();
        fragments.sort_by_key(|fragment| (fragment.start, fragment.end));

        let final_length = datagram
            .final_length
            .expect("complete datagram has final length");
        let mut payload = Vec::with_capacity(final_length);
        let mut cursor = 0usize;

        for fragment in fragments {
            if fragment.start == cursor {
                payload.extend_from_slice(&fragment.payload);
                cursor = fragment.end;
            }
        }

        let mut reconstructed = datagram
            .first_header
            .expect("complete datagram has first header");

        let ecn = match datagram.ecn_mask {
            0b0001 => 0,
            0b0010 => 1,
            0b0100 => 2,
            0b1000 | 0b1010 | 0b1100 => 3,
            _ => {
                let mut packet_ids: Vec<_> = datagram
                    .fragments
                    .iter()
                    .map(|fragment| fragment.packet_id)
                    .collect();
                packet_ids.sort_unstable();
                packet_ids.dedup();

                return ReassemblyResult::Rejected {
                    packet_ids,
                    error: ReassemblyError::InconsistentEcn,
                };
            }
        };

        reconstructed[1] = (reconstructed[1] & 0xfc) | ecn;
        let total_length = reconstructed.len() + payload.len();

        if total_length > u16::MAX as usize {
            let mut packet_ids: Vec<_> = datagram
                .fragments
                .iter()
                .map(|fragment| fragment.packet_id)
                .collect();
            packet_ids.sort_unstable();
            packet_ids.dedup();

            return ReassemblyResult::Rejected {
                packet_ids,
                error: ReassemblyError::InvalidFragment,
            };
        }

        reconstructed[2..4].copy_from_slice(&(total_length as u16).to_be_bytes());
        reconstructed[6..8].copy_from_slice(&0u16.to_be_bytes());
        reconstructed[10..12].fill(0);
        let checksum = ipv4_checksum(&reconstructed);
        reconstructed[10..12].copy_from_slice(&checksum.to_be_bytes());
        reconstructed.extend_from_slice(&payload);

        let mut packet_ids: Vec<_> = datagram
            .fragments
            .iter()
            .map(|fragment| fragment.packet_id)
            .collect();
        packet_ids.sort_unstable();
        packet_ids.dedup();

        ReassemblyResult::Complete {
            packet_ids,
            packet: reconstructed,
        }
    }

    fn remove_ipv4_datagram(&mut self, key: &Ipv4FragmentKey) -> Vec<u32> {
        let Some(datagram) = self.ipv4.remove(key) else {
            return Vec::new();
        };

        self.total_bytes = self.total_bytes.saturating_sub(datagram.bytes);
        self.total_fragments = self
            .total_fragments
            .saturating_sub(datagram.fragments.len());

        datagram
            .fragments
            .into_iter()
            .map(|fragment| fragment.packet_id)
            .collect()
    }

    pub fn expire(&mut self, now: Instant) -> Vec<Vec<u32>> {
        self.expire_with_ipv6_count(now).0
    }

    pub fn expire_with_ipv6_count(&mut self, now: Instant) -> (Vec<Vec<u32>>, usize) {
        let expired_ipv4: Vec<_> = self
            .ipv4
            .iter()
            .filter(|(_, datagram)| {
                now.saturating_duration_since(datagram.created) >= REASSEMBLY_TIMEOUT
            })
            .map(|(key, _)| key.clone())
            .collect();

        let expired_ipv6: Vec<_> = self
            .ipv6
            .iter()
            .filter(|(_, datagram)| {
                now.saturating_duration_since(datagram.created) >= REASSEMBLY_TIMEOUT
            })
            .map(|(key, _)| key.clone())
            .collect();

        let mut expired_packets = Vec::new();
        let expired_ipv6_count = expired_ipv6.len();

        for key in expired_ipv4 {
            let packet_ids = self.remove_ipv4_datagram(&key);
            if !packet_ids.is_empty() {
                expired_packets.push(packet_ids);
            }
        }

        for key in expired_ipv6 {
            let packet_ids = self.remove_ipv6_datagram(&key);
            if !packet_ids.is_empty() {
                expired_packets.push(packet_ids);
            }
        }

        (expired_packets, expired_ipv6_count)
    }

    pub fn buffered_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn datagram_count(&self) -> usize {
        self.ipv4.len() + self.ipv6.len()
    }

    pub fn ipv6_datagram_count(&self) -> usize {
        self.ipv6.len()
    }

    pub fn fragment_count(&self) -> usize {
        self.total_fragments
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fragment(
        identification: u16,
        offset_units: u16,
        more: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut packet = vec![0u8; 20 + payload.len()];
        packet[0] = 0x45;
        let total_length = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_length.to_be_bytes());
        packet[4..6].copy_from_slice(&identification.to_be_bytes());

        let mut flags_offset = offset_units & 0x1fff;
        if more {
            flags_offset |= 0x2000;
        }
        packet[6..8].copy_from_slice(&flags_offset.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 10, 10, 10]);
        packet[16..20].copy_from_slice(&[10, 10, 10, 20]);
        packet[20..].copy_from_slice(payload);

        let checksum = ipv4_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    fn make_ipv6_fragment(
        identification: u32,
        offset_units: u16,
        more: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut packet = vec![0u8; 48 + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[6] = 44;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet[24..40].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet[40] = 17;
        let mut offset_flags = offset_units << 3;
        if more {
            offset_flags |= 1;
        }
        packet[42..44].copy_from_slice(&offset_flags.to_be_bytes());
        packet[44..48].copy_from_slice(&identification.to_be_bytes());
        packet[48..].copy_from_slice(payload);
        packet
    }

    fn set_ds_field(packet: &mut [u8], value: u8) {
        packet[1] = value;
        packet[10..12].fill(0);
        let checksum = ipv4_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    }

    fn set_ttl(packet: &mut [u8], ttl: u8) {
        packet[8] = ttl;
        packet[10..12].fill(0);
        let checksum = ipv4_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    }

    fn ingress() -> FragmentIngress {
        FragmentIngress {
            hook: 1,
            input_ifindex: 9,
            physical_input_ifindex: 0,
        }
    }

    #[test]
    fn reassembles_ipv6_fragments_arriving_out_of_order() {
        let mut reassembler = FragmentReassembler::default();
        let ingress = ingress();
        let now = Instant::now();

        let second = make_ipv6_fragment(500, 1, false, b"abcd");
        let first = make_ipv6_fragment(500, 0, true, b"12345678");

        assert_eq!(
            reassembler.insert_ipv6(&second, 102, ingress, now),
            ReassemblyResult::Pending
        );

        let result = reassembler.insert_ipv6(&first, 101, ingress, now);

        match result {
            ReassemblyResult::Complete { packet_ids, packet } => {
                assert_eq!(packet_ids, vec![101, 102]);
                assert_eq!(packet[6], 17);
                assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 12);
                assert_eq!(&packet[40..], b"12345678abcd");
                assert_eq!(packet.len(), 52);
            }
            other => panic!("expected complete IPv6 datagram, got {other:?}"),
        }

        assert_eq!(reassembler.buffered_bytes(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.datagram_count(), 0);
    }

    #[test]
    fn reassembles_ipv6_fragments_with_different_pre_fragment_headers_and_next_headers() {
        let mut reassembler = FragmentReassembler::default();
        let ingress = ingress();
        let now = Instant::now();

        let original_first = make_ipv6_fragment(502, 0, true, b"12345678");
        let mut first = Vec::with_capacity(original_first.len() + 8);
        first.extend_from_slice(&original_first[..40]);
        first[6] = 60;
        first[4..6].copy_from_slice(&24u16.to_be_bytes());
        first.extend_from_slice(&[44, 0, 0, 0, 0, 0, 0, 0]);
        first.extend_from_slice(&original_first[40..]);

        let mut second = make_ipv6_fragment(502, 1, false, b"abcd");
        second[40] = 6;

        assert_eq!(
            reassembler.insert_ipv6(&second, 202, ingress, now),
            ReassemblyResult::Pending
        );

        let result = reassembler.insert_ipv6(&first, 201, ingress, now);

        match result {
            ReassemblyResult::Complete { packet_ids, packet } => {
                assert_eq!(packet_ids, vec![201, 202]);
                assert_eq!(packet[6], 60);
                assert_eq!(packet[40], 17);
                assert_eq!(&packet[48..], b"12345678abcd");
                assert_eq!(packet.len(), 60);
                assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 20);
            }
            other => panic!("expected complete IPv6 datagram, got {other:?}"),
        }

        assert_eq!(reassembler.buffered_bytes(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.datagram_count(), 0);
    }

    #[test]
    fn reassembles_ipv6_fragments_with_different_headers_when_first_arrives_first() {
        let mut reassembler = FragmentReassembler::default();
        let ingress = ingress();
        let now = Instant::now();

        let original_first = make_ipv6_fragment(503, 0, true, b"12345678");
        let mut first = Vec::with_capacity(original_first.len() + 8);
        first.extend_from_slice(&original_first[..40]);
        first[6] = 60;
        first[4..6].copy_from_slice(&24u16.to_be_bytes());
        first.extend_from_slice(&[44, 0, 0, 0, 0, 0, 0, 0]);
        first.extend_from_slice(&original_first[40..]);

        let mut second = make_ipv6_fragment(503, 1, false, b"abcd");
        second[40] = 6;

        assert_eq!(
            reassembler.insert_ipv6(&first, 203, ingress, now),
            ReassemblyResult::Pending
        );

        match reassembler.insert_ipv6(&second, 204, ingress, now) {
            ReassemblyResult::Complete { packet_ids, packet } => {
                assert_eq!(packet_ids, vec![203, 204]);
                assert_eq!(packet[6], 60);
                assert_eq!(packet[40], 17);
                assert_eq!(&packet[48..], b"12345678abcd");
                assert_eq!(packet.len(), 60);
                assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 20);
            }
            other => panic!("expected complete IPv6 datagram, got {other:?}"),
        }

        assert_eq!(reassembler.buffered_bytes(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.datagram_count(), 0);
    }

    #[test]
    fn rejects_ipv6_first_fragment_with_incomplete_extension_header() {
        let mut reassembler = FragmentReassembler::default();
        let now = Instant::now();

        let mut later = make_ipv6_fragment(504, 1, false, &[0; 8]);
        later[40] = 60;
        assert_eq!(
            reassembler.insert_ipv6(&later, 205, ingress(), now),
            ReassemblyResult::Pending
        );

        let mut first = make_ipv6_fragment(504, 0, true, &[6, 1, 0, 0, 0, 0, 0, 0]);
        first[40] = 60;

        assert_eq!(
            reassembler.insert_ipv6(&first, 206, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![205, 206],
                error: ReassemblyError::InvalidFragment,
            }
        );
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn rejects_ipv6_first_fragment_with_incomplete_tcp_header() {
        let mut reassembler = FragmentReassembler::default();
        let now = Instant::now();

        let mut later = make_ipv6_fragment(505, 2, false, &[0; 4]);
        later[40] = 6;
        assert_eq!(
            reassembler.insert_ipv6(&later, 207, ingress(), now),
            ReassemblyResult::Pending
        );

        let mut tcp_prefix = [0u8; 16];
        tcp_prefix[12] = 0x50;
        let mut first = make_ipv6_fragment(505, 0, true, &tcp_prefix);
        first[40] = 6;

        assert_eq!(
            reassembler.insert_ipv6(&first, 208, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![207, 208],
                error: ReassemblyError::InvalidFragment,
            }
        );
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn accepts_ipv6_first_fragment_with_complete_udp_header() {
        let mut reassembler = FragmentReassembler::default();
        let now = Instant::now();

        let mut udp_header = [0u8; 8];
        udp_header[0..2].copy_from_slice(&1000u16.to_be_bytes());
        udp_header[2..4].copy_from_slice(&2000u16.to_be_bytes());
        udp_header[4..6].copy_from_slice(&16u16.to_be_bytes());
        udp_header[6..8].copy_from_slice(&1u16.to_be_bytes());

        let mut first = make_ipv6_fragment(506, 0, true, &udp_header);
        first[40] = 17;
        assert_eq!(
            reassembler.insert_ipv6(&first, 209, ingress(), now),
            ReassemblyResult::Pending
        );

        let mut later = make_ipv6_fragment(506, 1, false, b"12345678");
        later[40] = 17;

        match reassembler.insert_ipv6(&later, 210, ingress(), now) {
            ReassemblyResult::Complete { packet_ids, packet } => {
                assert_eq!(packet_ids, vec![209, 210]);
                assert_eq!(packet[6], 17);
                assert_eq!(&packet[40..48], &udp_header);
                assert_eq!(&packet[48..], b"12345678");
            }
            other => panic!("expected complete IPv6 datagram, got {other:?}"),
        }
    }

    #[test]
    fn processes_ipv6_atomic_fragment_without_caching() {
        let mut reassembler = FragmentReassembler::default();
        let packet = make_ipv6_fragment(501, 0, false, b"atomic");

        let result = reassembler.insert_ipv6(&packet, 103, ingress(), Instant::now());

        match result {
            ReassemblyResult::Complete { packet_ids, packet } => {
                assert_eq!(packet_ids, vec![103]);
                assert_eq!(packet[6], 17);
                assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 6);
                assert_eq!(&packet[40..], b"atomic");
                assert_eq!(packet.len(), 46);
            }
            other => panic!("expected atomic IPv6 completion, got {other:?}"),
        }

        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn rejects_fragmented_neighbor_solicitation_after_reassembly() {
        let mut reassembler = FragmentReassembler::default();
        let now = Instant::now();

        let mut message = [0u8; 24];
        message[0] = 135;
        message[8..24].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        let mut first = make_ipv6_fragment(900, 0, true, &message[..16]);
        let mut second = make_ipv6_fragment(900, 2, false, &message[16..]);
        first[40] = 58;
        second[40] = 58;

        assert_eq!(
            reassembler.insert_ipv6(&second, 902, ingress(), now),
            ReassemblyResult::Pending
        );

        assert_eq!(
            reassembler.insert_ipv6(&first, 901, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![901, 902],
                error: ReassemblyError::FragmentedNeighborDiscovery,
            }
        );

        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn rejects_fragmented_neighbor_solicitation_after_destination_options() {
        let mut reassembler = FragmentReassembler::default();
        let now = Instant::now();

        let mut payload = [0u8; 32];
        payload[0] = 58;
        payload[8] = 135;
        payload[16..32].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        let mut first = make_ipv6_fragment(902, 0, true, &payload[..16]);
        let mut second = make_ipv6_fragment(902, 2, false, &payload[16..]);
        first[40] = 60;
        second[40] = 60;

        assert_eq!(
            reassembler.insert_ipv6(&first, 904, ingress(), now),
            ReassemblyResult::Pending
        );

        assert_eq!(
            reassembler.insert_ipv6(&second, 905, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![904, 905],
                error: ReassemblyError::FragmentedNeighborDiscovery,
            }
        );

        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn rejects_atomic_neighbor_solicitation_fragment() {
        let mut reassembler = FragmentReassembler::default();

        let mut message = vec![0u8; 24];
        message[0] = 135;
        message[8..24].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        let mut packet = make_ipv6_fragment(901, 0, false, &message);
        packet[40] = 58;

        assert_eq!(
            reassembler.insert_ipv6(&packet, 903, ingress(), Instant::now()),
            ReassemblyResult::Rejected {
                packet_ids: vec![903],
                error: ReassemblyError::FragmentedNeighborDiscovery,
            }
        );

        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn classifies_ipv6_fragment_identity_safely() {
        let fragment = make_ipv6_fragment(0x1234_5678, 0, true, b"12345678");

        assert!(matches!(
            ipv6_fragment_candidate(&fragment, ingress()),
            Ipv6FragmentIdentity::Identified(ref key, false)
                if key.identification == 0x1234_5678
        ));

        let mut ordinary = vec![0u8; 44];
        ordinary[0] = 0x60;
        ordinary[4..6].copy_from_slice(&4u16.to_be_bytes());
        ordinary[6] = 6;
        ordinary[40..44].copy_from_slice(b"DATA");

        assert!(matches!(
            ipv6_fragment_candidate(&ordinary, ingress()),
            Ipv6FragmentIdentity::NotFragment
        ));

        let mut truncated_extension = vec![0u8; 48];
        truncated_extension[0] = 0x60;
        truncated_extension[4..6].copy_from_slice(&8u16.to_be_bytes());
        truncated_extension[6] = 60;
        truncated_extension[40] = 44;
        truncated_extension[41] = 1;

        assert!(matches!(
            ipv6_fragment_candidate(&truncated_extension, ingress()),
            Ipv6FragmentIdentity::Unidentifiable
        ));

        let mut unsupported_header = ordinary.clone();
        unsupported_header[6] = 135;

        assert!(matches!(
            ipv6_fragment_candidate(&unsupported_header, ingress()),
            Ipv6FragmentIdentity::Unidentifiable
        ));
    }

    #[test]
    fn parses_ipv6_fragment_header_and_payload() {
        let packet = make_ipv6_fragment(0x1234_5678, 2, true, b"12345678");
        let parsed = parse_ipv6_fragment(&packet, ingress()).unwrap();

        assert_eq!(parsed.key.identification, 0x1234_5678);
        assert_eq!(parsed.fragment_next_header, 17);
        assert_eq!(parsed.start, 16);
        assert_eq!(parsed.end, 24);
        assert!(parsed.more);
        assert!(!parsed.atomic);
        assert_eq!(parsed.previous_next_header_offset, 6);
        assert_eq!(parsed.unfragmentable_header.len(), 40);
        assert_eq!(parsed.payload, b"12345678");
    }

    #[test]
    fn parses_ipv6_fragment_after_destination_options_header() {
        let original = make_ipv6_fragment(0x1122_3344, 0, true, b"12345678");
        let mut packet = Vec::with_capacity(original.len() + 8);
        packet.extend_from_slice(&original[..40]);
        packet[6] = 60;
        packet[4..6].copy_from_slice(&((16 + 8) as u16).to_be_bytes());

        packet.extend_from_slice(&[44, 0, 1, 4, 0, 0, 0, 0]);
        packet.extend_from_slice(&original[40..]);

        let parsed = parse_ipv6_fragment(&packet, ingress()).unwrap();

        assert_eq!(parsed.previous_next_header_offset, 40);
        assert_eq!(parsed.unfragmentable_header.len(), 48);
        assert_eq!(parsed.fragment_next_header, 17);
        assert_eq!(parsed.payload, b"12345678");
    }

    #[test]
    fn identifies_ipv6_atomic_fragment() {
        let packet = make_ipv6_fragment(0x8765_4321, 0, false, b"DATA");
        let parsed = parse_ipv6_fragment(&packet, ingress()).unwrap();

        assert_eq!(parsed.start, 0);
        assert!(!parsed.more);
        assert!(parsed.atomic);
        assert_eq!(parsed.payload, b"DATA");
    }

    #[test]
    fn validates_ipv6_ecn_reassembly_and_preserves_header_fields() {
        assert_eq!(reassembled_ecn(0b0001), Ok(0));
        assert_eq!(reassembled_ecn(0b0010), Ok(1));
        assert_eq!(reassembled_ecn(0b0100), Ok(2));
        assert_eq!(reassembled_ecn(0b1000), Ok(3));
        assert_eq!(reassembled_ecn(0b1010), Ok(3));
        assert_eq!(reassembled_ecn(0b1100), Ok(3));
        assert_eq!(
            reassembled_ecn(0b0110),
            Err(ReassemblyError::InconsistentEcn)
        );

        let mut header = [0x6a, 0xbc, 0xde, 0xf0];
        set_ipv6_ecn(&mut header, 2);

        assert_eq!(header, [0x6a, 0xac, 0xde, 0xf0]);
    }

    #[test]
    fn rejects_truncated_ipv6_extension_chain_without_panicking() {
        let mut packet = vec![0u8; 48];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&8u16.to_be_bytes());
        packet[6] = 60;
        packet[7] = 64;
        packet[40] = 44;
        packet[41] = 0;

        assert_eq!(
            parse_ipv6_fragment(&packet, ingress()).err(),
            Some(ReassemblyError::InvalidPacket)
        );
    }

    #[test]
    fn malformed_ipv6_fragment_purges_matching_cached_datagram() {
        let mut reassembler = FragmentReassembler::default();
        let now = Instant::now();

        let first = make_ipv6_fragment(800, 0, true, b"12345678");
        assert_eq!(
            reassembler.insert_ipv6(&first, 301, ingress(), now),
            ReassemblyResult::Pending
        );

        let mut malformed = make_ipv6_fragment(800, 1, false, b"abcd");
        malformed[41] = 1;

        assert_eq!(
            reassembler.insert_ipv6(&malformed, 302, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![301, 302],
                error: ReassemblyError::InvalidFragment,
            }
        );

        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn rejects_ipv6_fragment_with_nonzero_reserved_fields() {
        let mut packet = make_ipv6_fragment(99, 0, true, b"12345678");
        packet[41] = 1;

        assert_eq!(
            parse_ipv6_fragment(&packet, ingress()).err(),
            Some(ReassemblyError::InvalidFragment)
        );
    }

    #[test]
    fn rejects_ipv6_hop_by_hop_header_after_destination_options() {
        let original = make_ipv6_fragment(100, 0, true, b"12345678");
        let mut packet = Vec::with_capacity(original.len() + 16);
        packet.extend_from_slice(&original[..40]);
        packet[6] = 60;
        packet.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&[44, 0, 0, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&original[40..]);
        packet[4..6].copy_from_slice(&((original.len() - 40 + 16) as u16).to_be_bytes());

        assert_eq!(
            parse_ipv6_fragment(&packet, ingress()).err(),
            Some(ReassemblyError::InvalidFragment)
        );
    }

    #[test]
    fn rejects_ipv6_destination_options_with_invalid_tlv() {
        let mut packet = make_ipv6_fragment(101, 0, true, b"12345678");
        packet[6] = 60;
        packet[40] = 44;
        packet[42] = 0x22;
        packet[43] = 10;

        assert_eq!(
            parse_ipv6_fragment(&packet, ingress()).err(),
            Some(ReassemblyError::InvalidOptions)
        );
    }

    #[test]
    fn rejects_ipv6_ah_with_nonzero_reserved_field() {
        let mut packet = make_ipv6_fragment(102, 0, true, b"12345678");
        packet[6] = 51;
        packet[40] = 44;
        packet[41] = 1;
        packet[42] = 1;
        packet[43] = 0;

        assert_eq!(
            parse_ipv6_fragment(&packet, ingress()).err(),
            Some(ReassemblyError::InvalidFragment)
        );
    }

    #[test]
    fn rejects_duplicate_ipv6_routing_headers() {
        let mut packet = vec![0u8; 72];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&32u16.to_be_bytes());
        packet[6] = 43;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet[24..40].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet[40] = 43;
        packet[48] = 44;
        packet[56] = 17;
        packet[58..60].copy_from_slice(&1u16.to_be_bytes());
        packet[60..64].copy_from_slice(&103u32.to_be_bytes());
        packet[64..72].copy_from_slice(b"12345678");

        assert_eq!(
            parse_ipv6_fragment(&packet, ingress()).err(),
            Some(ReassemblyError::InvalidFragment)
        );
    }

    #[test]
    fn rejects_duplicate_ipv6_authentication_headers() {
        let mut packet = vec![0u8; 80];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&40u16.to_be_bytes());
        packet[6] = 51;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet[24..40].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet[40] = 51;
        packet[41] = 1;
        packet[52] = 44;
        packet[53] = 1;
        packet[64] = 17;
        packet[66..68].copy_from_slice(&1u16.to_be_bytes());
        packet[68..72].copy_from_slice(&104u32.to_be_bytes());
        packet[72..80].copy_from_slice(b"12345678");

        assert_eq!(
            parse_ipv6_fragment(&packet, ingress()).err(),
            Some(ReassemblyError::InvalidFragment)
        );
    }

    #[test]
    fn rejects_ipv6_routing_header_after_authentication_header() {
        let mut packet = vec![0u8; 80];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&40u16.to_be_bytes());
        packet[6] = 51;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet[24..40].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet[40] = 43;
        packet[41] = 1;
        packet[52] = 44;
        packet[53] = 0;
        packet[60] = 17;
        packet[62..64].copy_from_slice(&1u16.to_be_bytes());
        packet[64..68].copy_from_slice(&105u32.to_be_bytes());
        packet[68..76].copy_from_slice(b"12345678");

        assert_eq!(
            parse_ipv6_fragment(&packet, ingress()).err(),
            Some(ReassemblyError::InvalidFragment)
        );
    }

    #[test]
    fn rejects_nested_ipv6_fragment_header() {
        let mut packet = make_ipv6_fragment(106, 0, true, b"12345678");
        packet[40] = 44;

        assert_eq!(
            parse_ipv6_fragment(&packet, ingress()).err(),
            Some(ReassemblyError::InvalidFragment)
        );
    }

    #[test]
    fn preserves_ttl_from_initial_fragment() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();

        let mut first = make_fragment(704, 0, true, b"FIRST123");
        let mut second = make_fragment(704, 1, false, b"LAST");
        set_ttl(&mut first, 61);
        set_ttl(&mut second, 37);

        assert_eq!(
            reassembler.insert_ipv4(&first, 77, ingress(), now),
            ReassemblyResult::Pending
        );

        let ReassemblyResult::Complete { packet, .. } =
            reassembler.insert_ipv4(&second, 78, ingress(), now)
        else {
            panic!("expected completed datagram");
        };

        assert_eq!(packet[8], 61);
        assert_eq!(ipv4_checksum(&packet[..20]), 0);
    }

    #[test]
    fn rejects_ipv4_fragments_with_inconsistent_dscp() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();

        let mut first = make_fragment(700, 0, true, b"FIRST123");
        let mut second = make_fragment(700, 1, false, b"LAST");
        set_ds_field(&mut first, 0x28);
        set_ds_field(&mut second, 0x2c);

        assert_eq!(
            reassembler.insert_ipv4(&first, 70, ingress(), now),
            ReassemblyResult::Pending
        );

        assert_eq!(
            reassembler.insert_ipv4(&second, 71, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![70, 71],
                error: ReassemblyError::InconsistentHeader,
            }
        );
        assert_eq!(reassembler.datagram_count(), 0);
    }

    #[test]
    fn propagates_ce_when_ect0_fragment_is_reassembled_with_ce() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();

        let mut first = make_fragment(701, 0, true, b"FIRST123");
        let mut second = make_fragment(701, 1, false, b"LAST");
        set_ds_field(&mut first, 0x02);
        set_ds_field(&mut second, 0x03);

        assert_eq!(
            reassembler.insert_ipv4(&first, 72, ingress(), now),
            ReassemblyResult::Pending
        );

        let ReassemblyResult::Complete { packet, .. } =
            reassembler.insert_ipv4(&second, 73, ingress(), now)
        else {
            panic!("expected completed datagram");
        };

        assert_eq!(packet[1] & 0x03, 0x03);
        assert_eq!(ipv4_checksum(&packet[..20]), 0);
    }

    #[test]
    fn rejects_not_ect_mixed_with_ect_fragment() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();

        let mut first = make_fragment(702, 0, true, b"FIRST123");
        let mut second = make_fragment(702, 1, false, b"LAST");
        set_ds_field(&mut first, 0x02);
        set_ds_field(&mut second, 0x00);

        assert_eq!(
            reassembler.insert_ipv4(&first, 74, ingress(), now),
            ReassemblyResult::Pending
        );

        assert_eq!(
            reassembler.insert_ipv4(&second, 75, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![74, 75],
                error: ReassemblyError::InconsistentEcn,
            }
        );
    }

    #[test]
    fn rejects_ambiguous_ect0_ect1_fragment_mixture() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();

        let mut first = make_fragment(703, 0, true, b"FIRST123");
        let mut second = make_fragment(703, 1, false, b"LAST");
        set_ds_field(&mut first, 0x02);
        set_ds_field(&mut second, 0x01);

        assert_eq!(
            reassembler.insert_ipv4(&first, 76, ingress(), now),
            ReassemblyResult::Pending
        );

        assert_eq!(
            reassembler.insert_ipv4(&second, 77, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![76, 77],
                error: ReassemblyError::InconsistentEcn,
            }
        );
    }

    #[test]
    fn enforces_global_fragment_record_limit() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();

        for identification in 0..64u16 {
            for offset in 0..64u16 {
                let fragment = make_fragment(identification, offset, true, b"12345678");

                assert_eq!(
                    reassembler.insert_ipv4(
                        &fragment,
                        u32::from(identification) * 64 + u32::from(offset),
                        ingress(),
                        now,
                    ),
                    ReassemblyResult::Pending
                );
            }
        }

        assert_eq!(reassembler.datagram_count(), 64);
        assert_eq!(reassembler.fragment_count(), MAX_TOTAL_FRAGMENTS);

        let excess = make_fragment(1000, 0, true, b"12345678");

        assert_eq!(
            reassembler.insert_ipv4(&excess, 5000, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![5000],
                error: ReassemblyError::ResourceLimit,
            }
        );

        assert_eq!(reassembler.datagram_count(), 64);
        assert_eq!(reassembler.fragment_count(), MAX_TOTAL_FRAGMENTS);
    }

    #[test]
    fn reassembles_ipv4_fragments_arriving_out_of_order() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();

        let second = make_fragment(100, 1, false, b"LAST");
        let first = make_fragment(100, 0, true, b"FIRST123");

        assert_eq!(
            reassembler.insert_ipv4(&second, 2, ingress(), now),
            ReassemblyResult::Pending
        );

        let result = reassembler.insert_ipv4(&first, 1, ingress(), now);

        let ReassemblyResult::Complete { packet_ids, packet } = result else {
            panic!("expected completed IPv4 datagram");
        };

        assert_eq!(packet_ids, vec![1, 2]);
        assert_eq!(&packet[20..], b"FIRST123LAST");
        assert_eq!(u16::from_be_bytes([packet[2], packet[3]]), 32);
        assert_eq!(u16::from_be_bytes([packet[6], packet[7]]), 0);
        assert_eq!(ipv4_checksum(&packet[..20]), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
    }

    #[test]
    fn rejects_overlapping_ipv4_fragments_and_returns_all_packet_ids() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();

        let first = make_fragment(101, 0, true, b"1234567890ABCDEF");
        let overlap = make_fragment(101, 1, false, b"ABCD1234");

        assert_eq!(
            reassembler.insert_ipv4(&first, 10, ingress(), now),
            ReassemblyResult::Pending
        );

        let result = reassembler.insert_ipv4(&overlap, 11, ingress(), now);

        assert_eq!(
            result,
            ReassemblyResult::Rejected {
                packet_ids: vec![10, 11],
                error: ReassemblyError::Overlap,
            }
        );
        assert_eq!(reassembler.buffered_bytes(), 0);
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
    }

    #[test]
    fn expires_incomplete_ipv6_datagrams_and_releases_resources() {
        let mut reassembler = FragmentReassembler::default();
        let now = Instant::now();
        let packet = make_ipv6_fragment(700, 0, true, b"12345678");

        assert_eq!(
            reassembler.insert_ipv6(&packet, 201, ingress(), now),
            ReassemblyResult::Pending
        );
        assert_eq!(reassembler.datagram_count(), 1);
        assert_eq!(reassembler.fragment_count(), 1);
        assert_eq!(reassembler.buffered_bytes(), 8);

        let (expired, expired_ipv6_count) =
            reassembler.expire_with_ipv6_count(now + REASSEMBLY_TIMEOUT);

        assert_eq!(expired, vec![vec![201]]);
        assert_eq!(expired_ipv6_count, 1);
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn expires_incomplete_ipv4_datagrams() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();
        let first = make_fragment(102, 0, true, b"12345678");

        assert_eq!(
            reassembler.insert_ipv4(&first, 20, ingress(), now),
            ReassemblyResult::Pending
        );

        let expired = reassembler.expire(now + REASSEMBLY_TIMEOUT);

        assert_eq!(expired, vec![vec![20]]);
        assert_eq!(reassembler.buffered_bytes(), 0);
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
    }

    #[test]
    fn rejects_ipv4_fragment_with_invalid_header_checksum() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();
        let mut fragment = make_fragment(103, 0, true, b"12345678");
        fragment[10] ^= 0xff;

        assert_eq!(
            reassembler.insert_ipv4(&fragment, 30, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![30],
                error: ReassemblyError::InvalidHeaderChecksum,
            }
        );
    }

    #[test]
    fn rejects_conflicting_ipv4_final_lengths() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();

        let first_final = make_fragment(110, 2, false, b"12345678");
        let conflicting_final = make_fragment(110, 1, false, b"ABCDEFGH");

        assert_eq!(
            reassembler.insert_ipv4(&first_final, 60, ingress(), now),
            ReassemblyResult::Pending
        );

        assert_eq!(
            reassembler.insert_ipv4(&conflicting_final, 61, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![60, 61],
                error: ReassemblyError::ConflictingFinalLength,
            }
        );

        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn isolates_datagrams_by_ingress_context() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();

        let ingress_a = ingress();
        let ingress_b = FragmentIngress {
            hook: 1,
            input_ifindex: 10,
            physical_input_ifindex: 0,
        };

        let first = make_fragment(111, 0, true, b"12345678");

        assert_eq!(
            reassembler.insert_ipv4(&first, 70, ingress_a, now),
            ReassemblyResult::Pending
        );
        assert_eq!(
            reassembler.insert_ipv4(&first, 71, ingress_b, now),
            ReassemblyResult::Pending
        );

        let last = make_fragment(111, 1, false, b"ABCDEFGH");
        let result = reassembler.insert_ipv4(&last, 72, ingress_a, now);

        let ReassemblyResult::Complete { packet_ids, packet } = result else {
            panic!("expected completion on ingress A");
        };

        assert_eq!(packet_ids, vec![70, 72]);
        assert_eq!(&packet[20..], b"12345678ABCDEFGH");
        assert_eq!(reassembler.datagram_count(), 1);
        assert_eq!(reassembler.buffered_bytes(), 8);

        assert_eq!(reassembler.expire(now + REASSEMBLY_TIMEOUT), vec![vec![71]]);
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn enforces_maximum_fragments_per_datagram() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();
        let fragment = make_fragment(112, 0, true, b"12345678");

        for packet_id in 1..=MAX_FRAGMENTS_PER_DATAGRAM as u32 {
            assert_eq!(
                reassembler.insert_ipv4(&fragment, packet_id, ingress(), now),
                ReassemblyResult::Pending
            );
        }

        let result = reassembler.insert_ipv4(
            &fragment,
            MAX_FRAGMENTS_PER_DATAGRAM as u32 + 1,
            ingress(),
            now,
        );

        let ReassemblyResult::Rejected { packet_ids, error } = result else {
            panic!("expected fragment-count rejection");
        };

        assert_eq!(error, ReassemblyError::TooManyFragments);
        assert_eq!(packet_ids.len(), MAX_FRAGMENTS_PER_DATAGRAM + 1);
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn enforces_maximum_concurrent_datagrams() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();

        for identification in 1..=MAX_DATAGRAMS as u16 {
            let fragment = make_fragment(identification, 0, true, b"12345678");
            assert_eq!(
                reassembler.insert_ipv4(&fragment, u32::from(identification), ingress(), now,),
                ReassemblyResult::Pending
            );
        }

        let extra = make_fragment(1000, 0, true, b"ABCDEFGH");

        assert_eq!(
            reassembler.insert_ipv4(&extra, 1000, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![1000],
                error: ReassemblyError::ResourceLimit,
            }
        );

        assert_eq!(reassembler.datagram_count(), MAX_DATAGRAMS);
        assert_eq!(reassembler.buffered_bytes(), MAX_DATAGRAMS * 8);
    }

    #[test]
    fn enforces_shared_ipv4_ipv6_datagram_limit() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();

        for identification in 1..=MAX_DATAGRAMS as u16 {
            let fragment = make_fragment(identification, 0, true, b"12345678");
            assert_eq!(
                reassembler.insert_ipv4(&fragment, u32::from(identification), ingress(), now,),
                ReassemblyResult::Pending
            );
        }

        let ipv6_fragment = make_ipv6_fragment(900, 0, true, b"12345678");

        assert_eq!(
            reassembler.insert_ipv6(&ipv6_fragment, 900, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![900],
                error: ReassemblyError::ResourceLimit,
            }
        );

        assert_eq!(reassembler.datagram_count(), MAX_DATAGRAMS);
        assert_eq!(reassembler.fragment_count(), MAX_DATAGRAMS);
        assert_eq!(reassembler.buffered_bytes(), MAX_DATAGRAMS * 8);
    }

    #[test]
    fn enforces_global_reassembly_byte_limit() {
        let now = Instant::now();
        let mut reassembler = FragmentReassembler::default();
        let payload = vec![0x41; 65_512];

        for identification in 1..=64u16 {
            let fragment = make_fragment(identification, 0, true, &payload);
            assert_eq!(
                reassembler.insert_ipv4(&fragment, u32::from(identification), ingress(), now,),
                ReassemblyResult::Pending
            );
        }

        let extra = make_fragment(65, 0, true, &payload);

        assert_eq!(
            reassembler.insert_ipv4(&extra, 65, ingress(), now),
            ReassemblyResult::Rejected {
                packet_ids: vec![65],
                error: ReassemblyError::ResourceLimit,
            }
        );

        assert_eq!(reassembler.datagram_count(), 64);
        assert_eq!(reassembler.buffered_bytes(), 64 * 65_512);
    }

    #[test]
    fn accepts_nop_alignment_option_in_non_initial_fragment() {
        let options = [1, 0, 0, 0];
        assert_eq!(parse_ipv4_options(&options, true), Ok(Vec::new()));
    }
}

#[cfg(test)]
mod malformed_fragment_tests {
    use super::*;

    fn make_fragment() -> Vec<u8> {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[4..6].copy_from_slice(&200u16.to_be_bytes());
        packet[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        packet[20..].copy_from_slice(b"12345678");
        let checksum = ipv4_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    #[test]
    fn malformed_fragment_purges_matching_cached_datagram() {
        let now = Instant::now();
        let ingress = FragmentIngress {
            hook: 1,
            input_ifindex: 9,
            physical_input_ifindex: 0,
        };
        let mut reassembler = FragmentReassembler::default();
        let first = make_fragment();

        assert_eq!(
            reassembler.insert_ipv4(&first, 40, ingress, now),
            ReassemblyResult::Pending
        );

        let mut malformed = make_fragment();
        malformed[10] ^= 0xff;

        assert_eq!(
            reassembler.insert_ipv4(&malformed, 41, ingress, now),
            ReassemblyResult::Rejected {
                packet_ids: vec![40, 41],
                error: ReassemblyError::InvalidHeaderChecksum,
            }
        );

        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }
}

#[cfg(test)]
mod duplicate_fragment_tests {
    use super::*;

    #[test]
    fn identical_duplicate_fragment_preserves_both_packet_ids() {
        let now = Instant::now();
        let ingress = FragmentIngress {
            hook: 1,
            input_ifindex: 9,
            physical_input_ifindex: 0,
        };
        let mut reassembler = FragmentReassembler::default();

        let mut first = vec![0u8; 28];
        first[0] = 0x45;
        first[2..4].copy_from_slice(&28u16.to_be_bytes());
        first[4..6].copy_from_slice(&300u16.to_be_bytes());
        first[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        first[8] = 64;
        first[9] = 17;
        first[12..16].copy_from_slice(&[10, 0, 0, 1]);
        first[16..20].copy_from_slice(&[10, 0, 0, 2]);
        first[20..].copy_from_slice(b"12345678");
        let checksum = ipv4_checksum(&first[..20]);
        first[10..12].copy_from_slice(&checksum.to_be_bytes());

        assert_eq!(
            reassembler.insert_ipv4(&first, 50, ingress, now),
            ReassemblyResult::Pending
        );
        assert_eq!(
            reassembler.insert_ipv4(&first, 51, ingress, now),
            ReassemblyResult::Pending
        );
        assert_eq!(reassembler.fragment_count(), 2);

        let mut last = first.clone();
        last[6..8].copy_from_slice(&1u16.to_be_bytes());
        last[20..].copy_from_slice(b"ABCDEFGH");
        last[10..12].fill(0);
        let checksum = ipv4_checksum(&last[..20]);
        last[10..12].copy_from_slice(&checksum.to_be_bytes());

        let result = reassembler.insert_ipv4(&last, 52, ingress, now);

        let ReassemblyResult::Complete { packet_ids, packet } = result else {
            panic!("expected completed datagram");
        };

        assert_eq!(packet_ids, vec![50, 51, 52]);
        assert_eq!(&packet[20..], b"12345678ABCDEFGH");
        assert_eq!(reassembler.fragment_count(), 0);
    }
}
