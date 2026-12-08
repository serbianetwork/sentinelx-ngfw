use std::net::IpAddr;

/// Supported network protocols.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Other(u8),
}

/// TCP control flags extracted from a packet.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
}

/// Metadata extracted from a network packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketMetadata {
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub protocol: Protocol,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub tcp_flags: Option<TcpFlags>,
    pub tcp_sequence_number: Option<u32>,
    pub tcp_acknowledgment_number: Option<u32>,
    pub tcp_payload_length: Option<u32>,
    pub tcp_window_size: Option<u16>,
    pub tcp_window_scale: Option<u8>,
    pub tcp_sack_permitted: bool,
    pub tcp_sack_blocks: Vec<(u32, u32)>,
}

impl PacketMetadata {
    pub fn new(
        source_ip: IpAddr,
        destination_ip: IpAddr,
        protocol: Protocol,
        source_port: Option<u16>,
        destination_port: Option<u16>,
    ) -> Self {
        Self {
            source_ip,
            destination_ip,
            protocol,
            source_port,
            destination_port,
            icmp_type: None,
            icmp_code: None,
            tcp_flags: None,
            tcp_sequence_number: None,
            tcp_acknowledgment_number: None,
            tcp_payload_length: None,
            tcp_window_size: None,
            tcp_window_scale: None,
            tcp_sack_permitted: false,
            tcp_sack_blocks: Vec::new(),
        }
    }

    /// Attach TCP flags to packet metadata.
    pub fn with_tcp_flags(mut self, flags: TcpFlags) -> Self {
        self.tcp_flags = Some(flags);
        self
    }
    /// Attach TCP sequence and acknowledgment numbers.
    pub fn with_tcp_sequence_numbers(
        mut self,
        sequence_number: u32,
        acknowledgment_number: u32,
    ) -> Self {
        self.tcp_sequence_number = Some(sequence_number);
        self.tcp_acknowledgment_number = Some(acknowledgment_number);
        self
    }
    /// Attach the TCP payload length.
    pub fn with_tcp_payload_length(mut self, payload_length: u32) -> Self {
        self.tcp_payload_length = Some(payload_length);
        self
    }
    /// Attach the TCP advertised receive window.
    pub fn with_tcp_window_size(mut self, window_size: u16) -> Self {
        self.tcp_window_size = Some(window_size);
        self
    }
    /// Attach parsed TCP Window Scale and SACK options.
    pub fn with_tcp_options(
        mut self,
        window_scale: Option<u8>,
        sack_permitted: bool,
        sack_blocks: Vec<(u32, u32)>,
    ) -> Self {
        self.tcp_window_scale = window_scale;
        self.tcp_sack_permitted = sack_permitted;
        self.tcp_sack_blocks = sack_blocks;
        self
    }

    /// Attach ICMP type and code to packet metadata.
    pub fn with_icmp_details(mut self, icmp_type: u8, icmp_code: u8) -> Self {
        self.icmp_type = Some(icmp_type);
        self.icmp_code = Some(icmp_code);
        self
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn test_tcp_packet_metadata() {
        let packet = PacketMetadata::new(
            "192.168.1.10".parse::<IpAddr>().unwrap(),
            "192.168.1.20".parse::<IpAddr>().unwrap(),
            Protocol::Tcp,
            Some(51514),
            Some(443),
        );

        assert_eq!(packet.protocol, Protocol::Tcp);
        assert_eq!(packet.destination_port, Some(443));
        assert_eq!(packet.tcp_flags, None);
    }

    #[test]
    fn test_icmp_packet_without_ports() {
        let packet = PacketMetadata::new(
            "10.10.10.10".parse::<IpAddr>().unwrap(),
            "10.10.10.1".parse::<IpAddr>().unwrap(),
            Protocol::Icmp,
            None,
            None,
        );

        assert_eq!(packet.protocol, Protocol::Icmp);
        assert_eq!(packet.source_port, None);
        assert_eq!(packet.destination_port, None);
        assert_eq!(packet.tcp_flags, None);
    }

    #[test]
    fn test_tcp_flags_are_attached() {
        let packet = PacketMetadata::new(
            "192.168.1.10".parse().unwrap(),
            "192.168.1.20".parse().unwrap(),
            Protocol::Tcp,
            Some(51514),
            Some(443),
        )
        .with_tcp_flags(TcpFlags {
            syn: true,
            ack: false,
            fin: false,
            rst: false,
        });

        let flags = packet.tcp_flags.unwrap();

        assert!(flags.syn);
        assert!(!flags.ack);
        assert!(!flags.fin);
        assert!(!flags.rst);
    }
    #[test]
    fn test_tcp_sequence_numbers_are_attached() {
        let packet = PacketMetadata::new(
            "192.168.1.10".parse().unwrap(),
            "192.168.1.20".parse().unwrap(),
            Protocol::Tcp,
            Some(51514),
            Some(443),
        )
        .with_tcp_sequence_numbers(1000, 5001);

        assert_eq!(packet.tcp_sequence_number, Some(1000));
        assert_eq!(packet.tcp_acknowledgment_number, Some(5001));
    }

    #[test]
    fn test_tcp_sequence_numbers_default_to_none() {
        let packet = PacketMetadata::new(
            "10.10.10.10".parse().unwrap(),
            "10.10.10.1".parse().unwrap(),
            Protocol::Icmp,
            None,
            None,
        );

        assert_eq!(packet.tcp_sequence_number, None);
        assert_eq!(packet.tcp_acknowledgment_number, None);
    }
}
