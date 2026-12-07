use std::net::IpAddr;

/// Connection states tracked by SentinelX.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    New,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    LastAck,
    Closing,
    TimeWait,
    Closed,
    Invalid,
}

/// Supported transport protocols for connection tracking.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

/// Unique identifier for a network flow.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionKey {
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub protocol: TransportProtocol,
}

/// Connection tracking entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub key: ConnectionKey,
    pub state: ConnectionState,
    pub packets_seen: u64,
    pub bytes_seen: u64,
    pub created_at: u64,
    pub last_seen: u64,
    // TCP sequence tracking, independently for each direction.
    pub original_initial_sequence: Option<u32>,
    pub reverse_initial_sequence: Option<u32>,
    pub original_next_sequence: Option<u32>,
    pub reverse_next_sequence: Option<u32>,
    // Highest acknowledgment observed from each direction.
    pub original_last_acknowledgment: Option<u32>,
    pub reverse_last_acknowledgment: Option<u32>,
    // Raw 16-bit receive windows advertised by each endpoint.
    pub original_receive_window: Option<u16>,
    pub reverse_receive_window: Option<u16>,
    // Last accepted advertised-window update coordinates (WL1/WL2).
    pub original_window_update_sequence: Option<u32>,
    pub original_window_update_ack: Option<u32>,
    pub reverse_window_update_sequence: Option<u32>,
    pub reverse_window_update_ack: Option<u32>,
    // TCP Window Scale offers and negotiated capability.
    pub original_window_scale_offer: Option<u8>,
    pub reverse_window_scale_offer: Option<u8>,
    pub window_scale_negotiated: bool,
    // TCP SACK Permitted offers and negotiated capability.
    pub original_sack_permitted: bool,
    pub reverse_sack_permitted: bool,
    pub sack_negotiated: bool,
    // Most recently accepted SACK blocks advertised by each endpoint.
    pub original_sack_blocks: Vec<(u32, u32)>,
    pub reverse_sack_blocks: Vec<(u32, u32)>,
    // TCP teardown tracking.
    pub original_fin_seen: bool,
    pub reverse_fin_seen: bool,
    pub original_fin_sequence: Option<u32>,
    pub reverse_fin_sequence: Option<u32>,
    pub original_fin_payload_length: Option<u32>,
    pub reverse_fin_payload_length: Option<u32>,
    pub original_fin_acked: bool,
    pub reverse_fin_acked: bool,
}

impl Connection {
    /// Create a new connection tracking entry.
    pub fn new(key: ConnectionKey, timestamp: u64) -> Self {
        Self {
            key,
            state: ConnectionState::New,
            packets_seen: 0,
            bytes_seen: 0,
            created_at: timestamp,
            last_seen: timestamp,
            original_initial_sequence: None,
            reverse_initial_sequence: None,
            original_next_sequence: None,
            reverse_next_sequence: None,
            original_last_acknowledgment: None,
            reverse_last_acknowledgment: None,
            original_receive_window: None,
            reverse_receive_window: None,
            original_window_update_sequence: None,
            original_window_update_ack: None,
            reverse_window_update_sequence: None,
            reverse_window_update_ack: None,
            original_window_scale_offer: None,
            reverse_window_scale_offer: None,
            window_scale_negotiated: false,
            original_sack_permitted: false,
            reverse_sack_permitted: false,
            sack_negotiated: false,
            original_sack_blocks: Vec::new(),
            reverse_sack_blocks: Vec::new(),
            original_fin_seen: false,
            reverse_fin_seen: false,
            original_fin_sequence: None,
            reverse_fin_sequence: None,
            original_fin_payload_length: None,
            reverse_fin_payload_length: None,
            original_fin_acked: false,
            reverse_fin_acked: false,
        }
    }

    /// Record packet activity for this connection.
    pub fn record_packet(&mut self, packet_size: u64, timestamp: u64) {
        self.packets_seen = self.packets_seen.saturating_add(1);
        self.bytes_seen = self.bytes_seen.saturating_add(packet_size);
        self.last_seen = self.last_seen.max(timestamp);
    }

    /// Update the connection state.
    pub fn set_state(&mut self, new_state: ConnectionState) {
        self.state = new_state;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_key() -> ConnectionKey {
        ConnectionKey {
            source_ip: "192.168.1.10".parse().unwrap(),
            destination_ip: "192.168.1.20".parse().unwrap(),
            source_port: 51514,
            destination_port: 443,
            protocol: TransportProtocol::Tcp,
        }
    }

    #[test]
    fn test_new_connection() {
        let connection = Connection::new(create_test_key(), 1000);

        assert_eq!(connection.state, ConnectionState::New);
        assert_eq!(connection.packets_seen, 0);
        assert_eq!(connection.bytes_seen, 0);
        assert_eq!(connection.created_at, 1000);
        assert_eq!(connection.last_seen, 1000);
    }

    #[test]
    fn test_record_packet() {
        let mut connection = Connection::new(create_test_key(), 1000);

        connection.record_packet(1500, 1005);
        connection.record_packet(500, 1010);

        assert_eq!(connection.packets_seen, 2);
        assert_eq!(connection.bytes_seen, 2000);
        assert_eq!(connection.last_seen, 1010);
    }

    #[test]
    fn test_connection_state_update() {
        let mut connection = Connection::new(create_test_key(), 1000);

        connection.set_state(ConnectionState::Established);

        assert_eq!(connection.state, ConnectionState::Established);
    }

    #[test]
    fn test_tcp_fin_tracking_initial_state() {
        let connection = Connection::new(create_test_key(), 1000);

        assert!(!connection.original_fin_seen);
        assert!(!connection.reverse_fin_seen);
        assert!(!connection.original_fin_acked);
        assert!(!connection.reverse_fin_acked);
    }
}
