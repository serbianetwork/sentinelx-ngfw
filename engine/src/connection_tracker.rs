use std::collections::HashMap;

use crate::connection::{Connection, ConnectionKey, ConnectionState, TransportProtocol};
use crate::packet::{PacketMetadata, Protocol, TcpFlags};

/// Maximum number of tracked connections.
pub const MAX_TRACKED_CONNECTIONS: usize = 1024;

/// Default idle timeout for TCP connections.
const TCP_TIMEOUT: u64 = 300;

/// Retention period for closed TCP connections.
const TCP_CLOSED_TIMEOUT: u64 = 10;

/// TIME_WAIT retention period for closed TCP connections.
const TCP_TIME_WAIT_TIMEOUT: u64 = 120;

/// Default idle timeout for UDP flows.
const UDP_TIMEOUT: u64 = 60;
/// Packet metadata required while processing a TCP connection.
struct TcpPacketContext<'a> {
    flags: &'a TcpFlags,
    reverse_direction: bool,
    sequence_number: Option<u32>,
    acknowledgment_number: Option<u32>,
    payload_length: Option<u32>,
    window_size: Option<u16>,
    window_scale: Option<u8>,
    sack_permitted: bool,
    sack_blocks: &'a [(u32, u32)],
    packet_size: u64,
    timestamp: u64,
}

/// One expected-to-proposed connection-table change.
struct ConnectionChange {
    key: ConnectionKey,
    expected: Option<Connection>,
    replacement: Option<Connection>,
}

/// A validated connection update awaiting successful packet verdict submission.
pub struct ConnectionProposal {
    changes: Vec<ConnectionChange>,
}

/// Tracks active network connections.
pub struct ConnectionTracker {
    connections: HashMap<ConnectionKey, Connection>,
    max_connections: usize,
}

impl ConnectionTracker {
    /// Create an empty connection tracker.
    pub fn new() -> Self {
        Self::with_limit(MAX_TRACKED_CONNECTIONS)
    }

    /// Create a tracker with a configurable connection limit.
    pub fn with_limit(max_connections: usize) -> Self {
        Self {
            connections: HashMap::new(),
            max_connections,
        }
    }

    /// Return the number of tracked connections.
    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }

    /// Build a connection key from packet metadata.
    fn build_key(packet: &PacketMetadata) -> Option<ConnectionKey> {
        let protocol = match &packet.protocol {
            Protocol::Tcp => TransportProtocol::Tcp,
            Protocol::Udp => TransportProtocol::Udp,
            _ => return None,
        };

        Some(ConnectionKey {
            source_ip: packet.source_ip,
            destination_ip: packet.destination_ip,
            source_port: packet.source_port?,
            destination_port: packet.destination_port?,
            protocol,
        })
    }

    /// Build the reverse key for response traffic.
    fn reverse_key(key: &ConnectionKey) -> ConnectionKey {
        ConnectionKey {
            source_ip: key.destination_ip,
            destination_ip: key.source_ip,
            source_port: key.destination_port,
            destination_port: key.source_port,
            protocol: key.protocol.clone(),
        }
    }

    /// Find an existing connection in either direction.
    pub fn find_connection(&self, packet: &PacketMetadata) -> Option<&Connection> {
        let key = Self::build_key(packet)?;

        self.connections.get(&key).or_else(|| {
            let reverse = Self::reverse_key(&key);
            self.connections.get(&reverse)
        })
    }

    /// Validate whether a TCP packet is permitted in the current state.
    fn next_tcp_state(
        current: &ConnectionState,
        flags: &TcpFlags,
        reverse_direction: bool,
    ) -> Option<ConnectionState> {
        if flags.rst {
            return Some(ConnectionState::Closed);
        }

        let pure_syn = flags.syn && !flags.ack && !flags.fin && !flags.rst;
        let syn_ack = flags.syn && flags.ack && !flags.fin && !flags.rst;
        let pure_ack = flags.ack && !flags.syn && !flags.fin && !flags.rst;

        match current {
            ConnectionState::SynSent => {
                if reverse_direction && syn_ack {
                    Some(ConnectionState::SynReceived)
                } else if !reverse_direction && pure_syn {
                    Some(ConnectionState::SynSent)
                } else {
                    None
                }
            }
            ConnectionState::SynReceived => {
                if !reverse_direction && pure_ack {
                    Some(ConnectionState::Established)
                } else if (reverse_direction && syn_ack) || (!reverse_direction && pure_syn) {
                    Some(ConnectionState::SynReceived)
                } else {
                    None
                }
            }
            ConnectionState::Established => {
                if flags.ack && !flags.syn && !flags.rst {
                    Some(ConnectionState::Established)
                } else {
                    None
                }
            }
            ConnectionState::FinWait1
            | ConnectionState::FinWait2
            | ConnectionState::CloseWait
            | ConnectionState::LastAck
            | ConnectionState::Closing => {
                if flags.ack && !flags.syn && !flags.rst {
                    Some(current.clone())
                } else {
                    None
                }
            }
            ConnectionState::TimeWait
            | ConnectionState::Closed
            | ConnectionState::Invalid
            | ConnectionState::New => None,
        }
    }

    /// Derive the teardown state after directional FIN and ACK tracking updates.
    fn derive_tcp_teardown_state(
        connection: &Connection,
        previous: &ConnectionState,
    ) -> ConnectionState {
        match (connection.original_fin_seen, connection.reverse_fin_seen) {
            (false, false) => ConnectionState::Established,
            (true, false) => {
                if connection.original_fin_acked {
                    ConnectionState::FinWait2
                } else {
                    ConnectionState::FinWait1
                }
            }
            (false, true) => ConnectionState::CloseWait,
            (true, true) => {
                if connection.original_fin_acked && connection.reverse_fin_acked {
                    ConnectionState::TimeWait
                } else if matches!(
                    previous,
                    ConnectionState::CloseWait | ConnectionState::LastAck
                ) {
                    ConnectionState::LastAck
                } else if connection.original_fin_acked {
                    ConnectionState::FinWait2
                } else {
                    ConnectionState::Closing
                }
            }
        }
    }

    /// Validate RST packets according to the current TCP handshake state.
    fn validate_rst_packet(
        connection: &Connection,
        reverse_direction: bool,
        sequence_number: Option<u32>,
        acknowledgment_number: Option<u32>,
        acknowledgment_flag: bool,
    ) -> bool {
        let Some(sequence) = sequence_number else {
            return false;
        };

        match connection.state {
            ConnectionState::SynSent => {
                if !reverse_direction || !acknowledgment_flag {
                    return false;
                }

                acknowledgment_number == connection.original_next_sequence
            }
            ConnectionState::SynReceived => {
                let (expected_sequence, peer_next, peer_initial) = if reverse_direction {
                    (
                        connection.reverse_next_sequence,
                        connection.original_next_sequence,
                        connection.original_initial_sequence,
                    )
                } else {
                    (
                        connection.original_next_sequence,
                        connection.reverse_next_sequence,
                        connection.reverse_initial_sequence,
                    )
                };

                if Some(sequence) != expected_sequence {
                    return false;
                }

                if !acknowledgment_flag {
                    return true;
                }

                let (Some(acknowledgment), Some(next), Some(initial)) =
                    (acknowledgment_number, peer_next, peer_initial)
                else {
                    return false;
                };

                let floor = initial.wrapping_add(1);
                Self::tcp_sequence_leq(floor, acknowledgment)
                    && Self::tcp_sequence_leq(acknowledgment, next)
            }
            ConnectionState::Established
            | ConnectionState::FinWait1
            | ConnectionState::FinWait2
            | ConnectionState::CloseWait
            | ConnectionState::LastAck
            | ConnectionState::Closing => true,
            ConnectionState::TimeWait
            | ConnectionState::Closed
            | ConnectionState::Invalid
            | ConnectionState::New => false,
        }
    }

    /// Validate sequence and acknowledgment numbers during the TCP handshake.
    fn validate_handshake_packet(
        connection: &mut Connection,
        context: &TcpPacketContext<'_>,
    ) -> bool {
        let flags = context.flags;
        let reverse_direction = context.reverse_direction;
        let sequence_number = context.sequence_number;
        let acknowledgment_number = context.acknowledgment_number;
        let payload_length = context.payload_length;
        let window_size = context.window_size;
        let window_scale = context.window_scale;
        let sack_permitted = context.sack_permitted;

        match connection.state {
            ConnectionState::SynSent
                if !reverse_direction && flags.syn && !flags.ack && !flags.fin && !flags.rst =>
            {
                let (Some(sequence), Some(payload)) = (sequence_number, payload_length) else {
                    return false;
                };

                Some(sequence) == connection.original_initial_sequence
                    && Some(sequence.wrapping_add(payload).wrapping_add(1))
                        == connection.original_next_sequence
                    && window_scale == connection.original_window_scale_offer
                    && sack_permitted == connection.original_sack_permitted
            }

            ConnectionState::SynSent if reverse_direction && flags.syn && flags.ack => {
                let (Some(sequence), Some(acknowledgment), Some(payload)) =
                    (sequence_number, acknowledgment_number, payload_length)
                else {
                    return false;
                };

                if Some(acknowledgment) != connection.original_next_sequence {
                    return false;
                }

                connection.reverse_last_acknowledgment = Some(acknowledgment);
                connection.reverse_initial_sequence = Some(sequence);
                connection.reverse_next_sequence =
                    Some(sequence.wrapping_add(payload).wrapping_add(1));
                connection.reverse_receive_window = window_size;
                connection.reverse_window_scale_offer = window_scale;
                connection.reverse_sack_permitted = sack_permitted;
                connection.window_scale_negotiated =
                    connection.original_window_scale_offer.is_some() && window_scale.is_some();
                connection.sack_negotiated = connection.original_sack_permitted && sack_permitted;
                connection.reverse_window_update_sequence = Some(sequence);
                connection.reverse_window_update_ack = Some(acknowledgment);
                true
            }

            ConnectionState::SynReceived if reverse_direction && flags.syn && flags.ack => {
                let (Some(sequence), Some(acknowledgment), Some(payload)) =
                    (sequence_number, acknowledgment_number, payload_length)
                else {
                    return false;
                };

                Some(sequence) == connection.reverse_initial_sequence
                    && Some(sequence.wrapping_add(payload).wrapping_add(1))
                        == connection.reverse_next_sequence
                    && Some(acknowledgment) == connection.original_next_sequence
                    && window_scale == connection.reverse_window_scale_offer
                    && sack_permitted == connection.reverse_sack_permitted
            }

            ConnectionState::SynReceived
                if !reverse_direction && flags.ack && !flags.syn && !flags.fin && !flags.rst =>
            {
                let (Some(sequence), Some(acknowledgment)) =
                    (sequence_number, acknowledgment_number)
                else {
                    return false;
                };

                let valid = connection
                    .original_next_sequence
                    .is_some_and(|expected| sequence == expected)
                    && Some(acknowledgment) == connection.reverse_next_sequence;

                if valid {
                    connection.original_last_acknowledgment = Some(acknowledgment);
                }

                valid
            }

            ConnectionState::SynReceived if !reverse_direction && flags.syn && !flags.ack => {
                let Some(sequence) = sequence_number else {
                    return false;
                };

                connection
                    .original_next_sequence
                    .is_some_and(|next| sequence == next.wrapping_sub(1))
                    && window_scale == connection.original_window_scale_offer
                    && sack_permitted == connection.original_sack_permitted
            }

            _ => true,
        }
    }
    /// Compare TCP sequence numbers using 32-bit serial arithmetic.
    fn tcp_sequence_leq(left: u32, right: u32) -> bool {
        right.wrapping_sub(left) < 0x8000_0000
    }

    /// Apply an advertised receive window only when its WL1/WL2
    /// coordinates are newer than the last accepted update.
    fn update_receive_window(
        connection: &mut Connection,
        reverse_direction: bool,
        sequence_number: Option<u32>,
        acknowledgment_number: Option<u32>,
        window_size: Option<u16>,
    ) {
        let (Some(sequence), Some(acknowledgment), Some(window)) =
            (sequence_number, acknowledgment_number, window_size)
        else {
            return;
        };

        let (last_sequence, last_ack) = if reverse_direction {
            (
                connection.reverse_window_update_sequence,
                connection.reverse_window_update_ack,
            )
        } else {
            (
                connection.original_window_update_sequence,
                connection.original_window_update_ack,
            )
        };

        let is_newer = match (last_sequence, last_ack) {
            (Some(old_sequence), Some(old_ack)) => {
                sequence != old_sequence && Self::tcp_sequence_leq(old_sequence, sequence)
                    || sequence == old_sequence && Self::tcp_sequence_leq(old_ack, acknowledgment)
            }
            _ => true,
        };

        if !is_newer {
            return;
        }

        if reverse_direction {
            connection.reverse_receive_window = Some(window);
            connection.reverse_window_update_sequence = Some(sequence);
            connection.reverse_window_update_ack = Some(acknowledgment);
        } else {
            connection.original_receive_window = Some(window);
            connection.original_window_update_sequence = Some(sequence);
            connection.original_window_update_ack = Some(acknowledgment);
        }
    }

    /// Validate sequence space and ACK bounds after the handshake.
    fn validate_established_segment(
        connection: &mut Connection,
        flags: &TcpFlags,
        reverse_direction: bool,
        sequence_number: Option<u32>,
        acknowledgment_number: Option<u32>,
        payload_length: Option<u32>,
    ) -> bool {
        if !matches!(
            connection.state,
            ConnectionState::Established
                | ConnectionState::FinWait1
                | ConnectionState::FinWait2
                | ConnectionState::CloseWait
                | ConnectionState::LastAck
                | ConnectionState::Closing
        ) {
            return true;
        }

        let (
            expected_sequence,
            peer_next_sequence,
            peer_initial_sequence,
            peer_window,
            peer_window_scale,
            fin_seen,
            fin_sequence,
            fin_payload_length,
        ) = if reverse_direction {
            (
                connection.reverse_next_sequence,
                connection.original_next_sequence,
                connection.original_initial_sequence,
                connection.original_receive_window,
                connection.original_window_scale_offer,
                connection.reverse_fin_seen,
                connection.reverse_fin_sequence,
                connection.reverse_fin_payload_length,
            )
        } else {
            (
                connection.original_next_sequence,
                connection.reverse_next_sequence,
                connection.reverse_initial_sequence,
                connection.reverse_receive_window,
                connection.reverse_window_scale_offer,
                connection.original_fin_seen,
                connection.original_fin_sequence,
                connection.original_fin_payload_length,
            )
        };

        let (Some(sequence), Some(expected), Some(payload)) =
            (sequence_number, expected_sequence, payload_length)
        else {
            return false;
        };

        if fin_seen {
            if flags.fin {
                // Accept a FIN retransmission only when its sequence-space
                // range ends at the already recorded next sequence.
                let retransmitted_end = sequence.wrapping_add(payload).wrapping_add(1);
                if Some(sequence) != fin_sequence
                    || Some(payload) != fin_payload_length
                    || retransmitted_end != expected
                {
                    return false;
                }
            } else if payload != 0 || sequence != expected {
                return false;
            }
        } else if sequence != expected {
            return false;
        }

        let segment_length = payload.saturating_add(u32::from(flags.fin));

        if segment_length > 0 {
            let Some(window) = peer_window else {
                return false;
            };

            let shift = if connection.window_scale_negotiated {
                u32::from(peer_window_scale.unwrap_or(0))
            } else {
                0
            };
            let effective_window = u32::from(window) << shift;

            if effective_window == 0 || segment_length > effective_window {
                return false;
            }
        }

        if flags.ack {
            let (Some(acknowledgment), Some(peer_next), Some(peer_initial)) = (
                acknowledgment_number,
                peer_next_sequence,
                peer_initial_sequence,
            ) else {
                return false;
            };

            let acknowledgment_floor = peer_initial.wrapping_add(1);
            if !Self::tcp_sequence_leq(acknowledgment_floor, acknowledgment)
                || !Self::tcp_sequence_leq(acknowledgment, peer_next)
            {
                return false;
            }

            let last_acknowledgment = if reverse_direction {
                connection.reverse_last_acknowledgment
            } else {
                connection.original_last_acknowledgment
            };

            // Older and duplicate ACKs are valid, but must not move
            // the recorded acknowledgment progress backwards.
            if last_acknowledgment.is_none_or(|last| Self::tcp_sequence_leq(last, acknowledgment)) {
                if reverse_direction {
                    connection.reverse_last_acknowledgment = Some(acknowledgment);
                } else {
                    connection.original_last_acknowledgment = Some(acknowledgment);
                }
            }
        }

        true
    }

    /// Validate and record SACK blocks against the peer's known sequence space.
    fn validate_sack_blocks(
        connection: &mut Connection,
        reverse_direction: bool,
        flags: &TcpFlags,
        sack_blocks: &[(u32, u32)],
    ) -> bool {
        if sack_blocks.is_empty() {
            return true;
        }

        if !flags.ack || flags.syn || flags.rst || !connection.sack_negotiated {
            return false;
        }

        let (peer_initial, peer_next) = if reverse_direction {
            (
                connection.original_initial_sequence,
                connection.original_next_sequence,
            )
        } else {
            (
                connection.reverse_initial_sequence,
                connection.reverse_next_sequence,
            )
        };

        let (Some(initial), Some(next)) = (peer_initial, peer_next) else {
            return false;
        };

        let sequence_floor = initial.wrapping_add(1);

        for &(left, right) in sack_blocks {
            let block_length = right.wrapping_sub(left);

            if block_length == 0
                || block_length >= 0x8000_0000
                || !Self::tcp_sequence_leq(sequence_floor, left)
                || !Self::tcp_sequence_leq(right, next)
            {
                return false;
            }
        }

        if reverse_direction {
            connection.reverse_sack_blocks = sack_blocks.to_vec();
        } else {
            connection.original_sack_blocks = sack_blocks.to_vec();
        }

        true
    }

    /// Process a TCP packet transactionally.
    /// Invalid packets must not mutate tracked connection state.
    fn process_tcp_packet(connection: &mut Connection, context: &TcpPacketContext<'_>) -> bool {
        let mut candidate = connection.clone();

        if !Self::process_tcp_packet_inner(&mut candidate, context) {
            return false;
        }

        *connection = candidate;
        true
    }

    /// Validate and update a candidate TCP connection.
    fn process_tcp_packet_inner(
        connection: &mut Connection,
        context: &TcpPacketContext<'_>,
    ) -> bool {
        let flags = context.flags;
        let reverse_direction = context.reverse_direction;
        let sequence_number = context.sequence_number;
        let acknowledgment_number = context.acknowledgment_number;
        let payload_length = context.payload_length;

        // Reject impossible TCP flag combinations.
        if (flags.syn && (flags.fin || flags.rst)) || (flags.fin && flags.rst) {
            return false;
        }
        if flags.rst
            && !Self::validate_rst_packet(
                connection,
                reverse_direction,
                sequence_number,
                acknowledgment_number,
                flags.ack,
            )
        {
            return false;
        }

        if !Self::validate_handshake_packet(connection, context) {
            return false;
        }
        if !Self::validate_established_segment(
            connection,
            flags,
            reverse_direction,
            sequence_number,
            acknowledgment_number,
            payload_length,
        ) {
            return false;
        }

        if !Self::validate_sack_blocks(connection, reverse_direction, flags, context.sack_blocks) {
            return false;
        }

        // RST packets must never update the advertised receive window.
        if flags.ack && !flags.rst {
            Self::update_receive_window(
                connection,
                reverse_direction,
                sequence_number,
                acknowledgment_number,
                context.window_size,
            );
        }

        // TIME_WAIT connections reject further packets.
        if connection.state == ConnectionState::TimeWait {
            return false;
        }
        // RST immediately closes the tracked connection.
        if flags.rst {
            connection.set_state(ConnectionState::Closed);
            connection.record_packet(context.packet_size, context.timestamp);
            return true;
        }

        // Handle established traffic and TCP teardown.
        let current_state = connection.state.clone();
        let next_state = Self::next_tcp_state(&current_state, flags, reverse_direction);

        if next_state.is_none() {
            return false;
        }

        let Some(sequence) = sequence_number else {
            return false;
        };
        let Some(payload) = payload_length else {
            return false;
        };

        // Advance the sender's sequence space. FIN consumes one sequence number.
        let next_sequence = sequence
            .wrapping_add(payload)
            .wrapping_add(u32::from(flags.syn))
            .wrapping_add(u32::from(flags.fin));

        if reverse_direction {
            connection.reverse_next_sequence = Some(next_sequence);
        } else {
            connection.original_next_sequence = Some(next_sequence);
        }

        // An ACK acknowledges a FIN only when it covers the FIN sequence number.
        if flags.ack {
            let Some(acknowledgment) = acknowledgment_number else {
                return false;
            };

            if reverse_direction
                && connection.original_fin_seen
                && connection
                    .original_next_sequence
                    .is_some_and(|fin_end| Self::tcp_sequence_leq(fin_end, acknowledgment))
            {
                connection.original_fin_acked = true;
            }

            if !reverse_direction
                && connection.reverse_fin_seen
                && connection
                    .reverse_next_sequence
                    .is_some_and(|fin_end| Self::tcp_sequence_leq(fin_end, acknowledgment))
            {
                connection.reverse_fin_acked = true;
            }
        }

        if flags.fin && reverse_direction && !connection.reverse_fin_seen {
            connection.reverse_fin_sequence = sequence_number;
            connection.reverse_fin_payload_length = payload_length;
            connection.reverse_fin_seen = true;
        }

        if flags.fin && !reverse_direction && !connection.original_fin_seen {
            connection.original_fin_sequence = sequence_number;
            connection.original_fin_payload_length = payload_length;
            connection.original_fin_seen = true;
        }

        if matches!(
            current_state,
            ConnectionState::Established
                | ConnectionState::FinWait1
                | ConnectionState::FinWait2
                | ConnectionState::CloseWait
                | ConnectionState::LastAck
                | ConnectionState::Closing
        ) {
            let state = Self::derive_tcp_teardown_state(connection, &current_state);
            connection.set_state(state);
        } else if let Some(state) = next_state {
            connection.set_state(state);
        }

        connection.record_packet(context.packet_size, context.timestamp);
        true
    }

    /// Validate a packet without modifying the live connection table.
    /// The returned proposal must be committed only after its packet verdict succeeds.
    pub fn preview_packet(
        &self,
        packet: &PacketMetadata,
        packet_size: u64,
        timestamp: u64,
    ) -> Option<ConnectionProposal> {
        let key = Self::build_key(packet)?;
        let reverse = Self::reverse_key(&key);
        let current = self.connections.get(&key);
        let reverse_current = self.connections.get(&reverse);
        let mut changes = Vec::new();

        match key.protocol {
            TransportProtocol::Tcp => {
                let flags = packet.tcp_flags.as_ref()?;

                if (flags.syn && (flags.fin || flags.rst)) || (flags.fin && flags.rst) {
                    return None;
                }

                let fresh_syn = flags.syn && !flags.ack && !flags.fin && !flags.rst;
                if fresh_syn
                    && (packet.tcp_sequence_number.is_none() || packet.tcp_payload_length.is_none())
                {
                    return None;
                }

                let key_closed =
                    current.is_some_and(|connection| connection.state == ConnectionState::Closed);
                let reverse_closed = reverse_current
                    .is_some_and(|connection| connection.state == ConnectionState::Closed);

                // A closed matching tuple must not be discarded when an active
                // reverse-direction entry would receive and reject this SYN.
                let key_active = current.is_some() && !key_closed;
                let reverse_active = reverse_current.is_some() && !reverse_closed;

                if fresh_syn && ((key_closed && reverse_active) || (reverse_closed && key_active)) {
                    return None;
                }

                // Prefer an existing active connection in the packet direction.
                if let Some(connection) = current.filter(|_| !(fresh_syn && key_closed)) {
                    let mut candidate = connection.clone();
                    let context = TcpPacketContext {
                        flags,
                        reverse_direction: false,
                        sequence_number: packet.tcp_sequence_number,
                        acknowledgment_number: packet.tcp_acknowledgment_number,
                        payload_length: packet.tcp_payload_length,
                        window_size: packet.tcp_window_size,
                        window_scale: packet.tcp_window_scale,
                        sack_permitted: packet.tcp_sack_permitted,
                        sack_blocks: &packet.tcp_sack_blocks,
                        packet_size,
                        timestamp,
                    };
                    if !Self::process_tcp_packet(&mut candidate, &context) {
                        return None;
                    }
                    changes.push(ConnectionChange {
                        key: key.clone(),
                        expected: Some(connection.clone()),
                        replacement: Some(candidate),
                    });

                    if fresh_syn && reverse_closed {
                        changes.push(ConnectionChange {
                            key: reverse,
                            expected: reverse_current.cloned(),
                            replacement: None,
                        });
                    }
                    return Some(ConnectionProposal { changes });
                }

                // A packet matching an active reverse-direction connection
                // is validated as reverse traffic.
                if let Some(connection) = reverse_current.filter(|_| !reverse_closed) {
                    let mut candidate = connection.clone();
                    let context = TcpPacketContext {
                        flags,
                        reverse_direction: true,
                        sequence_number: packet.tcp_sequence_number,
                        acknowledgment_number: packet.tcp_acknowledgment_number,
                        payload_length: packet.tcp_payload_length,
                        window_size: packet.tcp_window_size,
                        window_scale: packet.tcp_window_scale,
                        sack_permitted: packet.tcp_sack_permitted,
                        sack_blocks: &packet.tcp_sack_blocks,
                        packet_size,
                        timestamp,
                    };
                    if !Self::process_tcp_packet(&mut candidate, &context) {
                        return None;
                    }
                    changes.push(ConnectionChange {
                        key: reverse,
                        expected: Some(connection.clone()),
                        replacement: Some(candidate),
                    });
                    return Some(ConnectionProposal { changes });
                }

                // A new TCP connection must begin with a valid SYN.
                if !fresh_syn {
                    return None;
                }

                let removed_count = usize::from(key_closed) + usize::from(reverse_closed);
                let resulting_count = self.connections.len().saturating_sub(removed_count);
                let replacing_key = key_closed;

                if !replacing_key && resulting_count >= self.max_connections {
                    return None;
                }

                let sequence = packet.tcp_sequence_number?;
                let payload = packet.tcp_payload_length?;
                let mut candidate = Connection::new(key.clone(), timestamp);
                candidate.set_state(ConnectionState::SynSent);
                candidate.original_initial_sequence = Some(sequence);
                candidate.original_next_sequence =
                    Some(sequence.wrapping_add(payload).wrapping_add(1));
                candidate.original_receive_window = packet.tcp_window_size;
                candidate.original_window_scale_offer = packet.tcp_window_scale;
                candidate.original_sack_permitted = packet.tcp_sack_permitted;
                candidate.original_window_update_sequence = Some(sequence);
                candidate.original_window_update_ack = Some(0);
                candidate.record_packet(packet_size, timestamp);

                changes.push(ConnectionChange {
                    key: key.clone(),
                    expected: current.cloned(),
                    replacement: Some(candidate),
                });

                if reverse_closed {
                    changes.push(ConnectionChange {
                        key: reverse,
                        expected: reverse_current.cloned(),
                        replacement: None,
                    });
                }

                Some(ConnectionProposal { changes })
            }

            TransportProtocol::Udp => {
                if let Some(connection) = current {
                    let mut candidate = connection.clone();
                    candidate.record_packet(packet_size, timestamp);
                    changes.push(ConnectionChange {
                        key,
                        expected: Some(connection.clone()),
                        replacement: Some(candidate),
                    });
                    return Some(ConnectionProposal { changes });
                }

                if let Some(connection) = reverse_current {
                    let mut candidate = connection.clone();
                    candidate.record_packet(packet_size, timestamp);
                    candidate.set_state(ConnectionState::Established);
                    changes.push(ConnectionChange {
                        key: reverse,
                        expected: Some(connection.clone()),
                        replacement: Some(candidate),
                    });
                    return Some(ConnectionProposal { changes });
                }

                if self.connections.len() >= self.max_connections {
                    return None;
                }

                let mut candidate = Connection::new(key.clone(), timestamp);
                candidate.record_packet(packet_size, timestamp);
                changes.push(ConnectionChange {
                    key,
                    expected: None,
                    replacement: Some(candidate),
                });
                Some(ConnectionProposal { changes })
            }
        }
    }

    /// Atomically apply a previewed proposal if all expected entries are unchanged.
    /// Returns false without modifying the table if the proposal is stale.
    pub fn commit(&mut self, proposal: ConnectionProposal) -> bool {
        if proposal.changes.is_empty() {
            return false;
        }

        // Validate every expected entry before applying any operation.
        for change in &proposal.changes {
            if self.connections.get(&change.key) != change.expected.as_ref() {
                return false;
            }
        }

        // Recheck capacity because other proposals may have committed since preview.
        let additions = proposal
            .changes
            .iter()
            .filter(|change| change.expected.is_none() && change.replacement.is_some())
            .count();
        let removals = proposal
            .changes
            .iter()
            .filter(|change| change.expected.is_some() && change.replacement.is_none())
            .count();

        let projected_count = self
            .connections
            .len()
            .checked_add(additions)
            .and_then(|count| count.checked_sub(removals));

        if !projected_count.is_some_and(|count| count <= self.max_connections) {
            return false;
        }

        for change in proposal.changes {
            match change.replacement {
                Some(connection) => {
                    self.connections.insert(change.key, connection);
                }
                None => {
                    self.connections.remove(&change.key);
                }
            }
        }

        true
    }

    /// Track a packet and update or create its connection.
    pub fn track_packet(
        &mut self,
        packet: &PacketMetadata,
        packet_size: u64,
        timestamp: u64,
    ) -> bool {
        let key = match Self::build_key(packet) {
            Some(key) => key,
            None => return false,
        };

        let reverse = Self::reverse_key(&key);

        match key.protocol {
            TransportProtocol::Tcp => {
                let flags = match &packet.tcp_flags {
                    Some(flags) => flags,
                    None => return false,
                };

                // Reject impossible TCP flag combinations.
                if (flags.syn && (flags.fin || flags.rst)) || (flags.fin && flags.rst) {
                    return false;
                }

                // A fresh SYN may reuse a tuple only after the prior connection
                // has entered Closed. Validate metadata before changing tracker state.
                let fresh_syn = flags.syn && !flags.ack && !flags.fin && !flags.rst;

                let fresh_syn_metadata = if fresh_syn {
                    match (packet.tcp_sequence_number, packet.tcp_payload_length) {
                        (Some(sequence), Some(payload)) => Some((sequence, payload)),
                        _ => return false,
                    }
                } else {
                    None
                };

                // Preserve both entries when tuple reuse collides with an
                // active connection in the opposite direction.
                let key_is_closed = self
                    .connections
                    .get(&key)
                    .is_some_and(|connection| connection.state == ConnectionState::Closed);
                let reverse_is_closed = self
                    .connections
                    .get(&reverse)
                    .is_some_and(|connection| connection.state == ConnectionState::Closed);
                let key_is_active = self.connections.contains_key(&key) && !key_is_closed;
                let reverse_is_active =
                    self.connections.contains_key(&reverse) && !reverse_is_closed;

                if fresh_syn
                    && ((key_is_closed && reverse_is_active)
                        || (reverse_is_closed && key_is_active))
                {
                    return false;
                }

                if self
                    .connections
                    .get(&key)
                    .is_some_and(|connection| connection.state == ConnectionState::Closed)
                    && fresh_syn
                {
                    self.connections.remove(&key);
                }

                if self
                    .connections
                    .get(&reverse)
                    .is_some_and(|connection| connection.state == ConnectionState::Closed)
                    && fresh_syn
                {
                    self.connections.remove(&reverse);
                }

                if let Some(connection) = self.connections.get_mut(&key) {
                    let context = TcpPacketContext {
                        flags,
                        reverse_direction: false,
                        sequence_number: packet.tcp_sequence_number,
                        acknowledgment_number: packet.tcp_acknowledgment_number,
                        payload_length: packet.tcp_payload_length,
                        window_size: packet.tcp_window_size,
                        window_scale: packet.tcp_window_scale,
                        sack_permitted: packet.tcp_sack_permitted,
                        sack_blocks: &packet.tcp_sack_blocks,
                        packet_size,
                        timestamp,
                    };
                    return Self::process_tcp_packet(connection, &context);
                }

                if let Some(connection) = self.connections.get_mut(&reverse) {
                    let context = TcpPacketContext {
                        flags,
                        reverse_direction: true,
                        sequence_number: packet.tcp_sequence_number,
                        acknowledgment_number: packet.tcp_acknowledgment_number,
                        payload_length: packet.tcp_payload_length,
                        window_size: packet.tcp_window_size,
                        window_scale: packet.tcp_window_scale,
                        sack_permitted: packet.tcp_sack_permitted,
                        sack_blocks: &packet.tcp_sack_blocks,
                        packet_size,
                        timestamp,
                    };
                    return Self::process_tcp_packet(connection, &context);
                }

                // A new TCP connection must begin with SYN only.
                if !fresh_syn {
                    return false;
                }

                if self.connections.len() >= self.max_connections {
                    return false;
                }

                let (sequence_number, payload_length) =
                    fresh_syn_metadata.expect("validated fresh SYN metadata");

                let mut connection = Connection::new(key.clone(), timestamp);
                connection.set_state(ConnectionState::SynSent);
                connection.original_initial_sequence = Some(sequence_number);
                connection.original_next_sequence =
                    Some(sequence_number.wrapping_add(payload_length).wrapping_add(1));
                connection.original_receive_window = packet.tcp_window_size;
                connection.original_window_scale_offer = packet.tcp_window_scale;
                connection.original_sack_permitted = packet.tcp_sack_permitted;
                connection.original_window_update_sequence = Some(sequence_number);
                connection.original_window_update_ack = Some(0);
                connection.record_packet(packet_size, timestamp);
                self.connections.insert(key, connection);
                true
            }

            TransportProtocol::Udp => {
                if let Some(connection) = self.connections.get_mut(&key) {
                    connection.record_packet(packet_size, timestamp);
                    return true;
                }

                if let Some(connection) = self.connections.get_mut(&reverse) {
                    connection.record_packet(packet_size, timestamp);
                    connection.set_state(ConnectionState::Established);
                    return true;
                }

                if self.connections.len() >= self.max_connections {
                    return false;
                }

                let mut connection = Connection::new(key.clone(), timestamp);
                connection.record_packet(packet_size, timestamp);

                self.connections.insert(key, connection);
                true
            }
        }
    }

    /// Remove connections that have exceeded their idle timeout.
    /// Returns the number of expired connections removed.
    pub fn expire_connections(&mut self, current_time: u64) -> usize {
        let previous_count = self.connections.len();

        self.connections.retain(|_, connection| {
            let timeout = match (&connection.key.protocol, &connection.state) {
                (TransportProtocol::Tcp, ConnectionState::TimeWait) => TCP_TIME_WAIT_TIMEOUT,
                (TransportProtocol::Tcp, ConnectionState::Closed) => TCP_CLOSED_TIMEOUT,
                (TransportProtocol::Tcp, _) => TCP_TIMEOUT,
                (TransportProtocol::Udp, _) => UDP_TIMEOUT,
            };
            let idle_time = current_time.saturating_sub(connection.last_seen);

            idle_time < timeout
        });

        previous_count - self.connections.len()
    }
}

impl Default for ConnectionTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::TcpFlags;
    use std::net::IpAddr;

    const CLIENT_IP: &str = "192.168.1.10";
    const SERVER_IP: &str = "192.168.1.20";
    const CLIENT_PORT: u16 = 51514;
    const SERVER_PORT: u16 = 443;

    fn create_tcp_packet(
        source_ip: &str,
        destination_ip: &str,
        source_port: u16,
        destination_port: u16,
    ) -> PacketMetadata {
        PacketMetadata::new(
            source_ip.parse::<IpAddr>().unwrap(),
            destination_ip.parse::<IpAddr>().unwrap(),
            Protocol::Tcp,
            Some(source_port),
            Some(destination_port),
        )
    }

    fn create_tcp_packet_with_flags(
        source_ip: &str,
        destination_ip: &str,
        source_port: u16,
        destination_port: u16,
        flags: TcpFlags,
    ) -> PacketMetadata {
        let (sequence_number, acknowledgment_number) = if flags.syn && !flags.ack {
            (1000, 0)
        } else if flags.syn && flags.ack {
            (5000, 1001)
        } else if source_ip == CLIENT_IP {
            (1001, 5001)
        } else {
            (5001, 1001)
        };

        create_tcp_packet(source_ip, destination_ip, source_port, destination_port)
            .with_tcp_flags(flags)
            .with_tcp_sequence_numbers(sequence_number, acknowledgment_number)
            .with_tcp_payload_length(0)
            .with_tcp_window_size(4096)
    }

    fn syn_packet() -> PacketMetadata {
        create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                syn: true,
                ..Default::default()
            },
        )
    }

    fn syn_ack_packet() -> PacketMetadata {
        create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                syn: true,
                ack: true,
                ..Default::default()
            },
        )
    }

    fn ack_packet() -> PacketMetadata {
        create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
    }

    fn establish_connection(tracker: &mut ConnectionTracker) {
        let syn = syn_packet();
        let syn_ack = syn_ack_packet();
        let ack = ack_packet();

        assert!(tracker.track_packet(&syn, 1000, 1000));
        assert!(tracker.track_packet(&syn_ack, 500, 1005));
        assert!(tracker.track_packet(&ack, 100, 1010));
    }

    #[test]
    fn test_preview_commit_applies_original_window_scale_to_reverse_data() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet()
            .with_tcp_sequence_numbers(1000, 0)
            .with_tcp_window_size(64240)
            .with_tcp_options(Some(10), true, vec![]);

        let syn_ack = syn_ack_packet()
            .with_tcp_sequence_numbers(5000, 1001)
            .with_tcp_window_size(65160)
            .with_tcp_options(Some(7), true, vec![]);

        let ack = ack_packet()
            .with_tcp_sequence_numbers(1001, 5001)
            .with_tcp_window_size(63);

        for (packet, timestamp) in [(&syn, 1000), (&syn_ack, 1005), (&ack, 1010)] {
            let proposal = tracker.preview_packet(packet, 60, timestamp).unwrap();
            assert!(tracker.commit(proposal));
        }

        let server_data = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001)
        .with_tcp_payload_length(155);

        let proposal = tracker.preview_packet(&server_data, 215, 1015);
        assert!(
            proposal.is_some(),
            "155-byte server segment should fit the client's scaled 64,512-byte receive window"
        );
        assert!(tracker.commit(proposal.unwrap()));
    }

    #[test]
    fn test_preview_new_tcp_connection_does_not_mutate_tracker() {
        let mut tracker = ConnectionTracker::new();
        let packet = syn_packet();

        let proposal = tracker.preview_packet(&packet, 1000, 1000);

        assert!(proposal.is_some());
        assert_eq!(tracker.connection_count(), 0);

        assert!(tracker.commit(proposal.unwrap()));
        assert_eq!(tracker.connection_count(), 1);

        let connection = tracker.find_connection(&packet).unwrap();
        assert_eq!(connection.state, ConnectionState::SynSent);
        assert_eq!(connection.packets_seen, 1);
    }

    #[test]
    fn test_stale_connection_proposal_is_rejected_without_mutation() {
        let mut tracker = ConnectionTracker::new();
        let packet = syn_packet();

        let proposal = tracker.preview_packet(&packet, 1000, 1000).unwrap();

        assert!(tracker.track_packet(&packet, 1000, 1000));
        let before = tracker.find_connection(&packet).unwrap().clone();

        assert!(!tracker.commit(proposal));

        let after = tracker.find_connection(&packet).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_invalid_packet_preview_does_not_mutate_connection() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let reference = syn_packet();
        let invalid_ack = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5002);

        let before = tracker.find_connection(&reference).unwrap().clone();

        assert!(tracker.preview_packet(&invalid_ack, 60, 1020).is_none());

        let after = tracker.find_connection(&reference).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_udp_preview_and_commit_new_connection() {
        let mut tracker = ConnectionTracker::new();
        let packet = PacketMetadata::new(
            CLIENT_IP.parse().unwrap(),
            SERVER_IP.parse().unwrap(),
            Protocol::Udp,
            Some(53000),
            Some(53),
        );

        let proposal = tracker.preview_packet(&packet, 512, 1000).unwrap();

        assert_eq!(tracker.connection_count(), 0);
        assert!(tracker.commit(proposal));

        let connection = tracker.find_connection(&packet).unwrap();
        assert_eq!(connection.state, ConnectionState::New);
        assert_eq!(connection.packets_seen, 1);
        assert_eq!(connection.bytes_seen, 512);
    }

    #[test]
    fn test_udp_reverse_preview_commits_established_state() {
        let mut tracker = ConnectionTracker::new();
        let outbound = PacketMetadata::new(
            CLIENT_IP.parse().unwrap(),
            SERVER_IP.parse().unwrap(),
            Protocol::Udp,
            Some(53000),
            Some(53),
        );
        let inbound = PacketMetadata::new(
            SERVER_IP.parse().unwrap(),
            CLIENT_IP.parse().unwrap(),
            Protocol::Udp,
            Some(53),
            Some(53000),
        );

        let first = tracker.preview_packet(&outbound, 512, 1000).unwrap();
        assert!(tracker.commit(first));

        let before = tracker.find_connection(&outbound).unwrap().clone();
        let response = tracker.preview_packet(&inbound, 128, 1005).unwrap();

        assert_eq!(tracker.find_connection(&outbound).unwrap(), &before);
        assert!(tracker.commit(response));

        let after = tracker.find_connection(&outbound).unwrap();
        assert_eq!(after.state, ConnectionState::Established);
        assert_eq!(after.packets_seen, 2);
        assert_eq!(after.bytes_seen, 640);
    }

    #[test]
    fn test_commit_rechecks_connection_capacity() {
        let mut tracker = ConnectionTracker::with_limit(1);
        let first = syn_packet();
        let second = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT + 1,
            SERVER_PORT,
            TcpFlags {
                syn: true,
                ..Default::default()
            },
        );

        let first_proposal = tracker.preview_packet(&first, 100, 1000).unwrap();
        let second_proposal = tracker.preview_packet(&second, 100, 1000).unwrap();

        assert!(tracker.commit(first_proposal));
        assert!(!tracker.commit(second_proposal));
        assert_eq!(tracker.connection_count(), 1);
        assert!(tracker.find_connection(&first).is_some());
        assert!(tracker.find_connection(&second).is_none());
    }

    #[test]
    fn test_preview_and_commit_closed_tcp_tuple_reuse() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let reset = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001);

        assert!(tracker.track_packet(&reset, 60, 1020));
        assert_eq!(
            tracker.find_connection(&reset).unwrap().state,
            ConnectionState::Closed
        );

        let fresh_syn = syn_packet().with_tcp_sequence_numbers(7000, 0);
        let proposal = tracker.preview_packet(&fresh_syn, 80, 1030).unwrap();

        assert_eq!(
            tracker.find_connection(&fresh_syn).unwrap().state,
            ConnectionState::Closed
        );
        assert!(tracker.commit(proposal));

        let connection = tracker.find_connection(&fresh_syn).unwrap();
        assert_eq!(connection.state, ConnectionState::SynSent);
        assert_eq!(connection.original_next_sequence, Some(7001));
        assert_eq!(connection.packets_seen, 1);
    }

    #[test]
    fn test_established_data_packet_advances_sequence_number() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let data_packet = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001)
        .with_tcp_payload_length(5);

        assert!(tracker.track_packet(&data_packet, 65, 1020));

        let connection = tracker.find_connection(&data_packet).unwrap();
        assert_eq!(connection.original_next_sequence, Some(1006));

        let next_ack = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1006, 5001);

        assert!(tracker.track_packet(&next_ack, 60, 1025));
    }

    #[test]
    fn test_new_connection_starts_in_syn_sent() {
        let mut tracker = ConnectionTracker::new();
        let packet = syn_packet();

        assert!(tracker.track_packet(&packet, 1500, 1000));
        assert_eq!(tracker.connection_count(), 1);

        let connection = tracker.find_connection(&packet).unwrap();

        assert_eq!(connection.state, ConnectionState::SynSent);
        assert_eq!(connection.packets_seen, 1);
        assert_eq!(connection.bytes_seen, 1500);
    }

    #[test]
    fn test_syn_ack_moves_connection_to_syn_received() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet();
        let syn_ack = syn_ack_packet();

        assert!(tracker.track_packet(&syn, 1000, 1000));
        assert!(tracker.track_packet(&syn_ack, 500, 1005));

        let connection = tracker.find_connection(&syn).unwrap();

        assert_eq!(connection.state, ConnectionState::SynReceived);
        assert_eq!(connection.packets_seen, 2);
    }

    #[test]
    fn test_invalid_syn_ack_acknowledgment_is_rejected() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet();
        let invalid_syn_ack = syn_ack_packet().with_tcp_sequence_numbers(5000, 1002);

        assert!(tracker.track_packet(&syn, 1000, 1000));
        assert!(!tracker.track_packet(&invalid_syn_ack, 500, 1005));

        let connection = tracker.find_connection(&syn).unwrap();
        assert_eq!(connection.state, ConnectionState::SynSent);
        assert_eq!(connection.packets_seen, 1);
    }

    #[test]
    fn test_invalid_final_ack_sequence_is_rejected() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet();
        let syn_ack = syn_ack_packet();
        let invalid_ack = ack_packet().with_tcp_sequence_numbers(1002, 5001);

        assert!(tracker.track_packet(&syn, 1000, 1000));
        assert!(tracker.track_packet(&syn_ack, 500, 1005));
        assert!(!tracker.track_packet(&invalid_ack, 100, 1010));

        let connection = tracker.find_connection(&syn).unwrap();
        assert_eq!(connection.state, ConnectionState::SynReceived);
        assert_eq!(connection.packets_seen, 2);
    }

    #[test]
    fn test_invalid_established_ack_does_not_mutate_connection() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let reference = syn_packet();
        let invalid_ack = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5002);

        let before = tracker.find_connection(&reference).unwrap().clone();

        assert!(!tracker.track_packet(&invalid_ack, 60, 1020));

        let after = tracker.find_connection(&reference).unwrap();
        assert_eq!(after.state, before.state);
        assert_eq!(after.packets_seen, before.packets_seen);
        assert_eq!(after.bytes_seen, before.bytes_seen);
        assert_eq!(after.original_next_sequence, before.original_next_sequence);
        assert_eq!(after.reverse_next_sequence, before.reverse_next_sequence);

        let valid_ack = invalid_ack.with_tcp_sequence_numbers(1001, 5001);
        assert!(tracker.track_packet(&valid_ack, 60, 1025));
    }

    #[test]
    fn test_ack_progression_handles_sequence_wraparound() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let reference = syn_packet();
        let key = ConnectionTracker::build_key(&reference).unwrap();
        let connection = tracker.connections.get_mut(&key).unwrap();

        connection.original_initial_sequence = Some(0xffff_fffd);
        connection.original_next_sequence = Some(2);
        connection.reverse_last_acknowledgment = Some(0xffff_fffe);

        let make_ack = |acknowledgment| {
            create_tcp_packet_with_flags(
                SERVER_IP,
                CLIENT_IP,
                SERVER_PORT,
                CLIENT_PORT,
                TcpFlags {
                    ack: true,
                    ..Default::default()
                },
            )
            .with_tcp_sequence_numbers(5001, acknowledgment)
        };

        assert!(tracker.track_packet(&make_ack(0), 60, 1040));
        assert_eq!(
            tracker
                .find_connection(&reference)
                .unwrap()
                .reverse_last_acknowledgment,
            Some(0)
        );

        assert!(tracker.track_packet(&make_ack(1), 60, 1045));
        assert_eq!(
            tracker
                .find_connection(&reference)
                .unwrap()
                .reverse_last_acknowledgment,
            Some(1)
        );

        // This ACK is valid but older across the wraparound boundary.
        assert!(tracker.track_packet(&make_ack(0xffff_ffff), 60, 1050));
        assert_eq!(
            tracker
                .find_connection(&reference)
                .unwrap()
                .reverse_last_acknowledgment,
            Some(1)
        );
    }

    #[test]
    fn test_ack_progression_accepts_duplicate_and_stale_without_regression() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let reference = syn_packet();

        let connection = tracker.find_connection(&reference).unwrap();
        assert_eq!(connection.original_last_acknowledgment, Some(5001));
        assert_eq!(connection.reverse_last_acknowledgment, Some(1001));

        let client_data = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001)
        .with_tcp_payload_length(5);

        assert!(tracker.track_packet(&client_data, 65, 1020));

        let server_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1006);

        assert!(tracker.track_packet(&server_ack, 60, 1025));

        let connection = tracker.find_connection(&reference).unwrap();
        assert_eq!(connection.reverse_last_acknowledgment, Some(1006));

        // Duplicate ACK is valid and does not change progress.
        assert!(tracker.track_packet(&server_ack, 60, 1030));

        // Older ACK is valid but must not move progress backwards.
        let stale_ack = server_ack.clone().with_tcp_sequence_numbers(5001, 1003);
        assert!(tracker.track_packet(&stale_ack, 60, 1035));

        let connection = tracker.find_connection(&reference).unwrap();
        assert_eq!(connection.reverse_last_acknowledgment, Some(1006));
    }

    #[test]
    fn test_stale_window_sequence_update_is_rejected() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let mut connection = tracker.find_connection(&syn_packet()).unwrap().clone();
        let original_window = connection.original_receive_window;

        ConnectionTracker::update_receive_window(
            &mut connection,
            false,
            Some(1000),
            Some(5001),
            Some(1),
        );

        assert_eq!(connection.original_receive_window, original_window);
        assert_eq!(connection.original_window_update_sequence, Some(1001));
    }

    #[test]
    fn test_newer_window_sequence_update_is_accepted() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let mut connection = tracker.find_connection(&syn_packet()).unwrap().clone();

        ConnectionTracker::update_receive_window(
            &mut connection,
            false,
            Some(1002),
            Some(5001),
            Some(2048),
        );

        assert_eq!(connection.original_receive_window, Some(2048));
        assert_eq!(connection.original_window_update_sequence, Some(1002));
    }

    #[test]
    fn test_same_sequence_newer_ack_window_update_is_accepted() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let mut connection = tracker.find_connection(&syn_packet()).unwrap().clone();

        ConnectionTracker::update_receive_window(
            &mut connection,
            false,
            Some(1001),
            Some(5002),
            Some(2048),
        );

        assert_eq!(connection.original_receive_window, Some(2048));
        assert_eq!(connection.original_window_update_ack, Some(5002));
    }

    #[test]
    fn test_window_update_sequence_wraparound_is_accepted() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let mut connection = tracker.find_connection(&syn_packet()).unwrap().clone();
        connection.original_window_update_sequence = Some(u32::MAX - 1);
        connection.original_window_update_ack = Some(5001);

        ConnectionTracker::update_receive_window(
            &mut connection,
            false,
            Some(1),
            Some(5001),
            Some(2048),
        );

        assert_eq!(connection.original_receive_window, Some(2048));
        assert_eq!(connection.original_window_update_sequence, Some(1));
    }

    #[test]
    fn test_zero_receive_window_rejects_data() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let zero_window_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001)
        .with_tcp_window_size(0);

        assert!(tracker.track_packet(&zero_window_ack, 60, 1020));

        let data = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001)
        .with_tcp_payload_length(1);

        let before = tracker.find_connection(&data).unwrap().clone();

        assert!(!tracker.track_packet(&data, 61, 1025));

        let after = tracker.find_connection(&data).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_payload_larger_than_receive_window_is_rejected() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let data = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001)
        .with_tcp_payload_length(4097);

        let before = tracker.find_connection(&data).unwrap().clone();

        assert!(!tracker.track_packet(&data, 4157, 1020));

        let after = tracker.find_connection(&data).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_ack_below_peer_initial_sequence_boundary_is_rejected() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let invalid_ack = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5000);

        let before = tracker.find_connection(&invalid_ack).unwrap().clone();

        assert!(!tracker.track_packet(&invalid_ack, 60, 1020));

        let after = tracker.find_connection(&invalid_ack).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_tcp_handshake_sequence_number_wraparound() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet().with_tcp_sequence_numbers(u32::MAX, 0);

        let syn_ack = syn_ack_packet().with_tcp_sequence_numbers(5000, 0);

        let ack = ack_packet().with_tcp_sequence_numbers(0, 5001);

        assert!(tracker.track_packet(&syn, 1000, 1000));
        assert!(tracker.track_packet(&syn_ack, 500, 1005));
        assert!(tracker.track_packet(&ack, 100, 1010));

        let connection = tracker.find_connection(&syn).unwrap();

        assert_eq!(connection.state, ConnectionState::Established);
        assert_eq!(connection.original_next_sequence, Some(0));
        assert_eq!(connection.reverse_next_sequence, Some(5001));
    }

    #[test]
    fn test_ack_completes_tcp_handshake() {
        let mut tracker = ConnectionTracker::new();

        establish_connection(&mut tracker);

        let packet = syn_packet();
        let connection = tracker.find_connection(&packet).unwrap();

        assert_eq!(connection.state, ConnectionState::Established);
        assert_eq!(connection.packets_seen, 3);
    }

    #[test]
    fn test_same_direction_packet_updates_established_connection() {
        let mut tracker = ConnectionTracker::new();

        establish_connection(&mut tracker);

        let packet = ack_packet();

        assert!(tracker.track_packet(&packet, 500, 1015));

        let connection = tracker.find_connection(&packet).unwrap();

        assert_eq!(tracker.connection_count(), 1);
        assert_eq!(connection.state, ConnectionState::Established);
        assert_eq!(connection.packets_seen, 4);
        assert_eq!(connection.bytes_seen, 2100);
        assert_eq!(connection.last_seen, 1015);
    }

    #[test]
    fn test_reverse_direction_handshake_tracking() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet();
        let syn_ack = syn_ack_packet();
        let ack = ack_packet();

        assert!(tracker.track_packet(&syn, 1000, 1000));
        assert!(tracker.track_packet(&syn_ack, 500, 1005));
        assert!(tracker.track_packet(&ack, 100, 1010));

        let connection = tracker.find_connection(&syn_ack).unwrap();

        assert_eq!(tracker.connection_count(), 1);
        assert_eq!(connection.state, ConnectionState::Established);
        assert_eq!(connection.packets_seen, 3);
        assert_eq!(connection.bytes_seen, 1600);
    }

    #[test]
    fn test_fin_moves_connection_to_fin_wait1() {
        let mut tracker = ConnectionTracker::new();

        establish_connection(&mut tracker);

        let fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        );

        assert!(tracker.track_packet(&fin, 100, 1015));

        let connection = tracker.find_connection(&fin).unwrap();

        assert_eq!(connection.state, ConnectionState::FinWait1);
    }

    #[test]
    fn test_future_ack_cannot_acknowledge_fin() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let reference = syn_packet();

        let client_fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001);

        assert!(tracker.track_packet(&client_fin, 100, 1015));

        let before = tracker.find_connection(&reference).unwrap().clone();
        assert_eq!(before.original_next_sequence, Some(1002));
        assert!(before.original_fin_seen);
        assert!(!before.original_fin_acked);

        let future_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1003);

        assert!(!tracker.track_packet(&future_ack, 60, 1020));

        let after = tracker.find_connection(&reference).unwrap();
        assert_eq!(after.packets_seen, before.packets_seen);
        assert_eq!(after.bytes_seen, before.bytes_seen);
        assert_eq!(after.reverse_next_sequence, before.reverse_next_sequence);
        assert!(!after.original_fin_acked);

        let valid_ack = future_ack.with_tcp_sequence_numbers(5001, 1002);
        assert!(tracker.track_packet(&valid_ack, 60, 1025));

        let connection = tracker.find_connection(&reference).unwrap();
        assert!(connection.original_fin_acked);
    }

    #[test]
    fn test_duplicate_fin_does_not_advance_sequence_twice() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let reference = syn_packet();

        let fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001);

        assert!(tracker.track_packet(&fin, 100, 1015));

        let before = tracker.find_connection(&reference).unwrap().clone();
        assert_eq!(before.original_next_sequence, Some(1002));
        assert!(before.original_fin_seen);

        // Retransmit the same FIN at the same sequence position.
        assert!(tracker.track_packet(&fin, 100, 1020));

        let after = tracker.find_connection(&reference).unwrap();
        assert_eq!(after.original_next_sequence, Some(1002));
        assert_eq!(after.packets_seen, before.packets_seen + 1);
        assert_eq!(after.bytes_seen, before.bytes_seen + 100);
        assert!(after.original_fin_seen);
        assert_eq!(after.state, ConnectionState::FinWait1);
    }

    #[test]
    fn test_duplicate_fin_with_payload_does_not_advance_sequence_twice() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let reference = syn_packet();
        let fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001)
        .with_tcp_payload_length(10);

        assert!(tracker.track_packet(&fin, 110, 1015));

        let before = tracker.find_connection(&reference).unwrap().clone();
        assert_eq!(before.original_next_sequence, Some(1012));
        assert!(before.original_fin_seen);

        assert!(tracker.track_packet(&fin, 110, 1020));

        let after = tracker.find_connection(&reference).unwrap();
        assert_eq!(after.original_next_sequence, Some(1012));
        assert_eq!(after.packets_seen, before.packets_seen + 1);
        assert_eq!(after.bytes_seen, before.bytes_seen + 110);
        assert!(after.original_fin_seen);
    }

    #[test]
    fn test_fin_retransmission_with_changed_sequence_range_is_rejected() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let reference = syn_packet();
        let fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001)
        .with_tcp_payload_length(10);

        assert!(tracker.track_packet(&fin, 110, 1015));

        let before = tracker.find_connection(&reference).unwrap().clone();

        // Same ending sequence, but a different starting sequence and payload range.
        let conflicting_fin = fin
            .clone()
            .with_tcp_sequence_numbers(1002, 5001)
            .with_tcp_payload_length(9);

        assert!(!tracker.track_packet(&conflicting_fin, 109, 1020));

        let after = tracker.find_connection(&reference).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_fin_without_ack_is_rejected_during_closing() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let reference = syn_packet();
        let client_fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001);

        assert!(tracker.track_packet(&client_fin, 100, 1015));

        let before = tracker.find_connection(&reference).unwrap().clone();

        let invalid_server_fin = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 0);

        assert!(!tracker.track_packet(&invalid_server_fin, 100, 1020));

        let after = tracker.find_connection(&reference).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_syn_sent_accepts_only_acknowledged_reverse_rst() {
        let mut tracker = ConnectionTracker::new();
        let syn = syn_packet().with_tcp_sequence_numbers(1000, 0);
        assert!(tracker.track_packet(&syn, 60, 1000));

        let invalid_no_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                rst: true,
                ..Default::default()
            },
        );
        assert!(!tracker.track_packet(&invalid_no_ack, 60, 1005));

        let invalid_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1002);
        assert!(!tracker.track_packet(&invalid_ack, 60, 1010));

        assert_eq!(
            tracker.find_connection(&syn).unwrap().state,
            ConnectionState::SynSent
        );

        let valid_rst = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001);

        assert!(tracker.track_packet(&valid_rst, 60, 1015));
        assert_eq!(
            tracker.find_connection(&syn).unwrap().state,
            ConnectionState::Closed
        );
    }

    #[test]
    fn test_syn_received_rst_requires_valid_sequence_and_ack() {
        let mut tracker = ConnectionTracker::new();
        let syn = syn_packet().with_tcp_sequence_numbers(1000, 0);
        let syn_ack = syn_ack_packet().with_tcp_sequence_numbers(5000, 1001);

        assert!(tracker.track_packet(&syn, 60, 1000));
        assert!(tracker.track_packet(&syn_ack, 60, 1005));

        let invalid_sequence = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5002, 1001);
        assert!(!tracker.track_packet(&invalid_sequence, 60, 1010));

        let invalid_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1002);
        assert!(!tracker.track_packet(&invalid_ack, 60, 1015));

        assert_eq!(
            tracker.find_connection(&syn).unwrap().state,
            ConnectionState::SynReceived
        );

        let valid_rst = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001);

        assert!(tracker.track_packet(&valid_rst, 60, 1020));
        assert_eq!(
            tracker.find_connection(&syn).unwrap().state,
            ConnectionState::Closed
        );
    }

    #[test]
    fn test_established_rst_does_not_update_receive_window() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);
        let reference = syn_packet();

        let before = tracker.find_connection(&reference).unwrap().clone();

        let rst = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001)
        .with_tcp_window_size(1);

        assert!(tracker.track_packet(&rst, 60, 1020));

        let after = tracker.find_connection(&reference).unwrap();
        assert_eq!(after.state, ConnectionState::Closed);
        assert_eq!(
            after.original_receive_window,
            before.original_receive_window
        );
        assert_eq!(after.reverse_receive_window, before.reverse_receive_window);
        assert_eq!(
            after.original_window_update_sequence,
            before.original_window_update_sequence
        );
        assert_eq!(
            after.original_window_update_ack,
            before.original_window_update_ack
        );
        assert_eq!(
            after.reverse_window_update_sequence,
            before.reverse_window_update_sequence
        );
        assert_eq!(
            after.reverse_window_update_ack,
            before.reverse_window_update_ack
        );
    }

    #[test]
    fn test_invalid_rst_sequence_does_not_close_connection() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let reference = syn_packet();

        let invalid_rst = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5002, 1001);

        let before = tracker.find_connection(&reference).unwrap().clone();

        assert!(!tracker.track_packet(&invalid_rst, 60, 1020));

        let after = tracker.find_connection(&reference).unwrap();
        assert_eq!(after.state, before.state);
        assert_eq!(after.packets_seen, before.packets_seen);
        assert_eq!(after.bytes_seen, before.bytes_seen);
        assert_eq!(after.reverse_next_sequence, before.reverse_next_sequence);

        let valid_rst = invalid_rst.with_tcp_sequence_numbers(5001, 1001);

        assert!(tracker.track_packet(&valid_rst, 60, 1025));

        let after_valid_rst = tracker.find_connection(&reference).unwrap();
        assert_eq!(after_valid_rst.state, ConnectionState::Closed);
    }

    #[test]
    fn test_rst_moves_connection_to_closed() {
        let mut tracker = ConnectionTracker::new();

        establish_connection(&mut tracker);

        let rst = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        );

        assert!(tracker.track_packet(&rst, 60, 1015));

        let connection = tracker.find_connection(&rst).unwrap();

        assert_eq!(connection.state, ConnectionState::Closed);
    }
    #[test]
    fn test_closed_connection_expires_after_10_seconds() {
        let mut tracker = ConnectionTracker::new();

        establish_connection(&mut tracker);

        let rst = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        );

        assert!(tracker.track_packet(&rst, 60, 1015));

        let connection = tracker.find_connection(&rst).unwrap();
        assert_eq!(connection.state, ConnectionState::Closed);

        // Connection remains after 9 seconds.
        assert_eq!(tracker.expire_connections(1024), 0);
        assert_eq!(tracker.connection_count(), 1);

        // Connection expires at exactly 10 seconds.
        assert_eq!(tracker.expire_connections(1025), 1);
        assert_eq!(tracker.connection_count(), 0);
    }
    #[test]
    fn test_tcp_connection_closes_after_fin_exchange() {
        let mut tracker = ConnectionTracker::new();

        establish_connection(&mut tracker);

        // 1. Client sends FIN.
        let client_fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        );

        assert!(tracker.track_packet(&client_fin, 100, 1015));

        let connection = tracker.find_connection(&client_fin).unwrap();
        assert_eq!(connection.state, ConnectionState::FinWait1);
        assert!(connection.original_fin_seen);

        // 2. Server acknowledges the client's FIN.
        let server_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1002);

        assert!(tracker.track_packet(&server_ack, 60, 1020));

        // 3. Server sends FIN.
        let server_fin = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1002);

        assert!(tracker.track_packet(&server_fin, 100, 1025));

        let connection = tracker.find_connection(&server_fin).unwrap();
        assert!(connection.reverse_fin_seen);
        assert!(connection.original_fin_acked);

        // 4. Client acknowledges the server's FIN.
        let client_ack = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1002, 5002);

        assert!(tracker.track_packet(&client_ack, 60, 1030));

        let connection = tracker.find_connection(&client_ack).unwrap();

        assert_eq!(connection.state, ConnectionState::TimeWait);
        assert!(connection.original_fin_seen);
        assert!(connection.reverse_fin_seen);
        assert!(connection.original_fin_acked);
        assert!(connection.reverse_fin_acked);
    }

    #[test]
    fn test_tcp_half_close_rejects_data_from_fin_sender() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let reference = syn_packet();

        let client_fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001);

        assert!(tracker.track_packet(&client_fin, 100, 1010));

        let before = tracker.find_connection(&reference).unwrap().clone();

        let invalid_data = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1002, 5001)
        .with_tcp_payload_length(1);

        assert!(!tracker.track_packet(&invalid_data, 61, 1015));

        let after = tracker.find_connection(&reference).unwrap();
        assert_eq!(after.state, ConnectionState::FinWait1);
        assert_eq!(after.original_next_sequence, before.original_next_sequence);
        assert_eq!(after.reverse_next_sequence, before.reverse_next_sequence);
        assert_eq!(after.packets_seen, before.packets_seen);
        assert_eq!(after.bytes_seen, before.bytes_seen);
        assert!(after.original_fin_seen);
        assert!(!after.original_fin_acked);
    }

    #[test]
    fn test_tcp_half_close_allows_peer_data_until_its_fin() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let reference = syn_packet();

        let client_fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001);

        assert!(tracker.track_packet(&client_fin, 100, 1010));

        let server_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1002);

        assert!(tracker.track_packet(&server_ack, 60, 1015));
        assert!(
            tracker
                .find_connection(&reference)
                .unwrap()
                .original_fin_acked
        );

        let server_data = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1002)
        .with_tcp_payload_length(10);

        assert!(tracker.track_packet(&server_data, 70, 1020));

        let connection = tracker.find_connection(&reference).unwrap();
        assert_eq!(connection.state, ConnectionState::FinWait2);
        assert_eq!(connection.reverse_next_sequence, Some(5011));
        assert!(!connection.reverse_fin_seen);

        let client_ack = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1002, 5011);

        assert!(tracker.track_packet(&client_ack, 60, 1025));

        let server_fin = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5011, 1002);

        assert!(tracker.track_packet(&server_fin, 60, 1030));

        let final_ack = client_ack.with_tcp_sequence_numbers(1002, 5012);
        assert!(tracker.track_packet(&final_ack, 60, 1035));

        let connection = tracker.find_connection(&reference).unwrap();
        assert!(connection.original_fin_seen);
        assert!(connection.reverse_fin_seen);
        assert!(connection.original_fin_acked);
        assert!(connection.reverse_fin_acked);
        assert_eq!(connection.state, ConnectionState::TimeWait);
    }

    #[test]
    fn test_peer_fin_acknowledging_original_fin_moves_to_fin_wait2() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let client_fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001);

        assert!(tracker.track_packet(&client_fin, 100, 1015));
        assert_eq!(
            tracker.find_connection(&client_fin).unwrap().state,
            ConnectionState::FinWait1
        );

        let server_fin_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1002);

        assert!(tracker.track_packet(&server_fin_ack, 100, 1020));

        let connection = tracker.find_connection(&client_fin).unwrap();
        assert_eq!(connection.state, ConnectionState::FinWait2);
        assert!(connection.original_fin_acked);
        assert!(connection.reverse_fin_seen);
        assert!(!connection.reverse_fin_acked);

        let client_ack = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1002, 5002);

        assert!(tracker.track_packet(&client_ack, 60, 1025));

        let connection = tracker.find_connection(&client_ack).unwrap();
        assert_eq!(connection.state, ConnectionState::TimeWait);
        assert!(connection.original_fin_acked);
        assert!(connection.reverse_fin_acked);
    }

    #[test]
    fn test_tcp_passive_close_transitions_through_close_wait_and_last_ack() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let server_fin = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001);

        assert!(tracker.track_packet(&server_fin, 100, 1015));

        let connection = tracker.find_connection(&server_fin).unwrap();
        assert_eq!(connection.state, ConnectionState::CloseWait);
        assert!(connection.reverse_fin_seen);
        assert!(!connection.reverse_fin_acked);

        let client_fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5002);

        assert!(tracker.track_packet(&client_fin, 100, 1020));

        let connection = tracker.find_connection(&client_fin).unwrap();
        assert_eq!(connection.state, ConnectionState::LastAck);
        assert!(connection.original_fin_seen);
        assert!(connection.reverse_fin_acked);
        assert!(!connection.original_fin_acked);

        let server_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5002, 1002);

        assert!(tracker.track_packet(&server_ack, 60, 1025));

        let connection = tracker.find_connection(&server_ack).unwrap();
        assert_eq!(connection.state, ConnectionState::TimeWait);
        assert!(connection.original_fin_acked);
        assert!(connection.reverse_fin_acked);
    }

    #[test]
    fn test_tcp_simultaneous_close_waits_for_both_fin_acknowledgments() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        // Client initiates close.
        let client_fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001);

        // Server independently initiates close before acknowledging the client FIN.
        let server_fin = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001);

        assert!(tracker.track_packet(&client_fin, 100, 1015));
        assert!(tracker.track_packet(&server_fin, 100, 1020));

        let connection = tracker.find_connection(&client_fin).unwrap();
        assert_eq!(connection.state, ConnectionState::Closing);
        assert!(connection.original_fin_seen);
        assert!(connection.reverse_fin_seen);
        assert!(!connection.original_fin_acked);
        assert!(!connection.reverse_fin_acked);

        // Client acknowledges the server FIN.
        let client_ack = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1002, 5002);

        assert!(tracker.track_packet(&client_ack, 60, 1025));

        let connection = tracker.find_connection(&client_ack).unwrap();
        assert_eq!(connection.state, ConnectionState::Closing);
        assert!(!connection.original_fin_acked);
        assert!(connection.reverse_fin_acked);

        // Server acknowledges the client FIN.
        let server_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5002, 1002);

        assert!(tracker.track_packet(&server_ack, 60, 1030));

        let connection = tracker.find_connection(&server_ack).unwrap();
        assert_eq!(connection.state, ConnectionState::TimeWait);
        assert!(connection.original_fin_acked);
        assert!(connection.reverse_fin_acked);
    }

    #[test]
    fn test_syn_ack_without_connection_is_rejected() {
        let mut tracker = ConnectionTracker::new();

        let packet = syn_ack_packet();

        assert!(!tracker.track_packet(&packet, 500, 1000));
        assert_eq!(tracker.connection_count(), 0);
    }

    #[test]
    fn test_tcp_packet_without_flags_is_rejected() {
        let mut tracker = ConnectionTracker::new();

        let packet = create_tcp_packet(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT);

        assert!(!tracker.track_packet(&packet, 100, 1000));
        assert_eq!(tracker.connection_count(), 0);
    }

    #[test]
    fn test_ack_without_initial_syn_is_rejected() {
        let mut tracker = ConnectionTracker::new();

        let packet = ack_packet();

        assert!(!tracker.track_packet(&packet, 100, 1000));
        assert_eq!(tracker.connection_count(), 0);
    }

    #[test]
    fn test_invalid_syn_fin_combination_is_rejected() {
        let mut tracker = ConnectionTracker::new();

        let packet = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                syn: true,
                fin: true,
                ..Default::default()
            },
        );

        assert!(!tracker.track_packet(&packet, 100, 1000));
        assert_eq!(tracker.connection_count(), 0);
    }

    #[test]
    fn test_unsupported_protocol_is_rejected() {
        let mut tracker = ConnectionTracker::new();

        let packet = PacketMetadata::new(
            CLIENT_IP.parse().unwrap(),
            SERVER_IP.parse().unwrap(),
            Protocol::Icmp,
            None,
            None,
        );

        assert!(!tracker.track_packet(&packet, 64, 1000));
        assert_eq!(tracker.connection_count(), 0);
    }

    #[test]
    fn test_missing_ports_are_rejected() {
        let mut tracker = ConnectionTracker::new();

        let packet = PacketMetadata::new(
            CLIENT_IP.parse().unwrap(),
            SERVER_IP.parse().unwrap(),
            Protocol::Tcp,
            Some(CLIENT_PORT),
            None,
        );

        assert!(!tracker.track_packet(&packet, 100, 1000));
        assert_eq!(tracker.connection_count(), 0);
    }

    #[test]
    fn test_tcp_connection_expires_after_timeout() {
        let mut tracker = ConnectionTracker::new();
        let packet = syn_packet();

        assert!(tracker.track_packet(&packet, 1000, 1000));

        let removed = tracker.expire_connections(1300);

        assert_eq!(removed, 1);
        assert_eq!(tracker.connection_count(), 0);
    }

    #[test]
    fn test_tcp_connection_remains_before_timeout() {
        let mut tracker = ConnectionTracker::new();
        let packet = syn_packet();

        assert!(tracker.track_packet(&packet, 1000, 1000));

        let removed = tracker.expire_connections(1299);

        assert_eq!(removed, 0);
        assert_eq!(tracker.connection_count(), 1);
    }
    #[test]
    fn test_time_wait_connection_expires_after_120_seconds() {
        let mut tracker = ConnectionTracker::new();

        establish_connection(&mut tracker);

        let client_fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        );

        let server_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1002);

        let server_fin = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1002);

        let client_ack = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1002, 5002);

        assert!(tracker.track_packet(&client_fin, 100, 1015));
        assert!(tracker.track_packet(&server_ack, 60, 1020));
        assert!(tracker.track_packet(&server_fin, 100, 1025));
        assert!(tracker.track_packet(&client_ack, 60, 1030));

        assert_eq!(tracker.expire_connections(1149), 0);
        assert_eq!(tracker.connection_count(), 1);

        assert_eq!(tracker.expire_connections(1150), 1);
        assert_eq!(tracker.connection_count(), 0);
    }

    #[test]
    fn test_premature_ack_does_not_acknowledge_fin() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let client_fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001);

        let premature_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001);

        let valid_ack = premature_ack.clone().with_tcp_sequence_numbers(5001, 1002);

        assert!(tracker.track_packet(&client_fin, 100, 1015));
        assert!(tracker.track_packet(&premature_ack, 60, 1020));

        let connection = tracker.find_connection(&client_fin).unwrap();
        assert!(connection.original_fin_seen);
        assert!(!connection.original_fin_acked);
        assert_eq!(connection.state, ConnectionState::FinWait1);

        assert!(tracker.track_packet(&valid_ack, 60, 1025));

        let connection = tracker.find_connection(&client_fin).unwrap();
        assert!(connection.original_fin_acked);
        assert_eq!(connection.state, ConnectionState::FinWait2);
    }

    #[test]
    fn test_time_wait_rejects_ack_and_rst_packets() {
        let mut tracker = ConnectionTracker::new();

        establish_connection(&mut tracker);

        let client_fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        );

        let server_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1002);

        let server_fin = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1002);

        let client_ack = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1002, 5002);

        assert!(tracker.track_packet(&client_fin, 100, 1015));
        assert!(tracker.track_packet(&server_ack, 60, 1020));
        assert!(tracker.track_packet(&server_fin, 100, 1025));
        assert!(tracker.track_packet(&client_ack, 60, 1030));

        let rst = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                rst: true,
                ..Default::default()
            },
        );

        assert!(!tracker.track_packet(&client_ack, 60, 1040));
        assert!(!tracker.track_packet(&rst, 60, 1045));

        let connection = tracker.find_connection(&client_ack).unwrap();

        assert_eq!(connection.state, ConnectionState::TimeWait);
        assert_eq!(connection.last_seen, 1030);
        assert_eq!(tracker.connection_count(), 1);
    }
    #[test]
    fn test_expiration_does_not_remove_recent_connection() {
        let mut tracker = ConnectionTracker::new();
        let syn = syn_packet();

        assert!(tracker.track_packet(&syn, 1000, 1000));

        let syn_retransmission = syn_packet();

        assert!(tracker.track_packet(&syn_retransmission, 500, 1250));

        let removed = tracker.expire_connections(1400);

        assert_eq!(removed, 0);
        assert_eq!(tracker.connection_count(), 1);
    }

    #[test]
    fn test_udp_connection_expires_after_timeout() {
        let mut tracker = ConnectionTracker::new();

        let packet = PacketMetadata::new(
            CLIENT_IP.parse().unwrap(),
            SERVER_IP.parse().unwrap(),
            Protocol::Udp,
            Some(53000),
            Some(53),
        );

        assert!(tracker.track_packet(&packet, 512, 1000));

        let removed = tracker.expire_connections(1060);

        assert_eq!(removed, 1);
        assert_eq!(tracker.connection_count(), 0);
    }

    #[test]
    fn test_udp_connection_remains_before_timeout() {
        let mut tracker = ConnectionTracker::new();

        let packet = PacketMetadata::new(
            CLIENT_IP.parse().unwrap(),
            SERVER_IP.parse().unwrap(),
            Protocol::Udp,
            Some(53000),
            Some(53),
        );

        assert!(tracker.track_packet(&packet, 512, 1000));

        let removed = tracker.expire_connections(1059);

        assert_eq!(removed, 0);
        assert_eq!(tracker.connection_count(), 1);
    }

    #[test]
    fn test_changed_syn_retransmission_is_rejected_in_syn_sent() {
        let mut tracker = ConnectionTracker::new();
        let syn = syn_packet();

        assert!(tracker.track_packet(&syn, 1000, 1000));
        let before = tracker.find_connection(&syn).unwrap().clone();

        let changed_syn = syn_packet().with_tcp_sequence_numbers(2000, 0);
        assert!(!tracker.track_packet(&changed_syn, 1000, 1005));

        let after = tracker.find_connection(&syn).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_syn_retransmission_during_syn_received_is_accepted() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet();
        let syn_ack = syn_ack_packet();

        assert!(tracker.track_packet(&syn, 1000, 1000));
        assert!(tracker.track_packet(&syn_ack, 500, 1005));

        // Client retransmits its original SYN.
        assert!(tracker.track_packet(&syn, 1000, 1010));

        let connection = tracker.find_connection(&syn).unwrap();

        assert_eq!(connection.state, ConnectionState::SynReceived);
        assert_eq!(connection.packets_seen, 3);

        // The handshake must still be able to complete.
        let ack = ack_packet();
        assert!(tracker.track_packet(&ack, 100, 1015));

        let connection = tracker.find_connection(&syn).unwrap();
        assert_eq!(connection.state, ConnectionState::Established);
    }

    #[test]
    fn test_syn_retransmission_with_changed_window_scale_is_rejected() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet().with_tcp_options(Some(7), true, vec![]);
        let syn_ack = syn_ack_packet().with_tcp_options(Some(5), true, vec![]);

        assert!(tracker.track_packet(&syn, 1000, 1000));
        assert!(tracker.track_packet(&syn_ack, 500, 1005));

        let before = tracker.find_connection(&syn).unwrap().clone();

        let changed_syn = syn_packet().with_tcp_options(Some(6), true, vec![]);
        assert!(!tracker.track_packet(&changed_syn, 1000, 1010));

        let after = tracker.find_connection(&syn).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_syn_ack_retransmission_validation() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet();
        let syn_ack = syn_ack_packet();

        assert!(tracker.track_packet(&syn, 1000, 1000));
        assert!(tracker.track_packet(&syn_ack, 500, 1005));

        // An identical server SYN-ACK retransmission is valid.
        assert!(tracker.track_packet(&syn_ack, 500, 1010));

        // A SYN-ACK with a changed sequence number is invalid.
        let invalid_syn_ack = syn_ack_packet().with_tcp_sequence_numbers(5001, 1001);

        assert!(!tracker.track_packet(&invalid_syn_ack, 500, 1015));

        let connection = tracker.find_connection(&syn).unwrap();

        assert_eq!(connection.state, ConnectionState::SynReceived);
        assert_eq!(connection.packets_seen, 3);
        assert_eq!(connection.reverse_next_sequence, Some(5001));
    }

    #[test]
    fn test_syn_ack_retransmission_with_changed_window_scale_is_rejected() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet().with_tcp_options(Some(7), true, vec![]);
        let syn_ack = syn_ack_packet().with_tcp_options(Some(5), true, vec![]);

        assert!(tracker.track_packet(&syn, 1000, 1000));
        assert!(tracker.track_packet(&syn_ack, 500, 1005));

        let before = tracker.find_connection(&syn).unwrap().clone();

        let changed_syn_ack = syn_ack_packet().with_tcp_options(Some(4), true, vec![]);
        assert!(!tracker.track_packet(&changed_syn_ack, 500, 1010));

        let after = tracker.find_connection(&syn).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_syn_retransmission_with_changed_sack_permitted_is_rejected() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet().with_tcp_options(Some(7), true, vec![]);
        let syn_ack = syn_ack_packet().with_tcp_options(Some(5), true, vec![]);

        assert!(tracker.track_packet(&syn, 1000, 1000));
        assert!(tracker.track_packet(&syn_ack, 500, 1005));

        let before = tracker.find_connection(&syn).unwrap().clone();

        let changed_syn = syn_packet().with_tcp_options(Some(7), false, vec![]);
        assert!(!tracker.track_packet(&changed_syn, 1000, 1010));

        let after = tracker.find_connection(&syn).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_syn_ack_retransmission_with_changed_sack_permitted_is_rejected() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet().with_tcp_options(Some(7), true, vec![]);
        let syn_ack = syn_ack_packet().with_tcp_options(Some(5), true, vec![]);

        assert!(tracker.track_packet(&syn, 1000, 1000));
        assert!(tracker.track_packet(&syn_ack, 500, 1005));

        let before = tracker.find_connection(&syn).unwrap().clone();

        let changed_syn_ack = syn_ack_packet().with_tcp_options(Some(5), false, vec![]);
        assert!(!tracker.track_packet(&changed_syn_ack, 500, 1010));

        let after = tracker.find_connection(&syn).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_changed_syn_ack_initial_sequence_is_rejected() {
        let mut tracker = ConnectionTracker::new();
        let syn = syn_packet();
        let syn_ack = syn_ack_packet();

        assert!(tracker.track_packet(&syn, 1000, 1000));
        assert!(tracker.track_packet(&syn_ack, 500, 1005));

        let before = tracker.find_connection(&syn).unwrap().clone();

        // Different server ISN, but the same resulting next sequence.
        let changed_syn_ack = syn_ack_packet()
            .with_tcp_sequence_numbers(4999, 1001)
            .with_tcp_payload_length(1);

        assert!(!tracker.track_packet(&changed_syn_ack, 500, 1010));

        let after = tracker.find_connection(&syn).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_unexpected_packet_does_not_poison_established_connection() {
        let mut tracker = ConnectionTracker::new();

        establish_connection(&mut tracker);

        let unexpected_syn = syn_packet();

        // A new SYN on an established flow must be rejected.
        assert!(!tracker.track_packet(&unexpected_syn, 1000, 1020));

        let connection = tracker.find_connection(&unexpected_syn).unwrap();

        // The existing connection must remain established.
        assert_eq!(connection.state, ConnectionState::Established);
        assert_eq!(connection.packets_seen, 3);

        // A legitimate ACK must still be accepted.
        let ack = ack_packet();
        assert!(tracker.track_packet(&ack, 100, 1025));

        let connection = tracker.find_connection(&ack).unwrap();
        assert_eq!(connection.state, ConnectionState::Established);
        assert_eq!(connection.packets_seen, 4);
    }

    #[test]
    fn test_connection_limit_rejects_new_tcp_connection() {
        let mut tracker = ConnectionTracker::with_limit(1);
        let first_syn = syn_packet();

        assert!(tracker.track_packet(&first_syn, 1000, 1000));

        let second_syn = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT + 1,
            SERVER_PORT,
            TcpFlags {
                syn: true,
                ..Default::default()
            },
        );

        assert!(!tracker.track_packet(&second_syn, 1000, 1001));
        assert_eq!(tracker.connection_count(), 1);
        assert_eq!(
            tracker.find_connection(&first_syn).unwrap().state,
            ConnectionState::SynSent
        );
        assert!(tracker.find_connection(&second_syn).is_none());
    }

    #[test]
    fn test_rejected_tuple_reuse_preserves_closed_entry_when_reverse_is_active() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let rst = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001);

        assert!(tracker.track_packet(&rst, 60, 1020));

        let reverse_key = ConnectionKey {
            source_ip: SERVER_IP.parse().unwrap(),
            destination_ip: CLIENT_IP.parse().unwrap(),
            source_port: SERVER_PORT,
            destination_port: CLIENT_PORT,
            protocol: TransportProtocol::Tcp,
        };
        let mut reverse_connection = Connection::new(reverse_key.clone(), 1015);
        reverse_connection.set_state(ConnectionState::SynSent);
        tracker
            .connections
            .insert(reverse_key.clone(), reverse_connection);

        let closed_before = tracker
            .connections
            .get(&ConnectionKey {
                source_ip: CLIENT_IP.parse().unwrap(),
                destination_ip: SERVER_IP.parse().unwrap(),
                source_port: CLIENT_PORT,
                destination_port: SERVER_PORT,
                protocol: TransportProtocol::Tcp,
            })
            .unwrap()
            .clone();

        let fresh_syn = syn_packet();
        assert!(!tracker.track_packet(&fresh_syn, 1000, 1025));

        let closed_after = tracker
            .connections
            .get(&ConnectionKey {
                source_ip: CLIENT_IP.parse().unwrap(),
                destination_ip: SERVER_IP.parse().unwrap(),
                source_port: CLIENT_PORT,
                destination_port: SERVER_PORT,
                protocol: TransportProtocol::Tcp,
            })
            .unwrap();

        assert_eq!(closed_after, &closed_before);
        assert_eq!(
            tracker.connections.get(&reverse_key).unwrap().state,
            ConnectionState::SynSent
        );
        assert_eq!(tracker.connection_count(), 2);
    }

    #[test]
    fn test_closed_tcp_tuple_can_be_reused_by_fresh_syn() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let rst = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001);

        assert!(tracker.track_packet(&rst, 60, 1020));
        assert_eq!(
            tracker.find_connection(&rst).unwrap().state,
            ConnectionState::Closed
        );

        let fresh_syn = syn_packet();
        assert!(tracker.track_packet(&fresh_syn, 1000, 1025));
        assert_eq!(tracker.connection_count(), 1);

        let connection = tracker.find_connection(&fresh_syn).unwrap();
        assert_eq!(connection.state, ConnectionState::SynSent);
        assert_eq!(connection.packets_seen, 1);
        assert_eq!(connection.original_next_sequence, Some(1001));
    }

    #[test]
    fn test_malformed_fresh_syn_preserves_closed_connection() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let rst = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001);

        assert!(tracker.track_packet(&rst, 60, 1020));

        let malformed_syn = create_tcp_packet(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT)
            .with_tcp_flags(TcpFlags {
                syn: true,
                ..Default::default()
            });

        assert!(!tracker.track_packet(&malformed_syn, 60, 1025));
        let connection = tracker.find_connection(&rst).unwrap();
        assert_eq!(connection.state, ConnectionState::Closed);
        assert_eq!(connection.last_seen, 1020);
        assert_eq!(connection.packets_seen, 4);
        assert_eq!(tracker.connection_count(), 1);
    }

    #[test]
    fn test_fresh_syn_cannot_replace_time_wait_connection() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let client_fin = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        );
        let server_ack = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1002);
        let server_fin = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                fin: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1002);
        let client_ack = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1002, 5002);

        assert!(tracker.track_packet(&client_fin, 100, 1015));
        assert!(tracker.track_packet(&server_ack, 60, 1020));
        assert!(tracker.track_packet(&server_fin, 100, 1025));
        assert!(tracker.track_packet(&client_ack, 60, 1030));

        let fresh_syn = syn_packet();
        assert!(!tracker.track_packet(&fresh_syn, 1000, 1040));

        let connection = tracker.find_connection(&fresh_syn).unwrap();
        assert_eq!(connection.state, ConnectionState::TimeWait);
        assert_eq!(connection.last_seen, 1030);
        assert_eq!(connection.packets_seen, 7);
        assert_eq!(tracker.connection_count(), 1);
    }

    #[test]
    fn test_connection_limit_rejects_new_udp_connection() {
        let mut tracker = ConnectionTracker::with_limit(1);

        let first = PacketMetadata::new(
            CLIENT_IP.parse().unwrap(),
            SERVER_IP.parse().unwrap(),
            Protocol::Udp,
            Some(53000),
            Some(53),
        );
        let second = PacketMetadata::new(
            CLIENT_IP.parse().unwrap(),
            SERVER_IP.parse().unwrap(),
            Protocol::Udp,
            Some(53001),
            Some(53),
        );

        assert!(tracker.track_packet(&first, 80, 1000));
        assert!(!tracker.track_packet(&second, 80, 1001));
        assert_eq!(tracker.connection_count(), 1);
        assert!(tracker.find_connection(&first).is_some());
        assert!(tracker.find_connection(&second).is_none());
    }

    #[test]
    fn test_negotiated_sack_blocks_are_accepted_and_recorded() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet().with_tcp_options(Some(7), true, vec![]);
        let syn_ack = syn_ack_packet().with_tcp_options(Some(5), true, vec![]);
        let ack = ack_packet();

        assert!(tracker.track_packet(&syn, 100, 1000));
        assert!(tracker.track_packet(&syn_ack, 100, 1005));
        assert!(tracker.track_packet(&ack, 60, 1010));

        let server_data = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001)
        .with_tcp_payload_length(100)
        .with_tcp_window_size(4096);

        assert!(tracker.track_packet(&server_data, 160, 1015));

        let sack_ack = ack_packet().with_tcp_options(None, false, vec![(5050, 5101)]);

        assert!(tracker.track_packet(&sack_ack, 60, 1020));

        let connection = tracker.find_connection(&syn).unwrap();
        assert!(connection.window_scale_negotiated);
        assert!(connection.sack_negotiated);
        assert_eq!(connection.original_sack_blocks, vec![(5050, 5101)]);
        assert!(connection.reverse_sack_blocks.is_empty());
    }

    #[test]
    fn test_sack_blocks_require_ack_without_syn_or_rst() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet().with_tcp_options(Some(7), true, vec![]);
        let syn_ack = syn_ack_packet().with_tcp_options(Some(5), true, vec![]);

        assert!(tracker.track_packet(&syn, 100, 1000));
        assert!(tracker.track_packet(&syn_ack, 100, 1005));
        assert!(tracker.track_packet(&ack_packet(), 60, 1010));

        let connection = tracker.find_connection(&syn).unwrap();
        assert!(connection.sack_negotiated);

        let sack_blocks = [(5001, 5002)];
        let invalid_flags = [
            TcpFlags::default(),
            TcpFlags {
                syn: true,
                ack: true,
                ..Default::default()
            },
            TcpFlags {
                rst: true,
                ack: true,
                ..Default::default()
            },
        ];

        for flags in invalid_flags {
            let mut candidate = connection.clone();

            assert!(!ConnectionTracker::validate_sack_blocks(
                &mut candidate,
                false,
                &flags,
                &sack_blocks,
            ));

            assert_eq!(&candidate, connection);
        }
    }

    #[test]
    fn test_sack_blocks_without_negotiation_are_rejected_without_mutation() {
        let mut tracker = ConnectionTracker::new();
        establish_connection(&mut tracker);

        let packet = ack_packet().with_tcp_options(None, false, vec![(5001, 5002)]);

        let before = tracker.find_connection(&packet).unwrap().clone();

        assert!(!tracker.track_packet(&packet, 60, 1020));

        let after = tracker.find_connection(&packet).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_reverse_window_scale_applies_to_original_direction_data() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet().with_tcp_options(Some(7), false, vec![]);
        let syn_ack = syn_ack_packet().with_tcp_options(Some(5), false, vec![]);
        let ack = ack_packet();

        assert!(tracker.track_packet(&syn, 60, 1000));
        assert!(tracker.track_packet(&syn_ack, 60, 1005));
        assert!(tracker.track_packet(&ack, 60, 1010));

        let server_window = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001)
        .with_tcp_window_size(1);

        assert!(tracker.track_packet(&server_window, 60, 1015));

        let client_data = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001)
        .with_tcp_payload_length(32);

        assert!(tracker.track_packet(&client_data, 92, 1020));
    }

    #[test]
    fn test_payload_exceeding_scaled_receive_window_is_rejected() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet().with_tcp_options(Some(7), false, vec![]);
        let syn_ack = syn_ack_packet().with_tcp_options(Some(5), false, vec![]);

        assert!(tracker.track_packet(&syn, 60, 1000));
        assert!(tracker.track_packet(&syn_ack, 60, 1005));
        assert!(tracker.track_packet(&ack_packet(), 60, 1010));

        let server_window = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001)
        .with_tcp_window_size(1);

        assert!(tracker.track_packet(&server_window, 60, 1015));

        let before = tracker.find_connection(&syn).unwrap().clone();

        let client_data = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001)
        .with_tcp_payload_length(33);

        assert!(!tracker.track_packet(&client_data, 93, 1020));

        let after = tracker.find_connection(&syn).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_window_scale_shift_fourteen_applies_correctly() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet().with_tcp_options(Some(14), false, vec![]);
        let syn_ack = syn_ack_packet().with_tcp_options(Some(14), false, vec![]);

        assert!(tracker.track_packet(&syn, 60, 1000));
        assert!(tracker.track_packet(&syn_ack, 60, 1005));
        assert!(tracker.track_packet(&ack_packet(), 60, 1010));

        let server_window = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001)
        .with_tcp_window_size(1);

        assert!(tracker.track_packet(&server_window, 60, 1015));

        let client_data = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001)
        .with_tcp_payload_length(16384);

        assert!(tracker.track_packet(&client_data, 16444, 1020));
    }

    #[test]
    fn test_window_scale_is_not_applied_without_mutual_negotiation() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet().with_tcp_options(Some(14), false, vec![]);
        let syn_ack = syn_ack_packet();

        assert!(tracker.track_packet(&syn, 60, 1000));
        assert!(tracker.track_packet(&syn_ack, 60, 1005));
        assert!(tracker.track_packet(&ack_packet(), 60, 1010));

        let connection = tracker.find_connection(&syn).unwrap();
        assert!(!connection.window_scale_negotiated);

        let server_window = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001)
        .with_tcp_window_size(1);

        assert!(tracker.track_packet(&server_window, 60, 1015));

        let client_data = create_tcp_packet_with_flags(
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(1001, 5001)
        .with_tcp_payload_length(2);

        let before = tracker.find_connection(&syn).unwrap().clone();

        assert!(!tracker.track_packet(&client_data, 62, 1020));

        let after = tracker.find_connection(&syn).unwrap();
        assert_eq!(after, &before);
    }

    #[test]
    fn test_original_window_scale_applies_to_reverse_direction_data() {
        let mut tracker = ConnectionTracker::new();

        let syn = syn_packet().with_tcp_options(Some(7), false, vec![]);
        let syn_ack = syn_ack_packet().with_tcp_options(Some(5), false, vec![]);
        let ack = ack_packet();

        assert!(tracker.track_packet(&syn, 60, 1000));
        assert!(tracker.track_packet(&syn_ack, 60, 1005));
        assert!(tracker.track_packet(&ack, 60, 1010));

        let client_window = ack_packet().with_tcp_window_size(1);
        assert!(tracker.track_packet(&client_window, 60, 1015));

        let server_data = create_tcp_packet_with_flags(
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            TcpFlags {
                ack: true,
                ..Default::default()
            },
        )
        .with_tcp_sequence_numbers(5001, 1001)
        .with_tcp_payload_length(128);

        assert!(tracker.track_packet(&server_data, 188, 1020));
    }
}
