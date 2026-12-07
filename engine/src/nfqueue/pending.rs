use crate::dpi::stream::TcpFlowKey;
use crate::packet::PacketMetadata;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Instant;

/// One endpoint of a TCP connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TcpEndpoint {
    pub ip: IpAddr,
    pub port: u16,
}

/// Canonical bidirectional identity of a TCP connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TcpConnectionKey {
    pub first: TcpEndpoint,
    pub second: TcpEndpoint,
}

impl TcpConnectionKey {
    /// Build a canonical key from either direction of a TCP flow.
    pub fn from_flow_key(flow: &TcpFlowKey) -> Self {
        let source = TcpEndpoint {
            ip: flow.source_ip,
            port: flow.source_port,
        };

        let destination = TcpEndpoint {
            ip: flow.destination_ip,
            port: flow.destination_port,
        };

        if source <= destination {
            Self {
                first: source,
                second: destination,
            }
        } else {
            Self {
                first: destination,
                second: source,
            }
        }
    }
}
/// A packet whose NFQUEUE verdict is waiting for application classification.
#[derive(Debug, Clone)]
pub struct PendingPacket {
    pub packet_id: u32,
    pub metadata: PacketMetadata,
    pub original_packet: Vec<u8>,
    pub queued_at: Instant,
}
/// Maximum pending packets across all connections.
pub const MAX_PENDING_PACKETS: usize = 256;

/// Maximum pending packets for one TCP connection.
pub const MAX_PENDING_PER_CONNECTION: usize = 32;

/// Maximum memory retained for original packets (4 MiB).
pub const MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;

/// Maximum time a packet may wait for application classification.
pub const PENDING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Stores packets awaiting application-aware policy evaluation.
#[derive(Debug, Default)]
pub struct PendingPacketStore {
    connections: HashMap<TcpConnectionKey, Vec<PendingPacket>>,
    packet_count: usize,
    total_bytes: usize,
    packet_ids: HashSet<u32>,
    in_flight: HashSet<u32>,
}

/// Reasons a pending packet cannot be stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingStoreError {
    GlobalPacketLimit,
    ConnectionPacketLimit,
    ByteLimit,
    DuplicatePacketId,
}

impl PendingPacketStore {
    /// Store a packet if all resource limits allow it.
    pub fn insert(
        &mut self,
        key: TcpConnectionKey,
        packet: PendingPacket,
    ) -> Result<(), (PendingStoreError, Box<PendingPacket>)> {
        if self.packet_ids.contains(&packet.packet_id) {
            return Err((PendingStoreError::DuplicatePacketId, Box::new(packet)));
        }

        if self.packet_count >= MAX_PENDING_PACKETS {
            return Err((PendingStoreError::GlobalPacketLimit, Box::new(packet)));
        }

        let connection_count = self.connections.get(&key).map_or(0, Vec::len);

        if connection_count >= MAX_PENDING_PER_CONNECTION {
            return Err((PendingStoreError::ConnectionPacketLimit, Box::new(packet)));
        }

        let packet_size = packet.original_packet.len();
        let packet_id = packet.packet_id;

        if self.total_bytes.saturating_add(packet_size) > MAX_PENDING_BYTES {
            return Err((PendingStoreError::ByteLimit, Box::new(packet)));
        }

        self.connections.entry(key).or_default().push(packet);

        self.packet_count += 1;
        self.total_bytes += packet_size;
        self.packet_ids.insert(packet_id);

        Ok(())
    }

    /// Remove and return unclaimed packets for a connection.
    /// Packets reserved by another worker remain stored.
    pub fn take_connection(&mut self, key: &TcpConnectionKey) -> Vec<PendingPacket> {
        let mut selected = Vec::new();

        if let Some(packets) = self.connections.get_mut(key) {
            let mut retained = Vec::with_capacity(packets.len());

            for packet in packets.drain(..) {
                if self.in_flight.contains(&packet.packet_id) {
                    retained.push(packet);
                } else {
                    selected.push(packet);
                }
            }

            *packets = retained;
        }

        if self.connections.get(key).is_some_and(Vec::is_empty) {
            self.connections.remove(key);
        }

        for packet in &selected {
            self.packet_ids.remove(&packet.packet_id);
            self.total_bytes = self
                .total_bytes
                .saturating_sub(packet.original_packet.len());
        }

        self.packet_count = self.packet_count.saturating_sub(selected.len());

        selected
    }
    /// Remove unclaimed pending packets belonging to one TCP direction.
    /// Packets reserved by another worker remain stored.
    pub fn take_direction(
        &mut self,
        connection_key: &TcpConnectionKey,
        flow_key: &TcpFlowKey,
    ) -> Vec<PendingPacket> {
        let mut selected = Vec::new();
        let mut remove_connection = false;

        if let Some(packets) = self.connections.get_mut(connection_key) {
            let mut retained = Vec::with_capacity(packets.len());

            for packet in packets.drain(..) {
                let matches_direction = packet.metadata.source_ip == flow_key.source_ip
                    && packet.metadata.destination_ip == flow_key.destination_ip
                    && packet.metadata.source_port == Some(flow_key.source_port)
                    && packet.metadata.destination_port == Some(flow_key.destination_port);

                if matches_direction && !self.in_flight.contains(&packet.packet_id) {
                    selected.push(packet);
                } else {
                    retained.push(packet);
                }
            }

            *packets = retained;
            remove_connection = packets.is_empty();
        }

        if remove_connection {
            self.connections.remove(connection_key);
        }

        for packet in &selected {
            self.packet_ids.remove(&packet.packet_id);
            self.total_bytes = self
                .total_bytes
                .saturating_sub(packet.original_packet.len());
        }

        self.packet_count = self.packet_count.saturating_sub(selected.len());

        selected
    }
    /// Return a snapshot of pending packets for one TCP direction.
    /// Packets remain stored and continue counting against resource limits.
    pub fn direction_packets(
        &self,
        connection_key: &TcpConnectionKey,
        flow_key: &TcpFlowKey,
    ) -> Vec<PendingPacket> {
        self.connections
            .get(connection_key)
            .into_iter()
            .flatten()
            .filter(|packet| {
                packet.metadata.source_ip == flow_key.source_ip
                    && packet.metadata.destination_ip == flow_key.destination_ip
                    && packet.metadata.source_port == Some(flow_key.source_port)
                    && packet.metadata.destination_port == Some(flow_key.destination_port)
            })
            .cloned()
            .collect()
    }
    /// Atomically claim all pending packets for one TCP direction.
    /// Returns None when another worker already owns a packet in that direction.
    pub fn claim_direction_packets(
        &mut self,
        connection_key: &TcpConnectionKey,
        flow_key: &TcpFlowKey,
    ) -> Option<Vec<PendingPacket>> {
        let matching: Vec<PendingPacket> = self
            .connections
            .get(connection_key)
            .into_iter()
            .flatten()
            .filter(|packet| {
                packet.metadata.source_ip == flow_key.source_ip
                    && packet.metadata.destination_ip == flow_key.destination_ip
                    && packet.metadata.source_port == Some(flow_key.source_port)
                    && packet.metadata.destination_port == Some(flow_key.destination_port)
            })
            .cloned()
            .collect();

        if matching
            .iter()
            .any(|packet| self.in_flight.contains(&packet.packet_id))
        {
            return None;
        }

        for packet in &matching {
            self.in_flight.insert(packet.packet_id);
        }

        Some(matching)
    }
    /// Atomically claim expired packets.
    pub fn claim_expired_packets(
        &mut self,
        now: Instant,
    ) -> Vec<(TcpConnectionKey, PendingPacket)> {
        let packets: Vec<(TcpConnectionKey, PendingPacket)> = self
            .connections
            .iter()
            .flat_map(|(key, packets)| {
                packets
                    .iter()
                    .filter(|packet| {
                        now.saturating_duration_since(packet.queued_at) >= PENDING_TIMEOUT
                            && !self.in_flight.contains(&packet.packet_id)
                    })
                    .cloned()
                    .map(|packet| (key.clone(), packet))
                    .collect::<Vec<_>>()
            })
            .collect();

        for (_, packet) in &packets {
            self.in_flight.insert(packet.packet_id);
        }

        packets
    }

    /// Release a claim after a failed verdict.
    pub fn release_claim(&mut self, packet_id: u32) -> bool {
        self.in_flight.remove(&packet_id)
    }

    /// Remove a claimed packet after its verdict succeeds.
    /// Release the claim if the packet cannot be found under the supplied key.
    pub fn complete_claim(
        &mut self,
        connection_key: &TcpConnectionKey,
        packet_id: u32,
    ) -> Option<PendingPacket> {
        if !self.in_flight.contains(&packet_id) {
            return None;
        }

        match self.remove_packet_internal(connection_key, packet_id) {
            Some(packet) => Some(packet),
            None => {
                self.in_flight.remove(&packet_id);
                None
            }
        }
    }

    /// Remove one unclaimed pending packet.
    pub fn remove_packet(
        &mut self,
        connection_key: &TcpConnectionKey,
        packet_id: u32,
    ) -> Option<PendingPacket> {
        if self.in_flight.contains(&packet_id) {
            return None;
        }

        self.remove_packet_internal(connection_key, packet_id)
    }

    fn remove_packet_internal(
        &mut self,
        connection_key: &TcpConnectionKey,
        packet_id: u32,
    ) -> Option<PendingPacket> {
        let (packet, remove_connection) = {
            let packets = self.connections.get_mut(connection_key)?;

            let index = packets
                .iter()
                .position(|packet| packet.packet_id == packet_id)?;

            let packet = packets.remove(index);
            (packet, packets.is_empty())
        };

        if remove_connection {
            self.connections.remove(connection_key);
        }

        self.packet_count = self.packet_count.saturating_sub(1);
        self.packet_ids.remove(&packet.packet_id);
        self.in_flight.remove(&packet.packet_id);
        self.total_bytes = self
            .total_bytes
            .saturating_sub(packet.original_packet.len());

        Some(packet)
    }
    /// Return a snapshot of packets that have exceeded the classification timeout.
    /// Packets remain stored until their verdict is successfully applied.
    pub fn expired_packets(&self, now: Instant) -> Vec<(TcpConnectionKey, PendingPacket)> {
        self.connections
            .iter()
            .flat_map(|(key, packets)| {
                packets
                    .iter()
                    .filter(|packet| {
                        now.saturating_duration_since(packet.queued_at) >= PENDING_TIMEOUT
                            && !self.in_flight.contains(&packet.packet_id)
                    })
                    .cloned()
                    .map(|packet| (key.clone(), packet))
            })
            .collect()
    }

    /// Remove expired packets that are not reserved by another worker.
    /// Reserved packets remain stored until their owner completes or releases them.
    pub fn expire(&mut self, now: Instant) -> Vec<(TcpConnectionKey, PendingPacket)> {
        let mut expired = Vec::new();

        self.connections.retain(|key, packets| {
            let mut retained = Vec::with_capacity(packets.len());

            for packet in packets.drain(..) {
                let is_expired = now.saturating_duration_since(packet.queued_at) >= PENDING_TIMEOUT;
                let is_claimed = self.in_flight.contains(&packet.packet_id);

                if is_expired && !is_claimed {
                    expired.push((key.clone(), packet));
                } else {
                    retained.push(packet);
                }
            }

            *packets = retained;
            !packets.is_empty()
        });

        for (_, packet) in &expired {
            self.packet_ids.remove(&packet.packet_id);
            self.total_bytes = self
                .total_bytes
                .saturating_sub(packet.original_packet.len());
        }

        self.packet_count = self.packet_count.saturating_sub(expired.len());

        expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn flow(source_port: u16, destination_port: u16, reverse: bool) -> TcpFlowKey {
        let client = IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10));
        let server = IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1));

        let (source_ip, destination_ip) = if reverse {
            (server, client)
        } else {
            (client, server)
        };

        TcpFlowKey {
            source_ip,
            destination_ip,
            source_port,
            destination_port,
        }
    }
    fn metadata() -> PacketMetadata {
        PacketMetadata::new(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10)),
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            crate::packet::Protocol::Tcp,
            Some(51000),
            Some(443),
        )
    }

    fn pending_packet(packet_id: u32, queued_at: Instant) -> PendingPacket {
        PendingPacket {
            packet_id,
            metadata: metadata(),
            original_packet: vec![0x45; 100],
            queued_at,
        }
    }
    #[test]
    fn insert_and_take_connection_updates_store() {
        let key = TcpConnectionKey::from_flow_key(&flow(51000, 443, false));
        let now = Instant::now();
        let mut store = PendingPacketStore::default();

        store.insert(key.clone(), pending_packet(1, now)).unwrap();

        store.insert(key.clone(), pending_packet(2, now)).unwrap();

        let packets = store.take_connection(&key);

        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].packet_id, 1);
        assert_eq!(packets[1].packet_id, 2);

        assert!(store.take_connection(&key).is_empty());
    }
    #[test]
    fn insert_rejects_duplicate_packet_id_across_connections() {
        let first_key = TcpConnectionKey::from_flow_key(&flow(51000, 443, false));
        let second_key = TcpConnectionKey::from_flow_key(&flow(51001, 443, false));
        let now = Instant::now();
        let mut store = PendingPacketStore::default();

        store
            .insert(first_key.clone(), pending_packet(7, now))
            .unwrap();

        let result = store.insert(second_key.clone(), pending_packet(7, now));

        assert!(result.is_err());
        assert_eq!(store.packet_count, 1);
        assert!(store.take_connection(&second_key).is_empty());
        assert_eq!(store.take_connection(&first_key).len(), 1);
    }

    #[test]
    fn packet_id_can_be_reused_after_removal_paths() {
        let key = TcpConnectionKey::from_flow_key(&flow(51000, 443, false));
        let flow_key = flow(51000, 443, false);
        let now = Instant::now();
        let mut store = PendingPacketStore::default();

        store.insert(key.clone(), pending_packet(7, now)).unwrap();
        assert!(store.remove_packet(&key, 7).is_some());
        store.insert(key.clone(), pending_packet(7, now)).unwrap();

        let directional = store.take_direction(&key, &flow_key);
        assert_eq!(directional.len(), 1);
        assert_eq!(directional[0].packet_id, 7);
        store.insert(key.clone(), pending_packet(7, now)).unwrap();

        let connection_packets = store.take_connection(&key);
        assert_eq!(connection_packets.len(), 1);
        assert_eq!(connection_packets[0].packet_id, 7);
        store
            .insert(key.clone(), pending_packet(7, now - PENDING_TIMEOUT))
            .unwrap();

        let expired = store.expire(now);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].1.packet_id, 7);

        store.insert(key, pending_packet(7, now)).unwrap();
        assert_eq!(store.packet_count, 1);
    }

    #[test]
    fn expired_packets_returns_snapshot_without_removing_packets() {
        let key = TcpConnectionKey::from_flow_key(&flow(51000, 443, false));
        let now = Instant::now();
        let mut store = PendingPacketStore::default();

        store
            .insert(key.clone(), pending_packet(1, now - PENDING_TIMEOUT))
            .unwrap();

        store.insert(key.clone(), pending_packet(2, now)).unwrap();

        let expired = store.expired_packets(now);

        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, key);
        assert_eq!(expired[0].1.packet_id, 1);

        assert_eq!(store.packet_count, 2);
        assert_eq!(
            store.total_bytes,
            2 * pending_packet(99, now).original_packet.len()
        );

        let second_snapshot = store.expired_packets(now);
        assert_eq!(second_snapshot.len(), 1);
        assert_eq!(second_snapshot[0].1.packet_id, 1);
    }
    #[test]
    fn expired_packets_excludes_claimed_packets() {
        let flow_key = flow(51000, 443, false);
        let key = TcpConnectionKey::from_flow_key(&flow_key);
        let now = Instant::now();
        let mut store = PendingPacketStore::default();

        store
            .insert(key.clone(), pending_packet(401, now - PENDING_TIMEOUT))
            .unwrap();

        store
            .claim_direction_packets(&key, &flow_key)
            .expect("claim should succeed");

        let expired = store.expired_packets(now);

        assert!(expired.is_empty());
        assert_eq!(store.packet_count, 1);
        assert!(store.in_flight.contains(&401));
    }
    #[test]
    fn expire_removes_only_timed_out_packets() {
        let key = TcpConnectionKey::from_flow_key(&flow(51000, 443, false));
        let now = Instant::now();
        let mut store = PendingPacketStore::default();

        store.insert(key.clone(), pending_packet(1, now)).unwrap();

        store
            .insert(key.clone(), pending_packet(2, now + PENDING_TIMEOUT))
            .unwrap();

        let expired = store.expire(now + PENDING_TIMEOUT);

        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].1.packet_id, 1);

        let remaining = store.take_connection(&key);

        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].packet_id, 2);
    }
    #[test]
    fn expire_preserves_claimed_packets() {
        let flow_key = flow(51000, 443, false);
        let key = TcpConnectionKey::from_flow_key(&flow_key);
        let now = Instant::now();
        let mut store = PendingPacketStore::default();

        store
            .insert(key.clone(), pending_packet(301, now - PENDING_TIMEOUT))
            .unwrap();

        let claimed = store
            .claim_direction_packets(&key, &flow_key)
            .expect("claim should succeed");

        assert_eq!(claimed.len(), 1);

        let expired = store.expire(now);

        assert!(expired.is_empty());
        assert_eq!(store.packet_count, 1);
        assert!(store.packet_ids.contains(&301));
        assert!(store.in_flight.contains(&301));
    }
    #[test]
    fn enforces_per_connection_packet_limit() {
        let key = TcpConnectionKey::from_flow_key(&flow(51000, 443, false));
        let now = Instant::now();
        let mut store = PendingPacketStore::default();

        for packet_id in 0..MAX_PENDING_PER_CONNECTION as u32 {
            store
                .insert(key.clone(), pending_packet(packet_id, now))
                .unwrap();
        }

        let result = store.insert(key.clone(), pending_packet(999, now));

        assert!(matches!(
            result,
            Err((PendingStoreError::ConnectionPacketLimit, packet))
                if packet.packet_id == 999
        ));

        assert_eq!(
            store.take_connection(&key).len(),
            MAX_PENDING_PER_CONNECTION
        );
    }
    #[test]
    fn enforces_global_packet_limit() {
        let now = Instant::now();
        let mut store = PendingPacketStore::default();

        for index in 0..MAX_PENDING_PACKETS {
            let key = TcpConnectionKey::from_flow_key(&flow(1024 + index as u16, 443, false));

            store
                .insert(key, pending_packet(index as u32, now))
                .unwrap();
        }

        let key = TcpConnectionKey::from_flow_key(&flow(50000, 443, false));

        let result = store.insert(key, pending_packet(999, now));

        assert!(matches!(
            result,
            Err((PendingStoreError::GlobalPacketLimit, packet))
                if packet.packet_id == 999
        ));
    }
    #[test]
    fn enforces_pending_byte_limit() {
        let key = TcpConnectionKey::from_flow_key(&flow(51000, 443, false));
        let now = Instant::now();
        let mut store = PendingPacketStore::default();

        let mut large_packet = pending_packet(1, now);
        large_packet.original_packet = vec![0; MAX_PENDING_BYTES];

        store.insert(key.clone(), large_packet).unwrap();

        let mut extra_packet = pending_packet(2, now);
        extra_packet.original_packet = vec![0];

        let result = store.insert(key, extra_packet);

        assert!(matches!(
            result,
            Err((PendingStoreError::ByteLimit, packet))
                if packet.packet_id == 2
        ));
    }
    #[test]
    fn forward_and_reverse_flows_share_connection_key() {
        let forward = TcpConnectionKey::from_flow_key(&flow(51000, 443, false));
        let reverse = TcpConnectionKey::from_flow_key(&flow(443, 51000, true));

        assert_eq!(forward, reverse);
    }

    #[test]
    fn different_ports_produce_different_connection_keys() {
        let first = TcpConnectionKey::from_flow_key(&flow(51000, 443, false));
        let second = TcpConnectionKey::from_flow_key(&flow(51001, 443, false));

        assert_ne!(first, second);
    }
    #[test]
    fn take_direction_preserves_reverse_direction_packets() {
        let forward_flow = flow(51000, 443, false);
        let reverse_flow = flow(443, 51000, true);
        let connection_key = TcpConnectionKey::from_flow_key(&forward_flow);
        let now = Instant::now();

        let mut store = PendingPacketStore::default();

        let forward_packet = pending_packet(1, now);

        let reverse_packet = PendingPacket {
            packet_id: 2,
            metadata: PacketMetadata::new(
                reverse_flow.source_ip,
                reverse_flow.destination_ip,
                crate::packet::Protocol::Tcp,
                Some(reverse_flow.source_port),
                Some(reverse_flow.destination_port),
            ),
            original_packet: vec![0x45; 120],
            queued_at: now,
        };

        store
            .insert(connection_key.clone(), forward_packet)
            .unwrap();

        store
            .insert(connection_key.clone(), reverse_packet)
            .unwrap();

        let forward_packets = store.take_direction(&connection_key, &forward_flow);

        assert_eq!(forward_packets.len(), 1);
        assert_eq!(forward_packets[0].packet_id, 1);

        let reverse_packets = store.take_direction(&connection_key, &reverse_flow);

        assert_eq!(reverse_packets.len(), 1);
        assert_eq!(reverse_packets[0].packet_id, 2);

        assert!(store.take_connection(&connection_key).is_empty());
    }
    #[test]
    fn take_direction_preserves_claimed_packets() {
        let flow_key = flow(51000, 443, false);
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);
        let mut store = PendingPacketStore::default();

        store
            .insert(connection_key.clone(), pending_packet(201, Instant::now()))
            .unwrap();

        let claimed = store
            .claim_direction_packets(&connection_key, &flow_key)
            .expect("claim should succeed");

        assert_eq!(claimed.len(), 1);

        let taken = store.take_direction(&connection_key, &flow_key);

        assert!(taken.is_empty());
        assert_eq!(store.packet_count, 1);
        assert!(store.packet_ids.contains(&201));
        assert!(store.in_flight.contains(&201));
    }
    #[test]
    fn directional_claim_rejects_second_worker_until_first_releases() {
        let flow_key = flow(51000, 443, false);
        let key = TcpConnectionKey::from_flow_key(&flow_key);
        let mut store = PendingPacketStore::default();

        store
            .insert(key.clone(), pending_packet(101, Instant::now()))
            .unwrap();

        let first_claim = store.claim_direction_packets(&key, &flow_key);
        assert!(first_claim.is_some());
        assert_eq!(first_claim.as_ref().unwrap().len(), 1);

        let second_claim = store.claim_direction_packets(&key, &flow_key);
        assert!(second_claim.is_none());

        assert!(store.release_claim(101));

        let retry_claim = store.claim_direction_packets(&key, &flow_key);
        assert_eq!(retry_claim.unwrap().len(), 1);
    }

    #[test]
    fn remove_packet_cannot_remove_claimed_packet() {
        let flow_key = flow(51000, 443, false);
        let key = TcpConnectionKey::from_flow_key(&flow_key);
        let mut store = PendingPacketStore::default();

        store
            .insert(key.clone(), pending_packet(201, Instant::now()))
            .unwrap();

        assert!(store.claim_direction_packets(&key, &flow_key).is_some());

        assert!(store.remove_packet(&key, 201).is_none());
        assert_eq!(store.packet_count, 1);
        assert!(store.in_flight.contains(&201));
    }

    #[test]
    fn complete_claim_removes_packet_and_releases_reservation() {
        let flow_key = flow(51000, 443, false);
        let key = TcpConnectionKey::from_flow_key(&flow_key);
        let mut store = PendingPacketStore::default();

        store
            .insert(key.clone(), pending_packet(202, Instant::now()))
            .unwrap();

        assert!(store.claim_direction_packets(&key, &flow_key).is_some());

        let removed = store.complete_claim(&key, 202);
        assert!(removed.is_some());
        assert_eq!(store.packet_count, 0);
        assert!(!store.packet_ids.contains(&202));
        assert!(!store.in_flight.contains(&202));
        assert!(store.take_connection(&key).is_empty());
    }
    #[test]
    fn complete_claim_with_wrong_connection_key_releases_claim_and_preserves_packet() {
        let flow_key = flow(51000, 443, false);
        let key = TcpConnectionKey::from_flow_key(&flow_key);
        let wrong_key = TcpConnectionKey::from_flow_key(&flow(51001, 443, false));
        let mut store = PendingPacketStore::default();

        store
            .insert(key.clone(), pending_packet(203, Instant::now()))
            .unwrap();

        assert!(store.claim_direction_packets(&key, &flow_key).is_some());

        assert!(store.complete_claim(&wrong_key, 203).is_none());
        assert!(!store.in_flight.contains(&203));
        assert!(store.packet_ids.contains(&203));
        assert_eq!(store.packet_count, 1);

        let retry = store
            .claim_direction_packets(&key, &flow_key)
            .expect("packet should be claimable again");

        assert_eq!(retry.len(), 1);
    }
    #[test]
    fn take_connection_preserves_claimed_packets() {
        let flow_key = flow(51000, 443, false);
        let key = TcpConnectionKey::from_flow_key(&flow_key);
        let mut store = PendingPacketStore::default();

        store
            .insert(key.clone(), pending_packet(301, Instant::now()))
            .unwrap();

        assert!(store.claim_direction_packets(&key, &flow_key).is_some());

        let taken = store.take_connection(&key);

        assert!(taken.is_empty());
        assert_eq!(store.packet_count, 1);
        assert!(store.packet_ids.contains(&301));
        assert!(store.in_flight.contains(&301));
    }
}
