use crate::nfqueue::pending::TcpConnectionKey;
use crate::packet::PacketMetadata;
use std::collections::{HashMap, HashSet};
use std::time::Instant;

pub const MAX_FRAGMENT_GROUPS: usize = 256;
pub const MAX_FRAGMENT_PACKET_IDS: usize = 256;
pub const MAX_FRAGMENT_GROUPS_PER_CONNECTION: usize = 32;
pub const MAX_FRAGMENT_PENDING_BYTES: usize = 4 * 1024 * 1024;
pub const FRAGMENT_GROUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

#[derive(Debug, Clone)]
pub struct FragmentGroup {
    pub group_id: u32,
    pub packet_ids: Vec<u32>,
    pub metadata: PacketMetadata,
    pub original_packet: Vec<u8>,
    pub queued_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentPendingError {
    EmptyGroup,
    InvalidGroupId,
    DuplicatePacketId,
    GlobalGroupLimit,
    GlobalPacketLimit,
    ConnectionGroupLimit,
    ByteLimit,
}

#[derive(Debug, Default)]
pub struct FragmentGroupPendingStore {
    connections: HashMap<TcpConnectionKey, Vec<FragmentGroup>>,
    group_count: usize,
    packet_count: usize,
    total_bytes: usize,
    packet_ids: HashSet<u32>,
    in_flight: HashSet<u32>,
}

impl FragmentGroupPendingStore {
    pub fn insert(
        &mut self,
        key: TcpConnectionKey,
        group: FragmentGroup,
    ) -> Result<(), (FragmentPendingError, Box<FragmentGroup>)> {
        if group.packet_ids.is_empty() {
            return Err((FragmentPendingError::EmptyGroup, Box::new(group)));
        }

        if group.group_id != group.packet_ids[0] {
            return Err((FragmentPendingError::InvalidGroupId, Box::new(group)));
        }

        let unique: HashSet<u32> = group.packet_ids.iter().copied().collect();

        if unique.len() != group.packet_ids.len()
            || unique.iter().any(|id| self.packet_ids.contains(id))
        {
            return Err((FragmentPendingError::DuplicatePacketId, Box::new(group)));
        }

        if self.group_count >= MAX_FRAGMENT_GROUPS {
            return Err((FragmentPendingError::GlobalGroupLimit, Box::new(group)));
        }

        if self.packet_count.saturating_add(group.packet_ids.len()) > MAX_FRAGMENT_PACKET_IDS {
            return Err((FragmentPendingError::GlobalPacketLimit, Box::new(group)));
        }

        let connection_groups = self.connections.get(&key).map_or(0, Vec::len);

        if connection_groups >= MAX_FRAGMENT_GROUPS_PER_CONNECTION {
            return Err((FragmentPendingError::ConnectionGroupLimit, Box::new(group)));
        }

        if self.total_bytes.saturating_add(group.original_packet.len()) > MAX_FRAGMENT_PENDING_BYTES
        {
            return Err((FragmentPendingError::ByteLimit, Box::new(group)));
        }

        let group_id = group.packet_ids[0];

        if self.in_flight.contains(&group_id) {
            return Err((FragmentPendingError::DuplicatePacketId, Box::new(group)));
        }

        self.packet_ids.extend(group.packet_ids.iter().copied());
        self.packet_count += group.packet_ids.len();
        self.group_count += 1;
        self.total_bytes += group.original_packet.len();
        self.connections.entry(key).or_default().push(group);

        Ok(())
    }

    pub fn claim_direction(
        &mut self,
        key: &TcpConnectionKey,
        metadata: &PacketMetadata,
    ) -> Option<Vec<FragmentGroup>> {
        let matching: Vec<FragmentGroup> = self
            .connections
            .get(key)
            .into_iter()
            .flatten()
            .filter(|group| {
                same_direction(&group.metadata, metadata)
                    && !self.in_flight.contains(&group.group_id)
            })
            .cloned()
            .collect();

        for group in &matching {
            self.in_flight.insert(group.group_id);
        }

        Some(matching)
    }

    pub fn claim_expired(&mut self, now: Instant) -> Vec<(TcpConnectionKey, FragmentGroup)> {
        let expired: Vec<(TcpConnectionKey, FragmentGroup)> = self
            .connections
            .iter()
            .flat_map(|(key, groups)| {
                groups
                    .iter()
                    .filter(|group| {
                        now.saturating_duration_since(group.queued_at) >= FRAGMENT_GROUP_TIMEOUT
                            && !self.in_flight.contains(&group.group_id)
                    })
                    .cloned()
                    .map(|group| (key.clone(), group))
                    .collect::<Vec<_>>()
            })
            .collect();

        for (_, group) in &expired {
            self.in_flight.insert(group.group_id);
        }

        expired
    }

    pub fn release_claim(&mut self, group_id: u32) -> bool {
        self.in_flight.remove(&group_id)
    }

    pub fn complete_claim(
        &mut self,
        key: &TcpConnectionKey,
        group_id: u32,
    ) -> Option<FragmentGroup> {
        if !self.in_flight.contains(&group_id) {
            return None;
        }

        self.remove_group(key, group_id)
    }

    pub fn remove_unclaimed(
        &mut self,
        key: &TcpConnectionKey,
        group_id: u32,
    ) -> Option<FragmentGroup> {
        if self.in_flight.contains(&group_id) {
            return None;
        }

        self.remove_group(key, group_id)
    }

    fn remove_group(&mut self, key: &TcpConnectionKey, group_id: u32) -> Option<FragmentGroup> {
        let (group, remove_connection) = {
            let groups = self.connections.get_mut(key)?;
            let index = groups.iter().position(|group| group.group_id == group_id)?;
            let group = groups.remove(index);
            (group, groups.is_empty())
        };

        if remove_connection {
            self.connections.remove(key);
        }

        self.group_count = self.group_count.saturating_sub(1);
        self.packet_count = self.packet_count.saturating_sub(group.packet_ids.len());
        self.total_bytes = self.total_bytes.saturating_sub(group.original_packet.len());

        for id in &group.packet_ids {
            self.packet_ids.remove(id);
        }

        self.in_flight.remove(&group_id);
        Some(group)
    }

    pub fn group_count(&self) -> usize {
        self.group_count
    }

    pub fn packet_count(&self) -> usize {
        self.packet_count
    }

    pub fn buffered_bytes(&self) -> usize {
        self.total_bytes
    }
}

fn same_direction(left: &PacketMetadata, right: &PacketMetadata) -> bool {
    left.protocol == crate::packet::Protocol::Tcp
        && right.protocol == crate::packet::Protocol::Tcp
        && left.source_ip == right.source_ip
        && left.destination_ip == right.destination_ip
        && left.source_port.is_some()
        && left.destination_port.is_some()
        && left.source_port == right.source_port
        && left.destination_port == right.destination_port
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nfqueue::pending::TcpEndpoint;
    use crate::packet::Protocol;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    fn key() -> TcpConnectionKey {
        TcpConnectionKey {
            first: TcpEndpoint {
                ip: IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10)),
                port: 51000,
            },
            second: TcpEndpoint {
                ip: IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
                port: 443,
            },
        }
    }

    fn metadata() -> PacketMetadata {
        PacketMetadata::new(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10)),
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            Protocol::Tcp,
            Some(51000),
            Some(443),
        )
    }

    fn group(ids: &[u32], queued_at: Instant) -> FragmentGroup {
        FragmentGroup {
            group_id: ids.first().copied().unwrap_or(0),
            packet_ids: ids.to_vec(),
            metadata: metadata(),
            original_packet: vec![0x45; 100],
            queued_at,
        }
    }

    #[test]
    fn inserts_group_and_accounts_for_all_packet_ids() {
        let mut store = FragmentGroupPendingStore::default();
        let now = Instant::now();

        store.insert(key(), group(&[10, 11, 12], now)).unwrap();

        assert_eq!(store.group_count(), 1);
        assert_eq!(store.packet_count(), 3);
        assert_eq!(store.buffered_bytes(), 100);
    }

    #[test]
    fn accepts_zero_as_a_valid_packet_id() {
        let mut store = FragmentGroupPendingStore::default();
        let group = group(&[0, 12], Instant::now());

        assert!(store.insert(key(), group).is_ok());
        assert_eq!(store.group_count(), 1);
        assert_eq!(store.packet_count(), 2);
    }

    #[test]
    fn rejects_empty_group() {
        let mut store = FragmentGroupPendingStore::default();

        let result = store.insert(key(), group(&[], Instant::now()));

        assert!(matches!(result, Err((FragmentPendingError::EmptyGroup, _))));
        assert_eq!(store.group_count(), 0);
    }

    #[test]
    fn rejects_inconsistent_group_id() {
        let mut store = FragmentGroupPendingStore::default();
        let mut invalid = group(&[20, 21], Instant::now());
        invalid.group_id = 99;

        let result = store.insert(key(), invalid);

        assert!(matches!(
            result,
            Err((FragmentPendingError::InvalidGroupId, _))
        ));
        assert_eq!(store.packet_count(), 0);
    }

    #[test]
    fn rejects_duplicate_ids_inside_group() {
        let mut store = FragmentGroupPendingStore::default();

        let result = store.insert(key(), group(&[30, 30], Instant::now()));

        assert!(matches!(
            result,
            Err((FragmentPendingError::DuplicatePacketId, _))
        ));
        assert_eq!(store.group_count(), 0);
    }

    #[test]
    fn rejects_packet_id_already_used_by_another_group() {
        let mut store = FragmentGroupPendingStore::default();
        let now = Instant::now();

        store.insert(key(), group(&[40, 41], now)).unwrap();

        let result = store.insert(key(), group(&[41, 42], now));

        assert!(matches!(
            result,
            Err((FragmentPendingError::DuplicatePacketId, _))
        ));
        assert_eq!(store.group_count(), 1);
        assert_eq!(store.packet_count(), 2);
    }

    #[test]
    fn claims_matching_groups_independently() {
        let mut store = FragmentGroupPendingStore::default();
        let now = Instant::now();
        let connection = key();

        store
            .insert(connection.clone(), group(&[50, 51], now))
            .unwrap();
        store
            .insert(connection.clone(), group(&[52, 53], now))
            .unwrap();

        let first_claim = store.claim_direction(&connection, &metadata()).unwrap();
        assert_eq!(first_claim.len(), 2);

        assert!(store.release_claim(50));

        let second_claim = store.claim_direction(&connection, &metadata()).unwrap();
        assert_eq!(second_claim.len(), 1);
        assert_eq!(second_claim[0].group_id, 50);

        assert!(store.complete_claim(&connection, 52).is_some());
        assert_eq!(store.group_count(), 1);
        assert_eq!(store.packet_count(), 2);
        assert_eq!(store.buffered_bytes(), 100);
    }

    #[test]
    fn completion_requires_an_active_claim() {
        let mut store = FragmentGroupPendingStore::default();
        let connection = key();

        store
            .insert(connection.clone(), group(&[60, 61], Instant::now()))
            .unwrap();

        assert!(store.complete_claim(&connection, 60).is_none());
        assert_eq!(store.group_count(), 1);

        let claimed = store.claim_direction(&connection, &metadata()).unwrap();
        assert_eq!(claimed.len(), 1);

        let completed = store.complete_claim(&connection, 60).unwrap();
        assert_eq!(completed.packet_ids, vec![60, 61]);
        assert_eq!(store.group_count(), 0);
        assert_eq!(store.packet_count(), 0);
        assert_eq!(store.buffered_bytes(), 0);
    }

    #[test]
    fn claimed_group_cannot_be_removed_as_unclaimed() {
        let mut store = FragmentGroupPendingStore::default();
        let connection = key();

        store
            .insert(connection.clone(), group(&[70, 71], Instant::now()))
            .unwrap();

        store.claim_direction(&connection, &metadata()).unwrap();

        assert!(store.remove_unclaimed(&connection, 70).is_none());
        assert_eq!(store.group_count(), 1);

        assert!(store.release_claim(70));
        assert!(store.remove_unclaimed(&connection, 70).is_some());
        assert_eq!(store.group_count(), 0);
    }

    #[test]
    fn expiry_claims_groups_once_and_releases_resources_on_completion() {
        let mut store = FragmentGroupPendingStore::default();
        let connection = key();
        let old = Instant::now() - FRAGMENT_GROUP_TIMEOUT - Duration::from_secs(1);

        store
            .insert(connection.clone(), group(&[80, 81, 82], old))
            .unwrap();

        let expired = store.claim_expired(Instant::now());
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].1.packet_ids, vec![80, 81, 82]);

        assert!(store.claim_expired(Instant::now()).is_empty());

        let completed = store.complete_claim(&connection, 80).unwrap();
        assert_eq!(completed.packet_ids.len(), 3);
        assert_eq!(store.group_count(), 0);
        assert_eq!(store.packet_count(), 0);
        assert_eq!(store.buffered_bytes(), 0);
    }

    #[test]
    fn claim_direction_returns_empty_for_missing_connection() {
        let mut store = FragmentGroupPendingStore::default();

        let claimed = store.claim_direction(&key(), &metadata());

        assert!(matches!(claimed, Some(groups) if groups.is_empty()));
        assert_eq!(store.group_count(), 0);
    }

    #[test]
    fn direction_matching_rejects_reverse_direction_metadata() {
        let mut store = FragmentGroupPendingStore::default();
        let connection = key();

        store
            .insert(connection.clone(), group(&[90, 91], Instant::now()))
            .unwrap();

        let reverse = PacketMetadata::new(
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10)),
            Protocol::Tcp,
            Some(443),
            Some(51000),
        );

        let claimed = store.claim_direction(&connection, &reverse).unwrap();

        assert!(claimed.is_empty());
        assert_eq!(store.group_count(), 1);
    }

    #[test]
    fn enforces_global_group_limit() {
        let mut store = FragmentGroupPendingStore::default();
        let now = Instant::now();

        for id in 1..=MAX_FRAGMENT_GROUPS as u32 {
            let mut connection = key();
            connection.first.port = 1000 + id as u16;
            store.insert(connection, group(&[id], now)).unwrap();
        }

        let mut connection = key();
        connection.first.port = 50000;

        let result = store.insert(connection, group(&[10000], now));

        assert!(matches!(
            result,
            Err((FragmentPendingError::GlobalGroupLimit, _))
        ));
        assert_eq!(store.group_count(), MAX_FRAGMENT_GROUPS);
    }

    #[test]
    fn enforces_global_packet_id_limit() {
        let mut store = FragmentGroupPendingStore::default();
        let now = Instant::now();
        let ids: Vec<u32> = (1..=MAX_FRAGMENT_PACKET_IDS as u32).collect();

        store.insert(key(), group(&ids, now)).unwrap();

        let result = store.insert(key(), group(&[10000], now));

        assert!(matches!(
            result,
            Err((FragmentPendingError::GlobalPacketLimit, _))
        ));
        assert_eq!(store.packet_count(), MAX_FRAGMENT_PACKET_IDS);
    }

    #[test]
    fn enforces_per_connection_group_limit() {
        let mut store = FragmentGroupPendingStore::default();
        let connection = key();
        let now = Instant::now();

        for id in 1..=MAX_FRAGMENT_GROUPS_PER_CONNECTION as u32 {
            store.insert(connection.clone(), group(&[id], now)).unwrap();
        }

        let result = store.insert(connection, group(&[10000], now));

        assert!(matches!(
            result,
            Err((FragmentPendingError::ConnectionGroupLimit, _))
        ));
        assert_eq!(store.group_count(), MAX_FRAGMENT_GROUPS_PER_CONNECTION);
    }

    #[test]
    fn enforces_pending_byte_limit() {
        let mut store = FragmentGroupPendingStore::default();
        let mut oversized = group(&[110], Instant::now());
        oversized.original_packet = vec![0; MAX_FRAGMENT_PENDING_BYTES + 1];

        let result = store.insert(key(), oversized);

        assert!(matches!(result, Err((FragmentPendingError::ByteLimit, _))));
        assert_eq!(store.group_count(), 0);
        assert_eq!(store.packet_count(), 0);
        assert_eq!(store.buffered_bytes(), 0);
    }
}
