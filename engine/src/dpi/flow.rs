use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::application::{ApplicationMetadata, ApplicationProtocol, identify_stream_application};
use super::stream::{StreamError, TcpFlowKey, TcpSegment, TcpStream};

/// Maximum number of TCP flows tracked simultaneously.
pub const MAX_TRACKED_FLOWS: usize = 1024;
/// Default idle timeout for tracked TCP flows.
pub const DEFAULT_FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// State maintained for one directional TCP flow.
#[derive(Debug)]
struct TcpFlow {
    stream: TcpStream,
    metadata: ApplicationMetadata,
    last_seen: Instant,
}

/// Result of processing a TCP segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowUpdate {
    pub newly_assembled: Vec<u8>,
    pub metadata: ApplicationMetadata,
    pub closed: bool,
}

/// Errors returned by the TCP flow manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowError {
    FlowLimitExceeded,
    Stream(StreamError),
}

/// Manages TCP streams and application metadata by directional flow key.
#[derive(Debug)]
pub struct TcpFlowManager {
    flows: HashMap<TcpFlowKey, TcpFlow>,
    max_flows: usize,
}

impl TcpFlowManager {
    /// Create a flow manager with the default flow limit.
    pub fn new() -> Self {
        Self::with_limit(MAX_TRACKED_FLOWS)
    }

    /// Create a flow manager with a custom flow limit.
    pub fn with_limit(max_flows: usize) -> Self {
        Self {
            flows: HashMap::new(),
            max_flows,
        }
    }

    /// Return the number of currently tracked flows.
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Check whether a flow is currently tracked.
    pub fn contains_flow(&self, key: &TcpFlowKey) -> bool {
        self.flows.contains_key(key)
    }

    /// Return the metadata currently stored for a flow.
    pub fn metadata(&self, key: &TcpFlowKey) -> Option<&ApplicationMetadata> {
        self.flows.get(key).map(|flow| &flow.metadata)
    }

    /// Process one TCP segment and update its flow state.
    pub fn process_segment(
        &mut self,
        key: TcpFlowKey,
        segment: &TcpSegment,
    ) -> Result<FlowUpdate, FlowError> {
        // RST immediately terminates an existing flow.
        if segment.rst {
            self.flows.remove(&key);

            return Ok(FlowUpdate {
                newly_assembled: Vec::new(),
                metadata: ApplicationMetadata::unknown(),
                closed: true,
            });
        }

        // Reject new flows when the configured limit is reached.
        if !self.flows.contains_key(&key) && self.flows.len() >= self.max_flows {
            return Err(FlowError::FlowLimitExceeded);
        }

        self.flows.entry(key.clone()).or_insert_with(|| TcpFlow {
            stream: TcpStream::new(),
            metadata: ApplicationMetadata::unknown(),
            last_seen: Instant::now(),
        });

        let stream_result = {
            let flow = self.flows.get_mut(&key).unwrap();
            flow.stream.push_segment(segment)
        };

        let newly_assembled = match stream_result {
            Ok(data) => data,
            Err(error) => {
                self.flows.remove(&key);
                return Err(FlowError::Stream(error));
            }
        };

        let flow = self.flows.get_mut(&key).unwrap();
        flow.last_seen = Instant::now();

        // Identify the application only while the flow remains unknown.
        // Once identified, preserve its protocol metadata for the flow lifetime.
        if flow.metadata.protocol == ApplicationProtocol::Unknown {
            let detected = identify_stream_application(&flow.stream);

            if detected.protocol != ApplicationProtocol::Unknown {
                flow.metadata = detected;
            }
        }

        let metadata = flow.metadata.clone();
        let closed = flow.stream.fin_received();

        // Preserve the final update for the caller, then release the flow.
        if closed {
            self.flows.remove(&key);
        }

        Ok(FlowUpdate {
            newly_assembled,
            metadata,
            closed,
        })
    }
    ///
    /// Returns the number of expired flows.
    pub fn expire_idle_flows(&mut self, idle_timeout: Duration) -> usize {
        let now = Instant::now();
        let previous_count = self.flows.len();

        self.flows
            .retain(|_, flow| now.duration_since(flow.last_seen) < idle_timeout);

        previous_count - self.flows.len()
    }

    /// Remove one tracked flow.
    pub fn remove_flow(&mut self, key: &TcpFlowKey) -> bool {
        self.flows.remove(key).is_some()
    }

    /// Remove all tracked flows.
    pub fn clear(&mut self) {
        self.flows.clear();
    }
}

impl Default for TcpFlowManager {
    fn default() -> Self {
        Self::new()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn flow_key(source_port: u16, destination_port: u16) -> TcpFlowKey {
        TcpFlowKey {
            source_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10)),
            destination_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
            source_port,
            destination_port,
        }
    }

    fn segment(sequence_number: u32, payload: &[u8]) -> TcpSegment {
        TcpSegment {
            sequence_number,
            syn: false,
            fin: false,
            rst: false,
            payload: payload.to_vec(),
        }
    }
    fn build_test_client_hello() -> Vec<u8> {
        let mut body = Vec::new();

        // ClientHello legacy version.
        body.extend_from_slice(&[0x03, 0x03]);

        // Random.
        body.extend_from_slice(&[0x42; 32]);

        // Empty session ID.
        body.push(0);

        // One cipher suite: TLS_AES_128_GCM_SHA256.
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);

        // One null compression method.
        body.extend_from_slice(&[0x01, 0x00]);

        // No extensions.
        body.extend_from_slice(&[0x00, 0x00]);

        let mut handshake = vec![
            0x01,
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ];
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x03]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);

        record
    }
    #[test]
    fn creates_and_tracks_flow() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50000, 80);

        let result = manager
            .process_segment(
                key.clone(),
                &segment(100, b"GET / HTTP/1.1\r\nHost: example.com\r\n"),
            )
            .unwrap();

        assert_eq!(manager.flow_count(), 1);
        assert!(manager.contains_flow(&key));
        assert_eq!(result.metadata.protocol, ApplicationProtocol::Http);
        assert!(!result.closed);
    }

    #[test]
    fn keeps_flows_isolated() {
        let mut manager = TcpFlowManager::new();
        let first = flow_key(50000, 80);
        let second = flow_key(50001, 80);

        manager
            .process_segment(first.clone(), &segment(100, b"GET / HTTP/1.1\r\n"))
            .unwrap();

        manager
            .process_segment(second.clone(), &segment(200, b"\x01\x02\x03"))
            .unwrap();

        assert_eq!(manager.flow_count(), 2);
        assert_eq!(
            manager.metadata(&first).unwrap().protocol,
            ApplicationProtocol::Http
        );
        assert_eq!(
            manager.metadata(&second).unwrap().protocol,
            ApplicationProtocol::Unknown
        );
    }

    #[test]
    fn detects_http_across_segments() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50000, 80);

        let first = manager
            .process_segment(key.clone(), &segment(100, b"GE"))
            .unwrap();

        assert_eq!(first.metadata.protocol, ApplicationProtocol::Unknown);

        let second = manager
            .process_segment(
                key.clone(),
                &segment(102, b"T / HTTP/1.1\r\nHost: example.com\r\n"),
            )
            .unwrap();

        assert_eq!(second.metadata.protocol, ApplicationProtocol::Http);
        assert_eq!(
            second.metadata.http_message_kind,
            Some(super::super::http::HttpMessageKind::Request)
        );
    }
    #[test]
    fn detects_tls_client_hello_across_segments() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50001, 443);
        let client_hello = build_test_client_hello();

        let split_at = 12;
        let first = manager
            .process_segment(key.clone(), &segment(100, &client_hello[..split_at]))
            .unwrap();

        assert_eq!(first.metadata.protocol, ApplicationProtocol::Unknown);

        let second = manager
            .process_segment(
                key.clone(),
                &segment(100 + split_at as u32, &client_hello[split_at..]),
            )
            .unwrap();

        assert_eq!(second.metadata.protocol, ApplicationProtocol::Tls);
        assert_eq!(second.metadata.tls_legacy_version, Some(0x0303));
    }
    #[test]
    fn keeps_incomplete_tls_client_hello_unknown() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50002, 443);
        let client_hello = build_test_client_hello();

        let result = manager
            .process_segment(key.clone(), &segment(100, &client_hello[..20]))
            .unwrap();

        assert_eq!(result.metadata.protocol, ApplicationProtocol::Unknown);
        assert!(manager.contains_flow(&key));
        assert_eq!(
            manager.metadata(&key).unwrap().protocol,
            ApplicationProtocol::Unknown
        );
    }
    #[test]
    fn keeps_unknown_application_payload_unclassified() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50003, 4444);

        let result = manager
            .process_segment(key.clone(), &segment(100, b"\x01\x02\x03\x04\x05\x06"))
            .unwrap();

        assert_eq!(result.metadata.protocol, ApplicationProtocol::Unknown);
        assert!(manager.contains_flow(&key));
        assert_eq!(
            manager.metadata(&key).unwrap().protocol,
            ApplicationProtocol::Unknown
        );
    }
    #[test]
    fn preserves_http_metadata_after_later_payload() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50000, 80);

        let first = manager
            .process_segment(
                key.clone(),
                &segment(100, b"GET / HTTP/1.1\r\nHost: example.com\r\n"),
            )
            .unwrap();

        assert_eq!(first.metadata.protocol, ApplicationProtocol::Http);

        let second = manager
            .process_segment(key.clone(), &segment(135, b"\x16\x03\x03\x00\x05"))
            .unwrap();

        assert_eq!(second.metadata.protocol, ApplicationProtocol::Http);
        assert_eq!(
            second.metadata.http_message_kind,
            Some(super::super::http::HttpMessageKind::Request)
        );
    }
    #[test]
    fn preserves_http_post_method_after_later_payload() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50004, 80);
        let request = b"POST /login HTTP/1.1\r\nHost: example.com\r\n";

        let first = manager
            .process_segment(key.clone(), &segment(100, request))
            .unwrap();

        assert_eq!(first.metadata.protocol, ApplicationProtocol::Http);
        assert_eq!(
            first.metadata.http_message_kind,
            Some(super::super::http::HttpMessageKind::Request)
        );
        assert_eq!(first.metadata.http_method.as_deref(), Some("POST"));

        let second = manager
            .process_segment(
                key.clone(),
                &segment(100 + request.len() as u32, b"Content-Length: 0\r\n"),
            )
            .unwrap();

        assert_eq!(second.metadata.protocol, ApplicationProtocol::Http);
        assert_eq!(second.metadata.http_method.as_deref(), Some("POST"));
        assert_eq!(
            manager.metadata(&key).unwrap().http_method.as_deref(),
            Some("POST")
        );
    }

    #[test]
    fn enforces_flow_limit() {
        let mut manager = TcpFlowManager::with_limit(1);

        manager
            .process_segment(flow_key(50000, 80), &segment(100, b"data"))
            .unwrap();

        let result = manager.process_segment(flow_key(50001, 80), &segment(200, b"data"));

        assert_eq!(result, Err(FlowError::FlowLimitExceeded));
        assert_eq!(manager.flow_count(), 1);
    }
    #[test]
    fn accepts_new_flow_after_expiration_frees_capacity() {
        let mut manager = TcpFlowManager::with_limit(1);
        let old_key = flow_key(50000, 80);
        let new_key = flow_key(50001, 80);

        manager
            .process_segment(old_key.clone(), &segment(100, b"old"))
            .unwrap();

        manager.flows.get_mut(&old_key).unwrap().last_seen =
            Instant::now() - Duration::from_secs(10);

        assert_eq!(
            manager.process_segment(new_key.clone(), &segment(200, b"new")),
            Err(FlowError::FlowLimitExceeded)
        );

        assert_eq!(manager.expire_idle_flows(Duration::from_secs(5)), 1);

        assert!(
            manager
                .process_segment(new_key.clone(), &segment(200, b"new"))
                .is_ok()
        );

        assert!(!manager.contains_flow(&old_key));
        assert!(manager.contains_flow(&new_key));
        assert_eq!(manager.flow_count(), 1);
    }
    #[test]
    fn rejects_all_flows_when_limit_is_zero() {
        let mut manager = TcpFlowManager::with_limit(0);

        let result = manager.process_segment(flow_key(50000, 80), &segment(100, b"data"));

        assert_eq!(result, Err(FlowError::FlowLimitExceeded));
        assert_eq!(manager.flow_count(), 0);
    }
    #[test]
    fn removes_flow_after_ambiguous_sequence_error() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50000, 80);

        manager
            .process_segment(key.clone(), &segment(100, b"A"))
            .unwrap();

        let ambiguous = segment(101u32.wrapping_add(0x8000_0000), b"B");
        let result = manager.process_segment(key.clone(), &ambiguous);

        assert_eq!(
            result,
            Err(FlowError::Stream(StreamError::AmbiguousSequence))
        );
        assert!(!manager.contains_flow(&key));
        assert_eq!(manager.flow_count(), 0);
    }

    #[test]
    fn removes_flow_after_stream_limit_error() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50000, 80);

        let oversized_segment = TcpSegment {
            sequence_number: 100,
            syn: false,
            fin: false,
            rst: false,
            payload: vec![b'A'; super::super::stream::MAX_STREAM_BYTES + 1],
        };

        let result = manager.process_segment(key.clone(), &oversized_segment);

        assert_eq!(
            result,
            Err(FlowError::Stream(StreamError::StreamLimitExceeded))
        );
        assert!(!manager.contains_flow(&key));
        assert_eq!(manager.flow_count(), 0);
    }
    #[test]
    fn failed_segment_does_not_refresh_flow_timestamp() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50000, 80);

        manager
            .process_segment(key.clone(), &segment(100, b"A"))
            .unwrap();

        let previous_timestamp = Instant::now() - Duration::from_secs(10);
        manager.flows.get_mut(&key).unwrap().last_seen = previous_timestamp;

        let oversized_segment = TcpSegment {
            sequence_number: 101,
            syn: false,
            fin: false,
            rst: false,
            payload: vec![b'B'; super::super::stream::MAX_STREAM_BYTES + 1],
        };

        let result = manager.process_segment(key.clone(), &oversized_segment);

        assert_eq!(
            result,
            Err(FlowError::Stream(StreamError::StreamLimitExceeded))
        );
        assert!(!manager.contains_flow(&key));
    }
    #[test]
    fn removes_flow_after_buffer_limit_error() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50000, 80);

        manager
            .process_segment(key.clone(), &segment(100, b"A"))
            .unwrap();

        let oversized_segment = TcpSegment {
            sequence_number: 102,
            syn: false,
            fin: false,
            rst: false,
            payload: vec![b'B'; super::super::stream::MAX_BUFFERED_BYTES + 1],
        };

        let result = manager.process_segment(key.clone(), &oversized_segment);

        assert_eq!(
            result,
            Err(FlowError::Stream(StreamError::BufferLimitExceeded))
        );
        assert!(!manager.contains_flow(&key));
        assert_eq!(manager.flow_count(), 0);
    }
    #[test]
    fn expires_flow_at_exact_timeout_boundary() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50000, 80);

        manager
            .process_segment(key.clone(), &segment(100, b"data"))
            .unwrap();

        manager.flows.get_mut(&key).unwrap().last_seen = Instant::now() - Duration::from_secs(5);

        let expired = manager.expire_idle_flows(Duration::from_secs(5));

        assert_eq!(expired, 1);
        assert!(!manager.contains_flow(&key));
        assert_eq!(manager.flow_count(), 0);
    }
    #[test]
    fn expires_only_stale_flows() {
        let mut manager = TcpFlowManager::new();
        let stale_key = flow_key(50000, 80);
        let active_key = flow_key(50001, 80);

        manager
            .process_segment(stale_key.clone(), &segment(100, b"stale"))
            .unwrap();

        manager
            .process_segment(active_key.clone(), &segment(200, b"active"))
            .unwrap();

        // Simulate one flow becoming idle for 10 seconds.
        manager.flows.get_mut(&stale_key).unwrap().last_seen =
            Instant::now() - Duration::from_secs(10);

        // Expire flows idle for at least 5 seconds.
        let expired = manager.expire_idle_flows(Duration::from_secs(5));

        assert_eq!(expired, 1);
        assert!(!manager.contains_flow(&stale_key));
        assert!(manager.contains_flow(&active_key));
        assert_eq!(manager.flow_count(), 1);
    }
    #[test]
    fn expires_idle_flows() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50000, 80);

        manager
            .process_segment(key.clone(), &segment(100, b"data"))
            .unwrap();

        let expired = manager.expire_idle_flows(Duration::ZERO);

        assert_eq!(expired, 1);
        assert_eq!(manager.flow_count(), 0);
        assert!(!manager.contains_flow(&key));
    }

    #[test]
    fn removes_flow_explicitly() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50000, 80);

        manager
            .process_segment(key.clone(), &segment(100, b"data"))
            .unwrap();

        assert!(manager.remove_flow(&key));
        assert!(!manager.remove_flow(&key));
        assert_eq!(manager.flow_count(), 0);
    }

    #[test]
    fn removes_flow_on_fin() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50000, 80);

        let mut fin_segment = segment(100, b"GET / HTTP/1.1\r\n");
        fin_segment.fin = true;

        let result = manager.process_segment(key.clone(), &fin_segment).unwrap();

        assert!(result.closed);
        assert_eq!(result.metadata.protocol, ApplicationProtocol::Http);
        assert!(!manager.contains_flow(&key));
    }
    #[test]
    fn preserves_flow_until_out_of_order_fin_is_consumed() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50000, 80);

        manager
            .process_segment(key.clone(), &segment(100, b"A"))
            .unwrap();

        let mut fin_segment = segment(104, b"");
        fin_segment.fin = true;

        let fin_result = manager.process_segment(key.clone(), &fin_segment).unwrap();

        assert!(!fin_result.closed);
        assert!(manager.contains_flow(&key));

        let data_result = manager
            .process_segment(key.clone(), &segment(101, b"BCD"))
            .unwrap();

        assert_eq!(data_result.newly_assembled, b"BCD");
        assert!(data_result.closed);
        assert!(!manager.contains_flow(&key));
        assert_eq!(manager.flow_count(), 0);
    }
    #[test]
    fn removes_flow_on_rst() {
        let mut manager = TcpFlowManager::new();
        let key = flow_key(50000, 80);

        manager
            .process_segment(key.clone(), &segment(100, b"data"))
            .unwrap();

        let mut rst_segment = segment(104, b"");
        rst_segment.rst = true;

        let result = manager.process_segment(key.clone(), &rst_segment).unwrap();

        assert!(result.closed);
        assert!(!manager.contains_flow(&key));
        assert_eq!(manager.flow_count(), 0);
    }

    #[test]
    fn clear_removes_all_flows() {
        let mut manager = TcpFlowManager::new();

        manager
            .process_segment(flow_key(50000, 80), &segment(100, b"data"))
            .unwrap();

        manager
            .process_segment(flow_key(50001, 80), &segment(200, b"data"))
            .unwrap();

        manager.clear();

        assert_eq!(manager.flow_count(), 0);
    }
}
