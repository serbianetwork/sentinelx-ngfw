use std::fs::OpenOptions;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::packet::PacketMetadata;
use crate::policy::PolicyEvaluation;

/// Structured firewall event.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallLogEvent {
    pub timestamp: u64,
    pub rule_id: Option<u32>,
    pub rule_name: String,
    pub source_ip: String,
    pub destination_ip: String,
    pub protocol: String,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub action: String,
}

/// Firewall event logger.
pub struct FirewallLogger;

impl FirewallLogger {
    /// Return the current Unix timestamp.
    fn timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Convert packet metadata and policy result into a log event.
    fn create_event(packet: &PacketMetadata, evaluation: &PolicyEvaluation) -> FirewallLogEvent {
        let rule_name = evaluation
            .matched_rule_name
            .clone()
            .unwrap_or_else(|| "DEFAULT_POLICY".to_string());

        let protocol = format!("{:?}", packet.protocol).to_uppercase();

        let action = format!("{:?}", evaluation.decision).to_uppercase();

        FirewallLogEvent {
            timestamp: Self::timestamp(),
            rule_id: evaluation.matched_rule_id,
            rule_name,
            source_ip: packet.source_ip.to_string(),
            destination_ip: packet.destination_ip.to_string(),
            protocol,
            source_port: packet.source_port,
            destination_port: packet.destination_port,
            action,
        }
    }

    /// Print and persist a JSON firewall event.
    pub fn log_event(
        packet: &PacketMetadata,
        evaluation: &PolicyEvaluation,
    ) -> std::io::Result<()> {
        let event = Self::create_event(packet, evaluation);

        let json_event = serde_json::to_string(&event).map_err(std::io::Error::other)?;

        println!("{}", json_event);

        let log_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../logs/sentinelx.jsonl");

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)?;

        writeln!(file, "{}", json_event)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Protocol;
    use crate::policy::FirewallDecision;
    use std::net::IpAddr;

    fn create_test_packet() -> PacketMetadata {
        PacketMetadata::new(
            "192.168.1.10".parse::<IpAddr>().unwrap(),
            "192.168.1.20".parse::<IpAddr>().unwrap(),
            Protocol::Tcp,
            Some(51514),
            Some(443),
        )
    }

    #[test]
    fn test_default_policy_event() {
        let packet = create_test_packet();

        let evaluation = PolicyEvaluation {
            decision: FirewallDecision::Deny,
            matched_rule_id: None,
            matched_rule_name: None,
        };

        let event = FirewallLogger::create_event(&packet, &evaluation);

        assert_eq!(event.rule_id, None);
        assert_eq!(event.rule_name, "DEFAULT_POLICY");
        assert_eq!(event.action, "DENY");
    }

    #[test]
    fn test_matched_rule_event() {
        let packet = create_test_packet();

        let evaluation = PolicyEvaluation {
            decision: FirewallDecision::Allow,
            matched_rule_id: Some(10),
            matched_rule_name: Some("Allow HTTPS".to_string()),
        };

        let event = FirewallLogger::create_event(&packet, &evaluation);

        assert_eq!(event.rule_id, Some(10));
        assert_eq!(event.rule_name, "Allow HTTPS");
        assert_eq!(event.action, "ALLOW");
    }

    #[test]
    fn test_event_packet_metadata() {
        let packet = create_test_packet();

        let evaluation = PolicyEvaluation {
            decision: FirewallDecision::Allow,
            matched_rule_id: Some(1),
            matched_rule_name: Some("Allow HTTPS".to_string()),
        };

        let event = FirewallLogger::create_event(&packet, &evaluation);

        assert_eq!(event.source_ip, "192.168.1.10");
        assert_eq!(event.destination_ip, "192.168.1.20");
        assert_eq!(event.protocol, "TCP");
        assert_eq!(event.source_port, Some(51514));
        assert_eq!(event.destination_port, Some(443));
    }

    #[test]
    fn test_event_serializes_to_valid_json() {
        let packet = create_test_packet();

        let evaluation = PolicyEvaluation {
            decision: FirewallDecision::Deny,
            matched_rule_id: None,
            matched_rule_name: None,
        };

        let event = FirewallLogger::create_event(&packet, &evaluation);

        let json = serde_json::to_string(&event).unwrap();

        let parsed: FirewallLogEvent = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed.rule_name, "DEFAULT_POLICY");
        assert_eq!(parsed.action, "DENY");
        assert_eq!(parsed.rule_id, None);
    }

    #[test]
    fn test_timestamp_is_valid() {
        let timestamp = FirewallLogger::timestamp();

        assert!(timestamp > 0);
    }
}
