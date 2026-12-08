use crate::dpi::application::ApplicationMetadata;
use crate::dpi::application::ApplicationProtocol;
use crate::dpi::http::HttpMessageKind;
use crate::packet::PacketMetadata;
use crate::packet::Protocol;
use crate::rule_validator::{RuleConflict, RuleValidator};
use crate::rules::{FirewallAction, FirewallRule};
/// Final decision made by the firewall policy engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallDecision {
    Allow,
    Deny,
    Reject,
}

/// Detailed result of a firewall policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluation {
    pub decision: FirewallDecision,
    pub matched_rule_id: Option<u32>,
    pub matched_rule_name: Option<String>,
}

/// Errors returned by firewall rule management.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleManagementError {
    RuleNotFound(u32),
    InvalidRule(String),
    Conflicts(Vec<RuleConflict>),
    RuleIdMismatch { expected: u32, received: u32 },
}

/// Firewall policy engine.
pub struct PolicyEngine {
    rules: Vec<FirewallRule>,
    default_action: FirewallAction,
}

impl PolicyEngine {
    /// Create a new policy engine.
    pub fn new(default_action: FirewallAction) -> Self {
        Self {
            rules: Vec::new(),
            default_action,
        }
    }

    /// Read-only access to firewall rules.
    pub fn rules(&self) -> &[FirewallRule] {
        &self.rules
    }

    /// Read-only access to the default action.
    pub fn default_action(&self) -> &FirewallAction {
        &self.default_action
    }

    /// Find a rule by ID.
    pub fn get_rule(&self, id: u32) -> Option<&FirewallRule> {
        self.rules.iter().find(|rule| rule.id == id)
    }

    /// Validate an individual firewall rule.
    fn validate_rule(rule: &FirewallRule) -> Result<(), RuleManagementError> {
        if rule.id == 0 {
            return Err(RuleManagementError::InvalidRule(
                "Rule ID cannot be zero.".to_string(),
            ));
        }

        if rule.name.trim().is_empty() {
            return Err(RuleManagementError::InvalidRule(
                "Rule name cannot be empty.".to_string(),
            ));
        }

        if rule.priority == 0 {
            return Err(RuleManagementError::InvalidRule(
                "Rule priority cannot be zero.".to_string(),
            ));
        }

        if (rule.source_port.is_some() || rule.destination_port.is_some())
            && !matches!(
                rule.protocol,
                Some(crate::packet::Protocol::Tcp) | Some(crate::packet::Protocol::Udp)
            )
        {
            return Err(RuleManagementError::InvalidRule(
                "Port matching requires TCP or UDP.".to_string(),
            ));
        }
        if (rule.icmp_type.is_some() || rule.icmp_code.is_some())
            && !matches!(
                rule.protocol,
                Some(crate::packet::Protocol::Icmp) | Some(crate::packet::Protocol::Icmpv6)
            )
        {
            return Err(RuleManagementError::InvalidRule(
                "ICMP type/code matching requires ICMP or ICMPv6.".to_string(),
            ));
        }
        if rule.application == Some(ApplicationProtocol::Unknown) {
            return Err(RuleManagementError::InvalidRule(
                "Unknown cannot be used as an application match.".to_string(),
            ));
        }

        if rule.http_message_kind.is_some() && rule.application != Some(ApplicationProtocol::Http) {
            return Err(RuleManagementError::InvalidRule(
                "HTTP message matching requires the HTTP application.".to_string(),
            ));
        }

        if let Some(method) = &rule.http_method {
            let valid_token = !method.is_empty()
                && method
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c));

            if rule.application != Some(ApplicationProtocol::Http)
                || rule.http_message_kind != Some(HttpMessageKind::Request)
                || !valid_token
            {
                return Err(RuleManagementError::InvalidRule(
                    "HTTP method matching requires a valid token and an HTTP Request rule."
                        .to_string(),
                ));
            }
        }

        if let Some(server_name) = &rule.tls_server_name {
            if rule.application != Some(ApplicationProtocol::Tls) {
                return Err(RuleManagementError::InvalidRule(
                    "TLS SNI matching requires the TLS application.".to_string(),
                ));
            }

            if server_name.trim().is_empty()
                || !server_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            {
                return Err(RuleManagementError::InvalidRule(
                    "Invalid TLS server name.".to_string(),
                ));
            }
        }

        match rule.application {
            Some(ApplicationProtocol::Http | ApplicationProtocol::Tls)
                if rule.protocol.is_some() && rule.protocol != Some(Protocol::Tcp) =>
            {
                return Err(RuleManagementError::InvalidRule(
                    "HTTP/TLS application matching requires TCP.".to_string(),
                ));
            }
            Some(ApplicationProtocol::Dns)
                if rule.protocol.is_some() && rule.protocol != Some(Protocol::Udp) =>
            {
                return Err(RuleManagementError::InvalidRule(
                    "DNS application matching requires UDP.".to_string(),
                ));
            }
            _ => {}
        }
        Ok(())
    }

    /// Validate a candidate rule collection.
    fn validate_rules(rules: &[FirewallRule]) -> Result<(), RuleManagementError> {
        for rule in rules {
            Self::validate_rule(rule)?;
        }

        let conflicts = RuleValidator::detect_conflicts(rules);

        if !conflicts.is_empty() {
            return Err(RuleManagementError::Conflicts(conflicts));
        }

        Ok(())
    }

    /// Add a firewall rule.
    pub fn add_rule(&mut self, rule: FirewallRule) -> Result<(), RuleManagementError> {
        let mut candidate = self.rules.clone();
        candidate.push(rule);

        Self::validate_rules(&candidate)?;

        // Lower priority number is evaluated first.
        candidate.sort_by_key(|rule| rule.priority);

        self.rules = candidate;
        Ok(())
    }

    /// Remove a firewall rule by ID.
    pub fn remove_rule(&mut self, id: u32) -> Result<FirewallRule, RuleManagementError> {
        let position = self
            .rules
            .iter()
            .position(|rule| rule.id == id)
            .ok_or(RuleManagementError::RuleNotFound(id))?;

        Ok(self.rules.remove(position))
    }

    /// Update an existing firewall rule.
    pub fn update_rule(
        &mut self,
        id: u32,
        updated_rule: FirewallRule,
    ) -> Result<(), RuleManagementError> {
        if updated_rule.id != id {
            return Err(RuleManagementError::RuleIdMismatch {
                expected: id,
                received: updated_rule.id,
            });
        }

        let position = self
            .rules
            .iter()
            .position(|rule| rule.id == id)
            .ok_or(RuleManagementError::RuleNotFound(id))?;

        let mut candidate = self.rules.clone();
        candidate[position] = updated_rule;

        Self::validate_rules(&candidate)?;

        candidate.sort_by_key(|rule| rule.priority);
        self.rules = candidate;

        Ok(())
    }

    /// Enable a firewall rule.
    pub fn enable_rule(&mut self, id: u32) -> Result<(), RuleManagementError> {
        let position = self
            .rules
            .iter()
            .position(|rule| rule.id == id)
            .ok_or(RuleManagementError::RuleNotFound(id))?;

        let mut candidate = self.rules.clone();
        candidate[position].enabled = true;

        Self::validate_rules(&candidate)?;

        self.rules = candidate;
        Ok(())
    }

    /// Disable a firewall rule.
    pub fn disable_rule(&mut self, id: u32) -> Result<(), RuleManagementError> {
        let position = self
            .rules
            .iter()
            .position(|rule| rule.id == id)
            .ok_or(RuleManagementError::RuleNotFound(id))?;

        self.rules[position].enabled = false;
        Ok(())
    }
    /// Check whether a rule matches packet metadata.
    /// Packet-only evaluation cannot match application-specific rules.
    fn rule_matches(rule: &FirewallRule, packet: &PacketMetadata) -> bool {
        Self::rule_matches_with_application(rule, packet, None)
    }

    /// Check whether a rule matches packet and application metadata.
    fn rule_matches_with_application(
        rule: &FirewallRule,
        packet: &PacketMetadata,
        application: Option<&ApplicationMetadata>,
    ) -> bool {
        if !rule.enabled {
            return false;
        }

        if let Some(source_ip) = rule.source_ip
            && source_ip != packet.source_ip
        {
            return false;
        }

        if let Some(destination_ip) = rule.destination_ip
            && destination_ip != packet.destination_ip
        {
            return false;
        }

        if let Some(protocol) = &rule.protocol
            && protocol != &packet.protocol
        {
            return false;
        }

        if let Some(source_port) = rule.source_port
            && packet.source_port != Some(source_port)
        {
            return false;
        }

        if let Some(destination_port) = rule.destination_port
            && packet.destination_port != Some(destination_port)
        {
            return false;
        }

        if let Some(icmp_type) = rule.icmp_type
            && packet.icmp_type != Some(icmp_type)
        {
            return false;
        }

        if let Some(icmp_code) = rule.icmp_code
            && packet.icmp_code != Some(icmp_code)
        {
            return false;
        }

        if let Some(expected_application) = rule.application {
            let Some(metadata) = application else {
                return false;
            };

            if metadata.protocol != expected_application
                || metadata.protocol == ApplicationProtocol::Unknown
            {
                return false;
            }

            if expected_application == ApplicationProtocol::Dns && metadata.dns_message.is_none() {
                return false;
            }
        }

        if let Some(expected_kind) = rule.http_message_kind
            && application.and_then(|metadata| metadata.http_message_kind) != Some(expected_kind)
        {
            return false;
        }

        if let Some(expected_method) = &rule.http_method {
            let Some(metadata) = application else {
                return false;
            };

            if metadata.protocol != ApplicationProtocol::Http
                || metadata.http_message_kind != Some(HttpMessageKind::Request)
                || metadata.http_method.as_deref() != Some(expected_method.as_str())
            {
                return false;
            }
        }

        if let Some(expected_server_name) = &rule.tls_server_name {
            let Some(actual_server_name) =
                application.and_then(|metadata| metadata.tls_server_name.as_deref())
            else {
                return false;
            };

            if !actual_server_name.eq_ignore_ascii_case(expected_server_name) {
                return false;
            }
        }

        true
    }

    /// Convert an action into a decision.
    fn convert_action(action: &FirewallAction) -> FirewallDecision {
        match action {
            FirewallAction::Allow => FirewallDecision::Allow,
            FirewallAction::Deny => FirewallDecision::Deny,
            FirewallAction::Reject => FirewallDecision::Reject,
        }
    }
    /// Check whether an enabled TCP application rule could match this packet.
    /// Application metadata is intentionally ignored.
    pub fn has_matching_tcp_application_rule(&self, packet: &PacketMetadata) -> bool {
        if packet.protocol != Protocol::Tcp {
            return false;
        }

        for rule in &self.rules {
            if !Self::rule_matches_packet_conditions(rule, packet) {
                continue;
            }

            return matches!(
                rule.application,
                Some(ApplicationProtocol::Http | ApplicationProtocol::Tls)
            );
        }

        false
    }

    /// Check packet-level conditions without evaluating application metadata.
    fn rule_matches_packet_conditions(rule: &FirewallRule, packet: &PacketMetadata) -> bool {
        if !rule.enabled {
            return false;
        }

        if packet.protocol != Protocol::Tcp {
            return false;
        }

        if let Some(source_ip) = rule.source_ip
            && source_ip != packet.source_ip
        {
            return false;
        }

        if let Some(destination_ip) = rule.destination_ip
            && destination_ip != packet.destination_ip
        {
            return false;
        }

        if let Some(protocol) = &rule.protocol
            && protocol != &packet.protocol
        {
            return false;
        }

        if let Some(source_port) = rule.source_port
            && packet.source_port != Some(source_port)
        {
            return false;
        }

        if let Some(destination_port) = rule.destination_port
            && packet.destination_port != Some(destination_port)
        {
            return false;
        }

        true
    }
    /// Evaluate a packet and return matched rule details.
    pub fn evaluate_with_details(&self, packet: &PacketMetadata) -> PolicyEvaluation {
        self.evaluate_internal(packet, None)
    }

    /// Evaluate a packet using packet and application metadata.
    pub fn evaluate_with_application(
        &self,
        packet: &PacketMetadata,
        application: Option<&ApplicationMetadata>,
    ) -> PolicyEvaluation {
        self.evaluate_internal(packet, application)
    }

    /// Shared policy evaluation path.
    fn evaluate_internal(
        &self,
        packet: &PacketMetadata,
        application: Option<&ApplicationMetadata>,
    ) -> PolicyEvaluation {
        for rule in &self.rules {
            let matches = match application {
                Some(metadata) => Self::rule_matches_with_application(rule, packet, Some(metadata)),
                None => Self::rule_matches(rule, packet),
            };

            if matches {
                return PolicyEvaluation {
                    decision: Self::convert_action(&rule.action),
                    matched_rule_id: Some(rule.id),
                    matched_rule_name: Some(rule.name.clone()),
                };
            }
        }

        PolicyEvaluation {
            decision: Self::convert_action(&self.default_action),
            matched_rule_id: None,
            matched_rule_name: None,
        }
    }

    /// Evaluate a packet and return only the decision.
    pub fn evaluate(&self, packet: &PacketMetadata) -> FirewallDecision {
        self.evaluate_with_details(packet).decision
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dpi::http::HttpMessageKind;
    use crate::packet::Protocol;
    use std::net::IpAddr;

    fn create_tcp_packet() -> PacketMetadata {
        PacketMetadata::new(
            "192.168.1.10".parse::<IpAddr>().unwrap(),
            "192.168.1.20".parse::<IpAddr>().unwrap(),
            Protocol::Tcp,
            Some(51514),
            Some(443),
        )
    }
    fn create_icmpv4_packet(icmp_type: u8, icmp_code: u8) -> PacketMetadata {
        PacketMetadata::new(
            "192.168.1.10".parse::<IpAddr>().unwrap(),
            "192.168.1.20".parse::<IpAddr>().unwrap(),
            Protocol::Icmp,
            None,
            None,
        )
        .with_icmp_details(icmp_type, icmp_code)
    }
    fn create_icmpv6_packet(icmp_type: u8, icmp_code: u8) -> PacketMetadata {
        PacketMetadata::new(
            "2001:db8::1".parse::<IpAddr>().unwrap(),
            "2001:db8::2".parse::<IpAddr>().unwrap(),
            Protocol::Icmpv6,
            None,
            None,
        )
        .with_icmp_details(icmp_type, icmp_code)
    }
    fn create_http_metadata(kind: HttpMessageKind) -> ApplicationMetadata {
        ApplicationMetadata {
            protocol: ApplicationProtocol::Http,
            http_message_kind: Some(kind),
            http_method: None,
            tls_server_name: None,
            tls_legacy_version: None,
            tls_supported_versions: Vec::new(),
            dns_message: None,
        }
    }

    fn create_tls_metadata(server_name: &str) -> ApplicationMetadata {
        ApplicationMetadata {
            protocol: ApplicationProtocol::Tls,
            http_message_kind: None,
            http_method: None,
            tls_server_name: Some(server_name.to_string()),
            tls_legacy_version: Some(0x0303),
            tls_supported_versions: vec![0x0304],
            dns_message: None,
        }
    }
    #[test]
    fn test_allow_matching_icmpv4_type_and_code() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            20,
            "Allow ICMPv4 Echo Request".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.protocol = Some(Protocol::Icmp);
        rule.icmp_type = Some(8);
        rule.icmp_code = Some(0);

        engine.add_rule(rule).expect("valid ICMPv4 rule");

        assert_eq!(
            engine.evaluate(&create_icmpv4_packet(8, 0)),
            FirewallDecision::Allow
        );
    }
    #[test]
    fn test_deny_non_matching_icmpv4_type() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            22,
            "Allow ICMPv4 Echo Request".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.protocol = Some(Protocol::Icmp);
        rule.icmp_type = Some(8);
        rule.icmp_code = Some(0);

        engine.add_rule(rule).expect("valid ICMPv4 rule");

        assert_eq!(
            engine.evaluate(&create_icmpv4_packet(3, 0)),
            FirewallDecision::Deny
        );
    }
    #[test]
    fn test_deny_non_matching_icmpv4_code() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            23,
            "Allow ICMPv4 Echo Request".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.protocol = Some(Protocol::Icmp);
        rule.icmp_type = Some(8);
        rule.icmp_code = Some(0);

        engine.add_rule(rule).expect("valid ICMPv4 rule");

        assert_eq!(
            engine.evaluate(&create_icmpv4_packet(8, 1)),
            FirewallDecision::Deny
        );
    }
    #[test]
    fn test_allow_matching_icmpv6_type_and_code() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            21,
            "Allow ICMPv6 Echo Request".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.protocol = Some(Protocol::Icmpv6);
        rule.icmp_type = Some(128);
        rule.icmp_code = Some(0);

        engine.add_rule(rule).expect("valid ICMPv6 rule");

        assert_eq!(
            engine.evaluate(&create_icmpv6_packet(128, 0)),
            FirewallDecision::Allow
        );
    }
    #[test]
    fn test_allow_icmpv6_neighbor_advertisement_only() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);
        let mut rule = FirewallRule::new(
            26,
            "Allow ICMPv6 Neighbor Advertisement".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.protocol = Some(Protocol::Icmpv6);
        rule.icmp_type = Some(136);
        rule.icmp_code = Some(0);
        engine.add_rule(rule).expect("valid ICMPv6 rule");

        assert_eq!(
            engine.evaluate(&create_icmpv6_packet(136, 0)),
            FirewallDecision::Allow
        );
        assert_eq!(
            engine.evaluate(&create_icmpv6_packet(135, 0)),
            FirewallDecision::Deny
        );
        assert_eq!(
            engine.evaluate(&create_icmpv6_packet(136, 1)),
            FirewallDecision::Deny
        );
    }

    #[test]
    fn test_deny_non_matching_icmpv6_type() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            24,
            "Allow ICMPv6 Echo Request".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.protocol = Some(Protocol::Icmpv6);
        rule.icmp_type = Some(128);
        rule.icmp_code = Some(0);

        engine.add_rule(rule).expect("valid ICMPv6 rule");

        assert_eq!(
            engine.evaluate(&create_icmpv6_packet(1, 0)),
            FirewallDecision::Deny
        );
    }
    #[test]
    fn test_deny_non_matching_icmpv6_code() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            25,
            "Allow ICMPv6 Echo Request".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.protocol = Some(Protocol::Icmpv6);
        rule.icmp_type = Some(128);
        rule.icmp_code = Some(0);

        engine.add_rule(rule).expect("valid ICMPv6 rule");

        assert_eq!(
            engine.evaluate(&create_icmpv6_packet(128, 1)),
            FirewallDecision::Deny
        );
    }
    #[test]
    fn test_allow_matching_tcp_rule() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(1, "Allow HTTPS".to_string(), 10, FirewallAction::Allow);

        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);
        rule.protocol = Some(Protocol::Tcp);

        engine.add_rule(rule).expect("valid test rule");

        assert_eq!(
            engine.evaluate(&create_tcp_packet()),
            FirewallDecision::Allow
        );
    }
    #[test]
    fn test_reject_icmp_fields_on_tcp_rule() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            26,
            "Invalid TCP ICMP rule".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.protocol = Some(Protocol::Tcp);
        rule.icmp_type = Some(8);
        rule.icmp_code = Some(0);

        assert!(matches!(
            engine.add_rule(rule),
            Err(RuleManagementError::InvalidRule(_))
        ));
    }
    #[test]
    fn test_reject_icmp_fields_on_udp_rule() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            27,
            "Invalid UDP ICMP rule".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.protocol = Some(Protocol::Udp);
        rule.icmp_type = Some(128);
        rule.icmp_code = Some(0);

        assert!(matches!(
            engine.add_rule(rule),
            Err(RuleManagementError::InvalidRule(_))
        ));
    }
    #[test]
    fn test_deny_matching_ip_rule() {
        let mut engine = PolicyEngine::new(FirewallAction::Allow);

        let mut rule =
            FirewallRule::new(2, "Block source IP".to_string(), 10, FirewallAction::Deny);

        rule.source_ip = Some("192.168.1.10".parse().unwrap());

        engine.add_rule(rule).expect("valid test rule");

        assert_eq!(
            engine.evaluate(&create_tcp_packet()),
            FirewallDecision::Deny
        );
    }

    #[test]
    fn test_reject_matching_rule() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(3, "Reject HTTPS".to_string(), 10, FirewallAction::Reject);

        rule.destination_port = Some(443);
        rule.protocol = Some(Protocol::Tcp);
        engine.add_rule(rule).expect("valid test rule");

        assert_eq!(
            engine.evaluate(&create_tcp_packet()),
            FirewallDecision::Reject
        );
    }

    #[test]
    fn test_default_deny() {
        let engine = PolicyEngine::new(FirewallAction::Deny);

        assert_eq!(
            engine.evaluate(&create_tcp_packet()),
            FirewallDecision::Deny
        );
    }

    #[test]
    fn test_lower_priority_number_wins() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut deny_rule =
            FirewallRule::new(4, "Deny HTTPS".to_string(), 20, FirewallAction::Deny);
        deny_rule.destination_port = Some(443);
        deny_rule.protocol = Some(Protocol::Tcp);

        let mut allow_rule =
            FirewallRule::new(5, "Allow HTTPS".to_string(), 10, FirewallAction::Allow);
        allow_rule.destination_port = Some(443);
        allow_rule.protocol = Some(Protocol::Tcp);
        allow_rule.source_ip = Some("192.168.1.10".parse().unwrap());

        engine.add_rule(deny_rule).expect("valid test rule");
        engine.add_rule(allow_rule).expect("valid test rule");

        assert_eq!(
            engine.evaluate(&create_tcp_packet()),
            FirewallDecision::Allow
        );
    }

    #[test]
    fn test_disabled_rule_is_ignored() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            6,
            "Disabled HTTPS Allow".to_string(),
            10,
            FirewallAction::Allow,
        );
        rule.destination_port = Some(443);
        rule.protocol = Some(Protocol::Tcp);
        rule.enabled = false;

        engine.add_rule(rule).expect("valid test rule");

        assert_eq!(
            engine.evaluate(&create_tcp_packet()),
            FirewallDecision::Deny
        );
    }

    #[test]
    fn test_destination_ip_matching() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            7,
            "Allow destination IP".to_string(),
            10,
            FirewallAction::Allow,
        );
        rule.destination_ip = Some("192.168.1.20".parse().unwrap());

        engine.add_rule(rule).expect("valid test rule");

        assert_eq!(
            engine.evaluate(&create_tcp_packet()),
            FirewallDecision::Allow
        );
    }

    #[test]
    fn test_udp_protocol_matching() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(8, "Allow UDP DNS".to_string(), 10, FirewallAction::Allow);
        rule.protocol = Some(Protocol::Udp);
        rule.destination_port = Some(53);

        engine.add_rule(rule).expect("valid test rule");

        let packet = PacketMetadata::new(
            "192.168.1.10".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            Protocol::Udp,
            Some(53000),
            Some(53),
        );

        assert_eq!(engine.evaluate(&packet), FirewallDecision::Allow);
    }

    #[test]
    fn test_source_port_matching() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            9,
            "Allow source port".to_string(),
            10,
            FirewallAction::Allow,
        );
        rule.source_port = Some(51514);
        rule.protocol = Some(Protocol::Tcp);

        engine.add_rule(rule).expect("valid test rule");

        assert_eq!(
            engine.evaluate(&create_tcp_packet()),
            FirewallDecision::Allow
        );
    }

    #[test]
    fn test_wrong_destination_port_does_not_match() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(10, "Allow SSH".to_string(), 10, FirewallAction::Allow);
        rule.destination_port = Some(22);
        rule.protocol = Some(Protocol::Tcp);

        engine.add_rule(rule).expect("valid test rule");

        assert_eq!(
            engine.evaluate(&create_tcp_packet()),
            FirewallDecision::Deny
        );
    }

    #[test]
    fn test_evaluation_returns_matched_rule_details() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let rule = FirewallRule::new(11, "Allow DNS".to_string(), 10, FirewallAction::Allow);

        engine.add_rule(rule).expect("valid test rule");

        let result = engine.evaluate_with_details(&create_tcp_packet());

        assert_eq!(result.decision, FirewallDecision::Allow);
        assert_eq!(result.matched_rule_id, Some(11));
        assert_eq!(result.matched_rule_name, Some("Allow DNS".to_string()));
    }

    #[test]
    fn test_default_policy_has_no_matched_rule() {
        let engine = PolicyEngine::new(FirewallAction::Deny);

        let result = engine.evaluate_with_details(&create_tcp_packet());

        assert_eq!(result.decision, FirewallDecision::Deny);
        assert_eq!(result.matched_rule_id, None);
        assert_eq!(result.matched_rule_name, None);
    }
    #[test]
    fn test_matching_http_rule_requires_pending_inspection() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);
        let mut rule = FirewallRule::new(
            120,
            "HTTP inspection".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.application = Some(ApplicationProtocol::Http);
        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);

        engine.add_rule(rule).expect("valid HTTP rule");

        assert!(engine.has_matching_tcp_application_rule(&create_tcp_packet()));
    }

    #[test]
    fn test_matching_tls_rule_requires_pending_inspection() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);
        let mut rule =
            FirewallRule::new(121, "TLS inspection".to_string(), 10, FirewallAction::Allow);

        rule.application = Some(ApplicationProtocol::Tls);
        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);

        engine.add_rule(rule).expect("valid TLS rule");

        assert!(engine.has_matching_tcp_application_rule(&create_tcp_packet()));
    }

    #[test]
    fn test_disabled_or_unrelated_application_rule_does_not_require_inspection() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);
        let mut rule = FirewallRule::new(
            122,
            "Disabled HTTP rule".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.application = Some(ApplicationProtocol::Http);
        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);
        rule.enabled = false;

        engine.add_rule(rule).expect("valid HTTP rule");

        assert!(!engine.has_matching_tcp_application_rule(&create_tcp_packet()));
    }
    #[test]
    fn test_higher_priority_generic_rule_skips_application_inspection() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut generic_rule =
            FirewallRule::new(124, "Generic HTTPS".to_string(), 5, FirewallAction::Allow);
        generic_rule.protocol = Some(Protocol::Tcp);
        generic_rule.destination_port = Some(443);

        let mut http_rule = FirewallRule::new(
            125,
            "HTTP inspection".to_string(),
            10,
            FirewallAction::Allow,
        );
        http_rule.application = Some(ApplicationProtocol::Http);
        http_rule.protocol = Some(Protocol::Tcp);
        http_rule.destination_port = Some(443);

        engine.add_rule(http_rule).expect("valid HTTP rule");
        engine.add_rule(generic_rule).expect("valid generic rule");

        assert!(!engine.has_matching_tcp_application_rule(&create_tcp_packet()));
    }
    #[test]
    fn test_udp_packet_does_not_require_tcp_application_inspection() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);
        let mut rule = FirewallRule::new(
            123,
            "HTTP inspection".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.application = Some(ApplicationProtocol::Http);
        rule.protocol = Some(Protocol::Tcp);

        engine.add_rule(rule).expect("valid HTTP rule");

        let udp_packet = PacketMetadata::new(
            "192.168.1.10".parse().unwrap(),
            "192.168.1.20".parse().unwrap(),
            Protocol::Udp,
            Some(53000),
            Some(53),
        );

        assert!(!engine.has_matching_tcp_application_rule(&udp_packet));
    }
    #[test]
    fn test_http_request_application_rule_matches() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            110,
            "Allow HTTP Requests".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.application = Some(ApplicationProtocol::Http);
        rule.http_message_kind = Some(HttpMessageKind::Request);
        rule.protocol = Some(Protocol::Tcp);

        engine.add_rule(rule).expect("valid HTTP rule");

        let result = engine.evaluate_with_application(
            &create_tcp_packet(),
            Some(&create_http_metadata(HttpMessageKind::Request)),
        );

        assert_eq!(result.decision, FirewallDecision::Allow);
        assert_eq!(result.matched_rule_id, Some(110));
        assert_eq!(
            result.matched_rule_name,
            Some("Allow HTTP Requests".to_string())
        );
    }
    #[test]
    fn test_http_method_rule_matches_exact_post_method() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);
        let mut rule = FirewallRule::new(117, "Deny POST".to_string(), 10, FirewallAction::Deny);
        rule.application = Some(ApplicationProtocol::Http);
        rule.http_message_kind = Some(HttpMessageKind::Request);
        rule.http_method = Some("POST".to_string());
        rule.protocol = Some(Protocol::Tcp);

        engine.add_rule(rule).expect("valid POST rule");

        let mut metadata = create_http_metadata(HttpMessageKind::Request);
        metadata.http_method = Some("POST".to_string());

        let result = engine.evaluate_with_application(&create_tcp_packet(), Some(&metadata));
        assert_eq!(result.decision, FirewallDecision::Deny);
        assert_eq!(result.matched_rule_id, Some(117));
    }

    #[test]
    fn test_http_post_rule_does_not_match_get() {
        let mut engine = PolicyEngine::new(FirewallAction::Allow);
        let mut rule = FirewallRule::new(118, "Deny POST".to_string(), 10, FirewallAction::Deny);
        rule.application = Some(ApplicationProtocol::Http);
        rule.http_message_kind = Some(HttpMessageKind::Request);
        rule.http_method = Some("POST".to_string());
        rule.protocol = Some(Protocol::Tcp);

        engine.add_rule(rule).expect("valid POST rule");

        let mut metadata = create_http_metadata(HttpMessageKind::Request);
        metadata.http_method = Some("GET".to_string());

        let result = engine.evaluate_with_application(&create_tcp_packet(), Some(&metadata));
        assert_eq!(result.decision, FirewallDecision::Allow);
        assert_eq!(result.matched_rule_id, None);
    }

    #[test]
    fn test_http_method_rule_rejects_missing_method_metadata() {
        let mut engine = PolicyEngine::new(FirewallAction::Allow);
        let mut rule = FirewallRule::new(119, "Deny POST".to_string(), 10, FirewallAction::Deny);
        rule.application = Some(ApplicationProtocol::Http);
        rule.http_message_kind = Some(HttpMessageKind::Request);
        rule.http_method = Some("POST".to_string());
        rule.protocol = Some(Protocol::Tcp);

        engine.add_rule(rule).expect("valid POST rule");

        let metadata = create_http_metadata(HttpMessageKind::Request);
        let result = engine.evaluate_with_application(&create_tcp_packet(), Some(&metadata));
        assert_eq!(result.decision, FirewallDecision::Allow);
        assert_eq!(result.matched_rule_id, None);
    }

    #[test]
    fn test_http_response_does_not_match_request_rule() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            111,
            "Allow HTTP Requests".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.application = Some(ApplicationProtocol::Http);
        rule.http_message_kind = Some(HttpMessageKind::Request);
        rule.protocol = Some(Protocol::Tcp);

        engine.add_rule(rule).expect("valid HTTP rule");

        let result = engine.evaluate_with_application(
            &create_tcp_packet(),
            Some(&create_http_metadata(HttpMessageKind::Response)),
        );

        assert_eq!(result.decision, FirewallDecision::Deny);
        assert_eq!(result.matched_rule_id, None);
    }
    #[test]
    fn test_tls_sni_matches_case_insensitively() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            112,
            "Allow Example TLS".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.application = Some(ApplicationProtocol::Tls);
        rule.tls_server_name = Some("example.com".to_string());
        rule.protocol = Some(Protocol::Tcp);

        engine.add_rule(rule).expect("valid TLS rule");

        let result = engine.evaluate_with_application(
            &create_tcp_packet(),
            Some(&create_tls_metadata("EXAMPLE.COM")),
        );

        assert_eq!(result.decision, FirewallDecision::Allow);
        assert_eq!(result.matched_rule_id, Some(112));
    }
    #[test]
    fn test_tls_sni_mismatch_uses_default_deny() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            113,
            "Allow Example TLS".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.application = Some(ApplicationProtocol::Tls);
        rule.tls_server_name = Some("example.com".to_string());
        rule.protocol = Some(Protocol::Tcp);

        engine.add_rule(rule).expect("valid TLS rule");

        let result = engine.evaluate_with_application(
            &create_tcp_packet(),
            Some(&create_tls_metadata("other.example.com")),
        );

        assert_eq!(result.decision, FirewallDecision::Deny);
        assert_eq!(result.matched_rule_id, None);
    }
    #[test]
    fn test_dns_application_rule_matches() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(114, "Allow DNS".to_string(), 10, FirewallAction::Allow);

        rule.application = Some(ApplicationProtocol::Dns);
        rule.protocol = Some(Protocol::Udp);
        rule.destination_port = Some(53);

        engine.add_rule(rule).expect("valid DNS rule");

        let packet = PacketMetadata::new(
            "192.168.1.10".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            Protocol::Udp,
            Some(53000),
            Some(53),
        );

        let dns_metadata = ApplicationMetadata {
            protocol: ApplicationProtocol::Dns,
            http_message_kind: None,
            http_method: None,
            tls_server_name: None,
            tls_legacy_version: None,
            tls_supported_versions: Vec::new(),
            dns_message: Some(crate::dpi::dns::DnsMessage {
                transaction_id: 100,
                kind: crate::dpi::dns::DnsMessageKind::Query,
                opcode: 0,
                response_code: 0,
                question_count: 1,
                answer_count: 0,
                authority_count: 0,
                additional_count: 0,
            }),
        };

        let result = engine.evaluate_with_application(&packet, Some(&dns_metadata));

        assert_eq!(result.decision, FirewallDecision::Allow);
        assert_eq!(result.matched_rule_id, Some(114));
    }
    #[test]
    fn test_application_rule_does_not_match_missing_or_unknown_metadata() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(115, "Allow HTTP".to_string(), 10, FirewallAction::Allow);

        rule.application = Some(ApplicationProtocol::Http);
        engine.add_rule(rule).expect("valid HTTP rule");

        let packet = create_tcp_packet();

        // Missing application metadata must not match.
        let missing_result = engine.evaluate_with_application(&packet, None);

        assert_eq!(missing_result.decision, FirewallDecision::Deny);
        assert_eq!(missing_result.matched_rule_id, None);

        // Unknown application metadata must not match.
        let unknown_metadata = ApplicationMetadata {
            protocol: ApplicationProtocol::Unknown,
            http_message_kind: None,
            http_method: None,
            tls_server_name: None,
            tls_legacy_version: None,
            tls_supported_versions: Vec::new(),
            dns_message: None,
        };

        let unknown_result = engine.evaluate_with_application(&packet, Some(&unknown_metadata));

        assert_eq!(unknown_result.decision, FirewallDecision::Deny);
        assert_eq!(unknown_result.matched_rule_id, None);
    }
    #[test]
    fn test_dns_rule_does_not_match_without_dns_message() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(116, "Allow DNS".to_string(), 10, FirewallAction::Allow);

        rule.application = Some(ApplicationProtocol::Dns);
        rule.protocol = Some(Protocol::Udp);
        rule.destination_port = Some(53);

        engine.add_rule(rule).expect("valid DNS rule");

        let packet = PacketMetadata::new(
            "192.168.1.10".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            Protocol::Udp,
            Some(53000),
            Some(53),
        );

        let incomplete_metadata = ApplicationMetadata {
            protocol: ApplicationProtocol::Dns,
            http_message_kind: None,
            http_method: None,
            tls_server_name: None,
            tls_legacy_version: None,
            tls_supported_versions: Vec::new(),
            dns_message: None,
        };

        let result = engine.evaluate_with_application(&packet, Some(&incomplete_metadata));

        assert_eq!(result.decision, FirewallDecision::Deny);
        assert_eq!(result.matched_rule_id, None);
    }
    #[test]
    fn test_invalid_application_rules_are_rejected() {
        let mut engine = PolicyEngine::new(FirewallAction::Deny);

        // Unknown application must be rejected.
        let mut rule = FirewallRule::new(
            100,
            "Unknown application".to_string(),
            10,
            FirewallAction::Allow,
        );
        rule.application = Some(ApplicationProtocol::Unknown);
        assert!(matches!(
            engine.add_rule(rule),
            Err(RuleManagementError::InvalidRule(_))
        ));

        // HTTP message kind requires HTTP application.
        let mut rule = FirewallRule::new(
            101,
            "HTTP kind without application".to_string(),
            20,
            FirewallAction::Allow,
        );
        rule.http_message_kind = Some(crate::dpi::http::HttpMessageKind::Request);
        assert!(matches!(
            engine.add_rule(rule),
            Err(RuleManagementError::InvalidRule(_))
        ));

        // TLS SNI requires TLS application.
        let mut rule = FirewallRule::new(
            102,
            "SNI without TLS".to_string(),
            30,
            FirewallAction::Allow,
        );
        rule.tls_server_name = Some("example.com".to_string());
        assert!(matches!(
            engine.add_rule(rule),
            Err(RuleManagementError::InvalidRule(_))
        ));

        // Invalid hostname characters must be rejected.
        let mut rule = FirewallRule::new(
            103,
            "Invalid TLS hostname".to_string(),
            40,
            FirewallAction::Allow,
        );
        rule.application = Some(ApplicationProtocol::Tls);
        rule.tls_server_name = Some("bad_name.example.com".to_string());
        assert!(matches!(
            engine.add_rule(rule),
            Err(RuleManagementError::InvalidRule(_))
        ));

        // HTTP requires TCP.
        let mut rule =
            FirewallRule::new(104, "HTTP over UDP".to_string(), 50, FirewallAction::Allow);
        rule.application = Some(ApplicationProtocol::Http);
        rule.protocol = Some(Protocol::Udp);
        assert!(matches!(
            engine.add_rule(rule),
            Err(RuleManagementError::InvalidRule(_))
        ));

        // DNS requires UDP.
        let mut rule =
            FirewallRule::new(105, "DNS over TCP".to_string(), 60, FirewallAction::Allow);
        rule.application = Some(ApplicationProtocol::Dns);
        rule.protocol = Some(Protocol::Tcp);
        assert!(matches!(
            engine.add_rule(rule),
            Err(RuleManagementError::InvalidRule(_))
        ));

        assert!(engine.rules().is_empty());
    }
}
