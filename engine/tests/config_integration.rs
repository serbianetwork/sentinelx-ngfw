use engine::config::FirewallConfig;
use engine::dpi::application::ApplicationProtocol;
use engine::dpi::http::HttpMessageKind;
use engine::packet::{PacketMetadata, Protocol};
use engine::policy::{FirewallDecision, PolicyEngine};
use engine::rule_validator::{RuleConflict, RuleValidator};

use std::net::IpAddr;

const CONFIG_JSON: &str = include_str!("../../config/firewall.json");

fn build_test_engine() -> PolicyEngine {
    // Deserialize the real project configuration.
    let config: FirewallConfig =
        serde_json::from_str(CONFIG_JSON).expect("Configuration JSON should deserialize");

    // Validate the configuration.
    config.validate().expect("Configuration should be valid");

    // Convert configuration into policy rules.
    let (default_action, rules) = config.into_policy_rules();

    // Build the policy engine.
    let mut engine = PolicyEngine::new(default_action);

    for rule in rules {
        engine
            .add_rule(rule)
            .expect("Configuration rule should be accepted");
    }

    engine
}

fn create_packet(
    protocol: Protocol,
    source_port: Option<u16>,
    destination_port: Option<u16>,
) -> PacketMetadata {
    PacketMetadata::new(
        "192.168.1.10".parse::<IpAddr>().unwrap(),
        "192.168.1.20".parse::<IpAddr>().unwrap(),
        protocol,
        source_port,
        destination_port,
    )
}

#[test]
fn test_real_configuration_loads_and_validates() {
    let config: FirewallConfig = serde_json::from_str(CONFIG_JSON).unwrap();

    assert!(config.validate().is_ok());
    assert_eq!(config.rules.len(), 8);

    let http_rule = config.rules.iter().find(|r| r.id == 8).unwrap();
    assert_eq!(http_rule.application, Some(ApplicationProtocol::Http));
    assert_eq!(http_rule.http_message_kind, Some(HttpMessageKind::Request));

    let na_rule = config.rules.iter().find(|r| r.id == 6).unwrap();
    assert_eq!(na_rule.protocol, Some(Protocol::Icmpv6));
    assert_eq!(na_rule.icmp_type, Some(136));
    assert_eq!(na_rule.icmp_code, Some(0));
}

#[test]
fn test_ssh_traffic_is_denied() {
    let engine = build_test_engine();

    let packet = create_packet(Protocol::Tcp, Some(51514), Some(22));

    let result = engine.evaluate_with_details(&packet);

    assert_eq!(result.decision, FirewallDecision::Deny);
    assert_eq!(result.matched_rule_id, Some(3));
}

#[test]
fn test_https_traffic_is_allowed() {
    let engine = build_test_engine();

    let packet = create_packet(Protocol::Tcp, Some(51514), Some(443));

    let result = engine.evaluate_with_details(&packet);

    assert_eq!(result.decision, FirewallDecision::Allow);
    assert_eq!(result.matched_rule_id, Some(1));
}

#[test]
fn test_dns_traffic_is_allowed() {
    let engine = build_test_engine();

    let packet = create_packet(Protocol::Udp, Some(51514), Some(53));

    let result = engine.evaluate_with_details(&packet);

    assert_eq!(result.decision, FirewallDecision::Allow);
    assert_eq!(result.matched_rule_id, Some(2));
}

#[test]
fn test_unmatched_traffic_uses_default_deny() {
    let engine = build_test_engine();

    let packet = create_packet(Protocol::Tcp, Some(51514), Some(8080));

    let result = engine.evaluate_with_details(&packet);

    assert_eq!(result.decision, FirewallDecision::Deny);
    assert_eq!(result.matched_rule_id, None);
}
#[test]
fn test_invalid_ip_address_rejected() {
    let json = r#"
    {
        "default_action": "Deny",
        "rules": [{
            "id": 10,
            "name": "Invalid IP",
            "priority": 10,
            "source_ip": "999.999.999.999",
            "destination_ip": null,
            "protocol": "Tcp",
            "source_port": null,
            "destination_port": 443,
            "action": "Allow",
            "enabled": true
        }]
    }
    "#;

    assert!(serde_json::from_str::<FirewallConfig>(json).is_err());
}

#[test]
fn test_invalid_port_value_rejected() {
    let json = r#"
    {
        "default_action": "Deny",
        "rules": [{
            "id": 11,
            "name": "Invalid Port",
            "priority": 10,
            "source_ip": null,
            "destination_ip": null,
            "protocol": "Tcp",
            "source_port": null,
            "destination_port": 70000,
            "action": "Allow",
            "enabled": true
        }]
    }
    "#;

    assert!(serde_json::from_str::<FirewallConfig>(json).is_err());
}

#[test]
fn test_missing_required_field_rejected() {
    let json = r#"
    {
        "default_action": "Deny",
        "rules": [{
            "id": 12,
            "priority": 10,
            "protocol": "Tcp",
            "action": "Allow",
            "enabled": true
        }]
    }
    "#;

    assert!(serde_json::from_str::<FirewallConfig>(json).is_err());
}

#[test]
fn test_invalid_action_rejected() {
    let json = r#"
    {
        "default_action": "Deny",
        "rules": [{
            "id": 13,
            "name": "Invalid Action",
            "priority": 10,
            "source_ip": null,
            "destination_ip": null,
            "protocol": "Tcp",
            "source_port": null,
            "destination_port": 443,
            "action": "EXECUTE",
            "enabled": true
        }]
    }
    "#;

    assert!(serde_json::from_str::<FirewallConfig>(json).is_err());
}

#[test]
fn test_invalid_protocol_rejected() {
    let json = r#"
    {
        "default_action": "Deny",
        "rules": [{
            "id": 14,
            "name": "Invalid Protocol",
            "priority": 10,
            "source_ip": null,
            "destination_ip": null,
            "protocol": "SCTP",
            "source_port": null,
            "destination_port": null,
            "action": "Allow",
            "enabled": true
        }]
    }
    "#;

    assert!(serde_json::from_str::<FirewallConfig>(json).is_err());
}

#[test]
fn test_empty_rules_use_default_deny() {
    let json = r#"
    {
        "default_action": "Deny",
        "rules": []
    }
    "#;

    let config: FirewallConfig = serde_json::from_str(json).unwrap();

    assert!(config.validate().is_ok());
    assert!(config.rules.is_empty());

    let (default_action, rules) = config.into_policy_rules();

    assert_eq!(default_action, engine::rules::FirewallAction::Deny);
    assert!(rules.is_empty());
}

#[test]
fn test_real_configuration_has_no_rule_conflicts() {
    let config: FirewallConfig = serde_json::from_str(CONFIG_JSON).unwrap();

    config.validate().unwrap();

    let (_, rules) = config.into_policy_rules();

    let conflicts = RuleValidator::detect_conflicts(&rules);

    assert!(conflicts.is_empty());
}

#[test]
fn test_duplicate_rule_ids_detected_by_validator() {
    use engine::rules::{FirewallAction, FirewallRule};

    let first = FirewallRule::new(100, "Allow HTTPS".to_string(), 10, FirewallAction::Allow);

    let second = FirewallRule::new(100, "Block SSH".to_string(), 20, FirewallAction::Deny);

    let conflicts = RuleValidator::detect_conflicts(&[first, second]);

    assert!(conflicts.contains(&RuleConflict::DuplicateId { rule_id: 100 }));
}

#[test]
fn test_duplicate_rule_names_detected_by_validator() {
    use engine::rules::{FirewallAction, FirewallRule};

    let first = FirewallRule::new(101, "Allow HTTPS".to_string(), 10, FirewallAction::Allow);

    let second = FirewallRule::new(102, "allow https".to_string(), 20, FirewallAction::Deny);

    let conflicts = RuleValidator::detect_conflicts(&[first, second]);

    assert!(conflicts.contains(&RuleConflict::DuplicateName {
        rule_name: "Allow HTTPS".to_string()
    }));
}

#[test]
fn test_conflicting_actions_detected_by_validator() {
    use engine::rules::{FirewallAction, FirewallRule};

    let first = FirewallRule::new(103, "Rule One".to_string(), 10, FirewallAction::Allow);

    let second = FirewallRule::new(104, "Rule Two".to_string(), 20, FirewallAction::Deny);

    let conflicts = RuleValidator::detect_conflicts(&[first, second]);

    assert!(conflicts.contains(&RuleConflict::ConflictingActions {
        first_rule_id: 103,
        second_rule_id: 104,
    }));
}
