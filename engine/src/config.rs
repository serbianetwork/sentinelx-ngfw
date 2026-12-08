use crate::dpi::application::ApplicationProtocol;
use crate::dpi::http::HttpMessageKind;
use crate::packet::Protocol;
use crate::rules::{FirewallAction, FirewallRule};
use serde::Deserialize;
use std::collections::HashSet;
use std::net::IpAddr;

/// Root firewall configuration.
#[derive(Debug, Deserialize)]
pub struct FirewallConfig {
    pub default_action: FirewallAction,
    pub rules: Vec<FirewallConfigRule>,
}

/// Individual firewall rule from JSON.
#[derive(Debug, Deserialize)]
pub struct FirewallConfigRule {
    pub id: u32,
    pub name: String,
    pub priority: u32,
    pub application: Option<ApplicationProtocol>,
    pub http_message_kind: Option<HttpMessageKind>,
    pub http_method: Option<String>,
    pub tls_server_name: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub destination_ip: Option<IpAddr>,
    pub protocol: Option<Protocol>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub action: FirewallAction,
    pub enabled: bool,
}

impl FirewallConfig {
    /// Validate the firewall configuration.
    pub fn validate(&self) -> Result<(), String> {
        let mut rule_ids = HashSet::new();

        for rule in &self.rules {
            // Rule ID must be unique.
            if !rule_ids.insert(rule.id) {
                return Err(format!("Duplicate rule ID: {}", rule.id));
            }

            // Rule name cannot be empty.
            if rule.name.trim().is_empty() {
                return Err(format!("Rule {} has an empty name", rule.id));
            }

            // Priority zero is reserved.
            if rule.priority == 0 {
                return Err(format!("Rule {} has invalid priority 0", rule.id));
            }

            // Port matching requires TCP or UDP.
            let has_ports = rule.source_port.is_some() || rule.destination_port.is_some();

            if has_ports {
                match rule.protocol {
                    Some(Protocol::Tcp) | Some(Protocol::Udp) => {}
                    _ => {
                        return Err(format!(
                            "Rule {} uses ports without TCP or UDP protocol",
                            rule.id
                        ));
                    }
                }
            }
            // ICMP type/code matching requires ICMP or ICMPv6.
            let has_icmp_fields = rule.icmp_type.is_some() || rule.icmp_code.is_some();

            if has_icmp_fields {
                match rule.protocol {
                    Some(Protocol::Icmp) | Some(Protocol::Icmpv6) => {}
                    _ => {
                        return Err(format!(
                            "Rule {} uses ICMP type/code without ICMP or ICMPv6 protocol",
                            rule.id
                        ));
                    }
                }
            }
            // Application-specific matching must use a supported application.
            if rule.application == Some(ApplicationProtocol::Unknown) {
                return Err(format!(
                    "Rule {} cannot match the Unknown application",
                    rule.id
                ));
            }

            // HTTP message-kind matching requires HTTP.
            if rule.http_message_kind.is_some()
                && rule.application != Some(ApplicationProtocol::Http)
            {
                return Err(format!(
                    "Rule {} uses HTTP message matching without HTTP application",
                    rule.id
                ));
            }

            // HTTP method matching requires an HTTP request rule and a valid token.
            if let Some(method) = &rule.http_method {
                let valid_token = !method.is_empty()
                    && method
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c));

                if rule.application != Some(ApplicationProtocol::Http)
                    || rule.http_message_kind != Some(HttpMessageKind::Request)
                    || !valid_token
                {
                    return Err(format!(
                        "Rule {} has invalid HTTP method matching conditions",
                        rule.id
                    ));
                }
            }

            // TLS SNI matching requires TLS.
            if let Some(server_name) = &rule.tls_server_name {
                if rule.application != Some(ApplicationProtocol::Tls) {
                    return Err(format!(
                        "Rule {} uses TLS SNI matching without TLS application",
                        rule.id
                    ));
                }

                if server_name.trim().is_empty()
                    || !server_name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                {
                    return Err(format!("Rule {} has an invalid TLS server name", rule.id));
                }
            }

            // Validate transport compatibility when a protocol is specified.
            match rule.application {
                Some(ApplicationProtocol::Http | ApplicationProtocol::Tls)
                    if rule.protocol.is_some() && rule.protocol != Some(Protocol::Tcp) =>
                {
                    return Err(format!(
                        "Rule {} requires TCP for HTTP/TLS application matching",
                        rule.id
                    ));
                }
                Some(ApplicationProtocol::Dns)
                    if rule.protocol.is_some() && rule.protocol != Some(Protocol::Udp) =>
                {
                    return Err(format!(
                        "Rule {} requires UDP for DNS application matching",
                        rule.id
                    ));
                }
                _ => {}
            }
        }

        Ok(())
    }

    /// Convert configuration rules into engine rules.
    pub fn into_policy_rules(self) -> (FirewallAction, Vec<FirewallRule>) {
        let rules = self
            .rules
            .into_iter()
            .map(|config_rule| FirewallRule {
                id: config_rule.id,
                name: config_rule.name,
                priority: config_rule.priority,
                source_ip: config_rule.source_ip,
                destination_ip: config_rule.destination_ip,
                protocol: config_rule.protocol,
                source_port: config_rule.source_port,
                destination_port: config_rule.destination_port,
                icmp_type: config_rule.icmp_type,
                icmp_code: config_rule.icmp_code,
                application: config_rule.application,
                http_message_kind: config_rule.http_message_kind,
                http_method: config_rule.http_method,
                tls_server_name: config_rule.tls_server_name,
                action: config_rule.action,
                enabled: config_rule.enabled,
            })
            .collect();

        (self.default_action, rules)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_config() -> FirewallConfig {
        FirewallConfig {
            default_action: FirewallAction::Deny,
            rules: vec![FirewallConfigRule {
                id: 1,
                name: "Allow HTTPS".to_string(),
                priority: 10,
                application: None,
                http_message_kind: None,
                http_method: None,
                tls_server_name: None,
                source_ip: None,
                destination_ip: None,
                protocol: Some(Protocol::Tcp),
                source_port: None,
                destination_port: Some(443),
                icmp_type: None,
                icmp_code: None,
                action: FirewallAction::Allow,
                enabled: true,
            }],
        }
    }

    #[test]
    fn test_valid_configuration() {
        let config = valid_config();

        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_duplicate_rule_ids_rejected() {
        let mut config = valid_config();

        let mut second_rule = FirewallConfigRule {
            id: 1,
            name: "Block SSH".to_string(),
            priority: 20,
            application: None,
            http_message_kind: None,
            http_method: None,
            tls_server_name: None,
            source_ip: None,
            destination_ip: None,
            protocol: Some(Protocol::Tcp),
            source_port: None,
            destination_port: Some(22),
            icmp_type: None,
            icmp_code: None,
            action: FirewallAction::Deny,
            enabled: true,
        };

        second_rule.id = config.rules[0].id;
        config.rules.push(second_rule);

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_empty_rule_name_rejected() {
        let mut config = valid_config();

        config.rules[0].name = "   ".to_string();

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_zero_priority_rejected() {
        let mut config = valid_config();

        config.rules[0].priority = 0;

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_port_without_tcp_or_udp_rejected() {
        let mut config = valid_config();

        config.rules[0].protocol = Some(Protocol::Icmp);

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_rule_without_ports_can_omit_protocol() {
        let mut config = valid_config();

        config.rules[0].protocol = None;
        config.rules[0].destination_port = None;

        assert!(config.validate().is_ok());
    }
    #[test]
    fn test_icmp_fields_preserved_during_policy_conversion() {
        let mut config = valid_config();

        config.rules[0].protocol = Some(Protocol::Icmp);
        config.rules[0].destination_port = None;
        config.rules[0].icmp_type = Some(8);
        config.rules[0].icmp_code = Some(0);

        assert!(config.validate().is_ok());

        let (_, rules) = config.into_policy_rules();

        assert_eq!(rules[0].icmp_type, Some(8));
        assert_eq!(rules[0].icmp_code, Some(0));
        assert_eq!(rules[0].protocol, Some(Protocol::Icmp));
    }
    #[test]
    fn test_valid_http_application_rule() {
        let mut config = valid_config();

        config.rules[0].application = Some(ApplicationProtocol::Http);
        config.rules[0].http_message_kind = Some(HttpMessageKind::Request);
        config.rules[0].protocol = Some(Protocol::Tcp);

        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_http_message_kind_without_http_rejected() {
        let mut config = valid_config();

        config.rules[0].http_message_kind = Some(HttpMessageKind::Request);

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_valid_http_method_rule() {
        let mut config = valid_config();
        config.rules[0].application = Some(ApplicationProtocol::Http);
        config.rules[0].http_message_kind = Some(HttpMessageKind::Request);
        config.rules[0].http_method = Some("POST".to_string());

        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_http_method_without_http_application_rejected() {
        let mut config = valid_config();
        config.rules[0].http_message_kind = Some(HttpMessageKind::Request);
        config.rules[0].http_method = Some("POST".to_string());

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_http_method_without_request_kind_rejected() {
        let mut config = valid_config();
        config.rules[0].application = Some(ApplicationProtocol::Http);
        config.rules[0].http_method = Some("POST".to_string());

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_invalid_http_method_token_rejected() {
        let mut config = valid_config();
        config.rules[0].application = Some(ApplicationProtocol::Http);
        config.rules[0].http_message_kind = Some(HttpMessageKind::Request);
        config.rules[0].http_method = Some("GE T".to_string());

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_http_method_preserved_during_policy_conversion() {
        let mut config = valid_config();
        config.rules[0].application = Some(ApplicationProtocol::Http);
        config.rules[0].http_message_kind = Some(HttpMessageKind::Request);
        config.rules[0].http_method = Some("POST".to_string());

        let (_, rules) = config.into_policy_rules();

        assert_eq!(rules[0].http_method.as_deref(), Some("POST"));
    }

    #[test]
    fn test_unknown_application_rejected() {
        let mut config = valid_config();

        config.rules[0].application = Some(ApplicationProtocol::Unknown);

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_valid_tls_sni_rule() {
        let mut config = valid_config();

        config.rules[0].application = Some(ApplicationProtocol::Tls);
        config.rules[0].tls_server_name = Some("example.com".to_string());

        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_tls_sni_without_tls_rejected() {
        let mut config = valid_config();

        config.rules[0].tls_server_name = Some("example.com".to_string());

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_invalid_tls_server_name_rejected() {
        let mut config = valid_config();

        config.rules[0].application = Some(ApplicationProtocol::Tls);
        config.rules[0].tls_server_name = Some("invalid hostname!".to_string());

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_valid_dns_application_rule() {
        let mut config = valid_config();

        config.rules[0].application = Some(ApplicationProtocol::Dns);
        config.rules[0].protocol = Some(Protocol::Udp);

        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_dns_over_tcp_rejected() {
        let mut config = valid_config();

        config.rules[0].application = Some(ApplicationProtocol::Dns);
        config.rules[0].protocol = Some(Protocol::Tcp);

        assert!(config.validate().is_err());
    }
}
