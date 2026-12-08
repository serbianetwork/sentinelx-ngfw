use std::net::IpAddr;

use crate::dpi::application::ApplicationProtocol;
use crate::dpi::http::HttpMessageKind;
use crate::packet::Protocol;

/// Firewall actions.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub enum FirewallAction {
    Allow,
    Deny,
    Reject,
}

/// Firewall rule definition.
#[derive(Debug, Clone)]
pub struct FirewallRule {
    pub id: u32,
    pub name: String,
    pub priority: u32,
    pub source_ip: Option<IpAddr>,
    pub destination_ip: Option<IpAddr>,
    pub protocol: Option<Protocol>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub application: Option<ApplicationProtocol>,
    pub http_message_kind: Option<HttpMessageKind>,
    pub http_method: Option<String>,
    pub tls_server_name: Option<String>,
    pub action: FirewallAction,
    pub enabled: bool,
}

impl FirewallRule {
    pub fn new(id: u32, name: String, priority: u32, action: FirewallAction) -> Self {
        Self {
            id,
            name,
            priority,
            source_ip: None,
            destination_ip: None,
            protocol: None,
            source_port: None,
            destination_port: None,
            icmp_type: None,
            icmp_code: None,
            application: None,
            http_message_kind: None,
            http_method: None,
            tls_server_name: None,
            action,
            enabled: true,
        }
    }
}
