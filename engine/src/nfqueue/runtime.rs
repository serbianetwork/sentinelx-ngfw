//! SentinelX NFQUEUE runtime.

use crate::nfqueue::adapter::NfQueue;
use crate::nfqueue::sender::RawIpv4Sender;
use crate::policy::PolicyEngine;
use std::sync::atomic::{AtomicBool, Ordering};

/// Initialize NFQUEUE and run the packet-processing loop.
pub fn run(policy: &PolicyEngine, queue_number: u16, shutdown: &AtomicBool) -> Result<(), String> {
    if queue_number != 100 {
        return Err(format!(
            "Unsupported NFQUEUE number: {}. Expected queue 100.",
            queue_number
        ));
    }
    println!("SentinelX: Initializing NFQUEUE runtime.");
    println!("SentinelX: Queue number: {}", queue_number);

    let sender = RawIpv4Sender::new_on_interface("enp0s9").map_err(|error| {
        format!(
            "Failed to initialize TCP reject sender on enp0s9: {:?}",
            error
        )
    })?;

    let queue = NfQueue::new_with_sender(policy, queue_number, sender)?;
    println!("SentinelX: NFQUEUE initialized successfully.");
    println!("SentinelX: Packet-processing loop started.");

    let loop_result = queue.run_loop(shutdown);
    let stats = queue.stats();

    println!("SentinelX: IPv6 fragment reassembly statistics:");
    println!(
        "  Fragments received: {}",
        stats.ipv6_fragments_received.load(Ordering::Relaxed)
    );
    println!(
        "  Datagrams completed: {}",
        stats.ipv6_datagrams_completed.load(Ordering::Relaxed)
    );
    println!(
        "  Datagrams rejected: {}",
        stats.ipv6_datagrams_rejected.load(Ordering::Relaxed)
    );
    match queue.ipv6_pending_datagrams() {
        Ok(count) => println!("  Pending datagrams: {count}"),
        Err(error) => println!("  Pending datagrams: unavailable ({error})"),
    }

    let rejection_names = [
        "InvalidPacket",
        "InvalidHeaderChecksum",
        "InvalidOptions",
        "InvalidFragment",
        "FragmentedNeighborDiscovery",
        "InconsistentHeader",
        "InconsistentEcn",
        "ConflictingFinalLength",
        "Overlap",
        "TooManyFragments",
        "ResourceLimit",
        "Timeout",
    ];
    println!("  Rejection reasons:");
    for (name, count) in rejection_names
        .iter()
        .zip(stats.ipv6_rejection_reasons.iter())
    {
        println!("    {name}: {}", count.load(Ordering::Relaxed));
    }

    println!(
        "  DNS messages detected: {}",
        stats.dns_detected.load(Ordering::Relaxed)
    );
    println!(
        "  DNS queries: {}",
        stats.dns_queries.load(Ordering::Relaxed)
    );
    println!(
        "  DNS responses: {}",
        stats.dns_responses.load(Ordering::Relaxed)
    );
    println!("SentinelX: Packet statistics:");
    println!("  Accepted: {}", stats.accepted.load(Ordering::Relaxed));
    println!("  Dropped: {}", stats.dropped.load(Ordering::Relaxed));
    println!(
        "  Verdict errors: {}",
        stats.verdict_errors.load(Ordering::Relaxed)
    );
    println!(
        "  Reject decisions: {}",
        stats.reject_decisions.load(Ordering::Relaxed)
    );
    println!(
        "  TCP resets sent: {}",
        stats.rejected.load(Ordering::Relaxed)
    );
    println!(
        "  TCP reject errors: {}",
        stats.reject_errors.load(Ordering::Relaxed)
    );
    println!("  Malformed: {}", stats.malformed.load(Ordering::Relaxed));
    println!(
        "  Unsupported: {}",
        stats.unsupported.load(Ordering::Relaxed)
    );
    println!(
        "  Callback panics: {}",
        stats.callback_panics.load(Ordering::Relaxed)
    );

    println!("SentinelX: NFQUEUE runtime stopped.");

    loop_result
}
/// Load, validate, and build the firewall policy from JSON configuration.
pub fn load_policy(config_path: &str) -> Result<PolicyEngine, String> {
    use std::fs;

    use crate::config::FirewallConfig;
    use crate::rule_validator::RuleValidator;

    let config_data = fs::read_to_string(config_path)
        .map_err(|error| format!("Failed to read firewall configuration: {}", error))?;

    let firewall_config: FirewallConfig = serde_json::from_str(&config_data)
        .map_err(|error| format!("Failed to parse firewall configuration: {}", error))?;

    firewall_config
        .validate()
        .map_err(|error| format!("Invalid firewall configuration: {}", error))?;

    let (default_action, rules) = firewall_config.into_policy_rules();

    let conflicts = RuleValidator::detect_conflicts(&rules);

    if !conflicts.is_empty() {
        return Err(format!("Firewall rule conflicts detected: {:?}", conflicts));
    }

    let mut policy = PolicyEngine::new(default_action);

    for rule in rules {
        policy
            .add_rule(rule)
            .map_err(|error| format!("Failed to load firewall rule: {:?}", error))?;
    }

    Ok(policy)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dpi::application::ApplicationProtocol;
    use crate::dpi::http::HttpMessageKind;

    #[test]
    fn test_load_policy_from_firewall_config() {
        let config_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../config/firewall.json");

        let policy = load_policy(config_path).expect("Firewall policy should load successfully");

        assert_eq!(policy.rules().len(), 8);
        assert_eq!(policy.rules()[0].id, 8);
        assert_eq!(
            policy.rules()[0].application,
            Some(ApplicationProtocol::Http)
        );
        assert_eq!(
            policy.rules()[0].http_message_kind,
            Some(HttpMessageKind::Request)
        );
        assert_eq!(policy.rules()[1].id, 1);
        assert_eq!(policy.rules()[2].id, 2);
        assert_eq!(policy.rules()[3].id, 3);
        assert_eq!(policy.rules()[4].id, 4);
        assert_eq!(policy.rules()[5].id, 5);
        assert_eq!(policy.rules()[6].id, 7);
        assert_eq!(policy.rules()[6].icmp_type, Some(135));
        assert_eq!(policy.rules()[7].id, 6);
    }
    #[test]
    fn test_load_policy_rejects_missing_config() {
        let result = load_policy("/tmp/sentinelx-missing-config.json");

        match result {
            Err(error) => {
                assert!(error.contains("Failed to read firewall configuration"));
            }
            Ok(_) => panic!("Missing configuration should be rejected"),
        }
    }
    #[test]
    fn test_run_rejects_unsupported_queue_number() {
        let policy = PolicyEngine::new(crate::rules::FirewallAction::Deny);
        let shutdown = AtomicBool::new(false);

        let result = run(&policy, 101, &shutdown);

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Unsupported NFQUEUE number"));
    }
}
