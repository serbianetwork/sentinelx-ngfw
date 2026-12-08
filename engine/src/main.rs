use std::error::Error;
use std::fs;
use std::net::IpAddr;

use engine::config::FirewallConfig;
use engine::logger::FirewallLogger;
use engine::packet::{PacketMetadata, Protocol};
use engine::policy::PolicyEngine;
use engine::rule_validator::{RuleConflict, RuleValidator};
use std::env;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use engine::nfqueue::runtime;
fn main() -> Result<(), Box<dyn Error>> {
    println!("SentinelX NGFW - Firewall Engine");
    let args: Vec<String> = env::args().collect();

    if args.get(1).map(String::as_str) == Some("--runtime") {
        let config_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../config/firewall.json");

        let policy = runtime::load_policy(config_path).map_err(std::io::Error::other)?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let signal_shutdown = Arc::clone(&shutdown);

        ctrlc::set_handler(move || {
            signal_shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
        })?;

        println!("SentinelX: Starting runtime mode.");

        runtime::run(&policy, 100, &shutdown).map_err(std::io::Error::other)?;

        return Ok(());
    }

    // Load firewall configuration.
    let config_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../config/firewall.json");

    let config_data = fs::read_to_string(config_path)?;

    let firewall_config: FirewallConfig = serde_json::from_str(&config_data)?;

    // Validate configuration.
    firewall_config
        .validate()
        .map_err(|error| format!("Invalid firewall configuration: {}", error))?;

    println!("Firewall configuration validated successfully.");

    // Convert configuration into firewall rules.
    let (default_action, rules) = firewall_config.into_policy_rules();

    // Detect firewall rule conflicts.
    let conflicts = RuleValidator::detect_conflicts(&rules);

    if !conflicts.is_empty() {
        eprintln!("ERROR: Firewall rule conflicts detected.");

        for conflict in &conflicts {
            match conflict {
                RuleConflict::DuplicateId { rule_id } => {
                    eprintln!("Duplicate rule ID: {}", rule_id);
                }

                RuleConflict::DuplicateName { rule_name } => {
                    eprintln!("Duplicate rule name: {}", rule_name);
                }

                RuleConflict::ConflictingActions {
                    first_rule_id,
                    second_rule_id,
                } => {
                    eprintln!(
                        "Conflicting actions between rules {} and {}",
                        first_rule_id, second_rule_id
                    );
                }
            }
        }

        return Err("Firewall startup aborted due to rule conflicts.".into());
    }

    println!("Firewall rule conflict validation passed.");

    // Initialize policy engine.
    let mut engine = PolicyEngine::new(default_action);

    for rule in rules {
        println!("Loaded rule: {} (ID: {})", rule.name, rule.id);
        engine
            .add_rule(rule)
            .map_err(|error| format!("Failed to load firewall rule: {:?}", error))?;
    }

    // Create sample packet metadata.
    let packet = PacketMetadata::new(
        "192.168.1.10".parse::<IpAddr>()?,
        "192.168.1.20".parse::<IpAddr>()?,
        Protocol::Tcp,
        Some(51514),
        Some(22),
    );

    // Evaluate packet against loaded firewall rules.
    let evaluation = engine.evaluate_with_details(&packet);

    println!("Firewall decision: {:?}", evaluation.decision);

    // Log the firewall decision.
    FirewallLogger::log_event(&packet, &evaluation)?;

    Ok(())
}
