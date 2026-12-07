use crate::rules::FirewallRule;

/// Types of firewall rule conflicts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleConflict {
    DuplicateId {
        rule_id: u32,
    },
    DuplicateName {
        rule_name: String,
    },
    ConflictingActions {
        first_rule_id: u32,
        second_rule_id: u32,
    },
}

/// Validate firewall rules and detect conflicts.
pub struct RuleValidator;

impl RuleValidator {
    /// Detect duplicate IDs, duplicate names, and conflicting actions.
    pub fn detect_conflicts(rules: &[FirewallRule]) -> Vec<RuleConflict> {
        let mut conflicts = Vec::new();

        for i in 0..rules.len() {
            for j in (i + 1)..rules.len() {
                let first = &rules[i];
                let second = &rules[j];

                // IDs must be unique, including disabled rules.
                if first.id == second.id {
                    conflicts.push(RuleConflict::DuplicateId { rule_id: first.id });
                }

                // Names must be unique, case-insensitively.
                if first.name.trim().eq_ignore_ascii_case(second.name.trim()) {
                    conflicts.push(RuleConflict::DuplicateName {
                        rule_name: first.name.clone(),
                    });
                }

                // Disabled rules cannot affect packet decisions.
                if !first.enabled || !second.enabled {
                    continue;
                }

                let same_conditions = first.source_ip == second.source_ip
                    && first.destination_ip == second.destination_ip
                    && first.protocol == second.protocol
                    && first.source_port == second.source_port
                    && first.destination_port == second.destination_port
                    && first.icmp_type == second.icmp_type
                    && first.icmp_code == second.icmp_code;
                if same_conditions && first.action != second.action {
                    conflicts.push(RuleConflict::ConflictingActions {
                        first_rule_id: first.id,
                        second_rule_id: second.id,
                    });
                }
            }
        }

        conflicts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::FirewallAction;

    fn create_rule(id: u32, name: &str, action: FirewallAction) -> FirewallRule {
        FirewallRule::new(id, name.to_string(), 10, action)
    }

    #[test]
    fn test_duplicate_rule_ids_detected() {
        let rules = vec![
            create_rule(1, "Allow HTTPS", FirewallAction::Allow),
            create_rule(1, "Block SSH", FirewallAction::Deny),
        ];

        let conflicts = RuleValidator::detect_conflicts(&rules);

        assert!(conflicts.contains(&RuleConflict::DuplicateId { rule_id: 1 }));
    }

    #[test]
    fn test_duplicate_rule_names_detected_case_insensitive() {
        let rules = vec![
            create_rule(1, "Allow HTTPS", FirewallAction::Allow),
            create_rule(2, "allow https", FirewallAction::Allow),
        ];

        let conflicts = RuleValidator::detect_conflicts(&rules);

        assert!(
            conflicts
                .iter()
                .any(|conflict| { matches!(conflict, RuleConflict::DuplicateName { .. }) })
        );
    }

    #[test]
    fn test_conflicting_actions_detected() {
        let rules = vec![
            create_rule(1, "Allow HTTPS", FirewallAction::Allow),
            create_rule(2, "Block HTTPS", FirewallAction::Deny),
        ];

        let conflicts = RuleValidator::detect_conflicts(&rules);

        assert!(conflicts.contains(&RuleConflict::ConflictingActions {
            first_rule_id: 1,
            second_rule_id: 2,
        }));
    }

    #[test]
    fn test_same_action_does_not_create_action_conflict() {
        let rules = vec![
            create_rule(1, "Allow HTTPS A", FirewallAction::Allow),
            create_rule(2, "Allow HTTPS B", FirewallAction::Allow),
        ];

        let conflicts = RuleValidator::detect_conflicts(&rules);

        assert!(
            !conflicts
                .iter()
                .any(|conflict| { matches!(conflict, RuleConflict::ConflictingActions { .. }) })
        );
    }

    #[test]
    fn test_disabled_rules_ignore_action_conflicts() {
        let mut first = create_rule(1, "Allow HTTPS", FirewallAction::Allow);
        let mut second = create_rule(2, "Block HTTPS", FirewallAction::Deny);

        first.enabled = false;
        second.enabled = true;

        let conflicts = RuleValidator::detect_conflicts(&[first, second]);

        assert!(
            !conflicts
                .iter()
                .any(|conflict| { matches!(conflict, RuleConflict::ConflictingActions { .. }) })
        );
    }

    #[test]
    fn test_duplicate_ids_detected_when_one_rule_is_disabled() {
        let mut first = create_rule(1, "Allow HTTPS", FirewallAction::Allow);
        let second = create_rule(1, "Block SSH", FirewallAction::Deny);

        first.enabled = false;

        let conflicts = RuleValidator::detect_conflicts(&[first, second]);

        assert!(conflicts.contains(&RuleConflict::DuplicateId { rule_id: 1 }));
    }

    #[test]
    fn test_duplicate_names_detected_when_one_rule_is_disabled() {
        let mut first = create_rule(1, "Allow HTTPS", FirewallAction::Allow);
        let second = create_rule(2, "allow https", FirewallAction::Deny);

        first.enabled = false;

        let conflicts = RuleValidator::detect_conflicts(&[first, second]);

        assert!(
            conflicts
                .iter()
                .any(|conflict| { matches!(conflict, RuleConflict::DuplicateName { .. }) })
        );
    }

    #[test]
    fn test_different_conditions_are_not_conflicting() {
        let first = create_rule(1, "Allow HTTPS", FirewallAction::Allow);

        let mut second = create_rule(2, "Block SSH", FirewallAction::Deny);

        second.destination_port = Some(22);

        let conflicts = RuleValidator::detect_conflicts(&[first, second]);

        assert!(
            !conflicts
                .iter()
                .any(|conflict| { matches!(conflict, RuleConflict::ConflictingActions { .. }) })
        );
    }
}
