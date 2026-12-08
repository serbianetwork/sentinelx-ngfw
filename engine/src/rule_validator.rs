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
    fn options_overlap<T: PartialEq>(first: &Option<T>, second: &Option<T>) -> bool {
        match (first, second) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
    }

    fn options_equal<T: PartialEq>(first: &Option<T>, second: &Option<T>) -> bool {
        first == second
    }

    fn conditions_overlap(first: &FirewallRule, second: &FirewallRule) -> bool {
        Self::options_overlap(&first.source_ip, &second.source_ip)
            && Self::options_overlap(&first.destination_ip, &second.destination_ip)
            && Self::options_overlap(&first.protocol, &second.protocol)
            && Self::options_overlap(&first.source_port, &second.source_port)
            && Self::options_overlap(&first.destination_port, &second.destination_port)
            && Self::options_overlap(&first.icmp_type, &second.icmp_type)
            && Self::options_overlap(&first.icmp_code, &second.icmp_code)
            && Self::options_overlap(&first.application, &second.application)
            && Self::options_overlap(&first.http_message_kind, &second.http_message_kind)
            && Self::options_overlap(&first.http_method, &second.http_method)
            && match (&first.tls_server_name, &second.tls_server_name) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => true,
            }
    }

    fn conditions_equal(first: &FirewallRule, second: &FirewallRule) -> bool {
        Self::options_equal(&first.source_ip, &second.source_ip)
            && Self::options_equal(&first.destination_ip, &second.destination_ip)
            && Self::options_equal(&first.protocol, &second.protocol)
            && Self::options_equal(&first.source_port, &second.source_port)
            && Self::options_equal(&first.destination_port, &second.destination_port)
            && Self::options_equal(&first.icmp_type, &second.icmp_type)
            && Self::options_equal(&first.icmp_code, &second.icmp_code)
            && Self::options_equal(&first.application, &second.application)
            && Self::options_equal(&first.http_message_kind, &second.http_message_kind)
            && Self::options_equal(&first.http_method, &second.http_method)
            && match (&first.tls_server_name, &second.tls_server_name) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                (None, None) => true,
                _ => false,
            }
    }

    /// Detect duplicate IDs, duplicate names, and ambiguous opposing actions.
    ///
    /// Identical conditions conflict regardless of priority. Partial overlaps
    /// conflict only at equal priority, where first-match ordering is ambiguous.
    pub fn detect_conflicts(rules: &[FirewallRule]) -> Vec<RuleConflict> {
        let mut conflicts = Vec::new();

        for i in 0..rules.len() {
            for j in (i + 1)..rules.len() {
                let first = &rules[i];
                let second = &rules[j];

                if first.id == second.id {
                    conflicts.push(RuleConflict::DuplicateId { rule_id: first.id });
                }

                if first.name.trim().eq_ignore_ascii_case(second.name.trim()) {
                    conflicts.push(RuleConflict::DuplicateName {
                        rule_name: first.name.clone(),
                    });
                }

                if !first.enabled || !second.enabled || first.action == second.action {
                    continue;
                }

                let identical = Self::conditions_equal(first, second);
                let overlapping = Self::conditions_overlap(first, second);

                if overlapping && (identical || first.priority == second.priority) {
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
    fn test_different_http_methods_are_disjoint() {
        let mut get = create_rule(1, "Allow GET", FirewallAction::Allow);
        let mut post = create_rule(2, "Deny POST", FirewallAction::Deny);

        get.application = Some(crate::dpi::application::ApplicationProtocol::Http);
        get.http_message_kind = Some(crate::dpi::http::HttpMessageKind::Request);
        get.http_method = Some("GET".to_string());

        post.application = Some(crate::dpi::application::ApplicationProtocol::Http);
        post.http_message_kind = Some(crate::dpi::http::HttpMessageKind::Request);
        post.http_method = Some("POST".to_string());

        let conflicts = RuleValidator::detect_conflicts(&[get, post]);

        assert!(
            !conflicts
                .iter()
                .any(|conflict| { matches!(conflict, RuleConflict::ConflictingActions { .. }) })
        );
    }

    #[test]
    fn test_generic_http_rule_overlaps_method_specific_rule() {
        let mut generic = create_rule(1, "Allow HTTP requests", FirewallAction::Allow);
        let mut post = create_rule(2, "Deny POST", FirewallAction::Deny);

        generic.application = Some(crate::dpi::application::ApplicationProtocol::Http);
        generic.http_message_kind = Some(crate::dpi::http::HttpMessageKind::Request);

        post.application = Some(crate::dpi::application::ApplicationProtocol::Http);
        post.http_message_kind = Some(crate::dpi::http::HttpMessageKind::Request);
        post.http_method = Some("POST".to_string());

        let conflicts = RuleValidator::detect_conflicts(&[generic, post]);

        assert!(
            conflicts
                .iter()
                .any(|conflict| { matches!(conflict, RuleConflict::ConflictingActions { .. }) })
        );
    }

    #[test]
    fn test_disjoint_conditions_are_not_conflicting() {
        let mut first = create_rule(1, "Allow TCP", FirewallAction::Allow);
        let mut second = create_rule(2, "Block UDP", FirewallAction::Deny);

        first.protocol = Some(crate::packet::Protocol::Tcp);
        second.protocol = Some(crate::packet::Protocol::Udp);

        let conflicts = RuleValidator::detect_conflicts(&[first, second]);

        assert!(
            !conflicts
                .iter()
                .any(|conflict| { matches!(conflict, RuleConflict::ConflictingActions { .. }) })
        );
    }

    #[test]
    fn test_partial_overlap_at_same_priority_is_conflicting() {
        let first = create_rule(1, "Generic HTTPS", FirewallAction::Allow);
        let mut second = create_rule(2, "Specific HTTPS", FirewallAction::Deny);
        second.destination_port = Some(443);

        let conflicts = RuleValidator::detect_conflicts(&[first, second]);

        assert!(conflicts.contains(&RuleConflict::ConflictingActions {
            first_rule_id: 1,
            second_rule_id: 2,
        }));
    }

    #[test]
    fn test_partial_overlap_at_different_priorities_is_allowed() {
        let first = create_rule(1, "Generic HTTPS", FirewallAction::Allow);
        let mut second = create_rule(2, "Specific HTTPS", FirewallAction::Deny);
        second.priority = 20;
        second.destination_port = Some(443);

        let conflicts = RuleValidator::detect_conflicts(&[first, second]);

        assert!(
            !conflicts
                .iter()
                .any(|conflict| { matches!(conflict, RuleConflict::ConflictingActions { .. }) })
        );
    }

    #[test]
    fn test_different_http_message_kinds_are_not_conflicting() {
        use crate::dpi::application::ApplicationProtocol;
        use crate::dpi::http::HttpMessageKind;

        let mut first = create_rule(1, "Allow HTTP requests", FirewallAction::Allow);
        let mut second = create_rule(2, "Deny HTTP responses", FirewallAction::Deny);

        first.application = Some(ApplicationProtocol::Http);
        second.application = Some(ApplicationProtocol::Http);
        first.http_message_kind = Some(HttpMessageKind::Request);
        second.http_message_kind = Some(HttpMessageKind::Response);

        let conflicts = RuleValidator::detect_conflicts(&[first, second]);

        assert!(
            !conflicts
                .iter()
                .any(|conflict| { matches!(conflict, RuleConflict::ConflictingActions { .. }) })
        );
    }

    #[test]
    fn test_different_applications_are_not_conflicting() {
        use crate::dpi::application::ApplicationProtocol;

        let mut first = create_rule(1, "Allow HTTP", FirewallAction::Allow);
        let mut second = create_rule(2, "Deny TLS", FirewallAction::Deny);

        first.application = Some(ApplicationProtocol::Http);
        second.application = Some(ApplicationProtocol::Tls);

        let conflicts = RuleValidator::detect_conflicts(&[first, second]);

        assert!(
            !conflicts
                .iter()
                .any(|conflict| { matches!(conflict, RuleConflict::ConflictingActions { .. }) })
        );
    }

    #[test]
    fn test_different_tls_server_names_are_not_conflicting() {
        use crate::dpi::application::ApplicationProtocol;

        let mut first = create_rule(1, "Allow example", FirewallAction::Allow);
        let mut second = create_rule(2, "Deny other", FirewallAction::Deny);

        first.application = Some(ApplicationProtocol::Tls);
        second.application = Some(ApplicationProtocol::Tls);
        first.tls_server_name = Some("example.com".to_string());
        second.tls_server_name = Some("other.com".to_string());

        let conflicts = RuleValidator::detect_conflicts(&[first, second]);

        assert!(
            !conflicts
                .iter()
                .any(|conflict| { matches!(conflict, RuleConflict::ConflictingActions { .. }) })
        );
    }

    #[test]
    fn test_tls_server_names_compare_case_insensitively() {
        use crate::dpi::application::ApplicationProtocol;

        let mut first = create_rule(1, "Allow example", FirewallAction::Allow);
        let mut second = create_rule(2, "Deny example", FirewallAction::Deny);

        first.application = Some(ApplicationProtocol::Tls);
        second.application = Some(ApplicationProtocol::Tls);
        first.tls_server_name = Some("Example.COM".to_string());
        second.tls_server_name = Some("example.com".to_string());

        let conflicts = RuleValidator::detect_conflicts(&[first, second]);

        assert!(conflicts.contains(&RuleConflict::ConflictingActions {
            first_rule_id: 1,
            second_rule_id: 2,
        }));
    }
}
