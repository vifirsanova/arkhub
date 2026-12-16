use serde::{Deserialize, Serialize};

use crate::DlpError;

/// A destination channel for a proposed file transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Channel {
    Telegram,
    Max,
    Email,
    Internal,
}

/// Caller-supplied metadata for a proposed file transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    #[serde(with = "crate::hex::hash_hex")]
    pub file_hash: [u8; 32],
    pub file_name: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub tags: Vec<String>,
    pub channel: Channel,
}

/// The result of evaluating an intent against a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Block { reason: String },
    AllowWithTtlLink { ttl_seconds: u64 },
}

/// An ordered DLP rule set loaded from JSON.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    rules: Vec<Rule>,
    #[serde(default)]
    default: DefaultAction,
}

impl Policy {
    /// Parses and validates a policy. If `default` is omitted, it is `block`.
    pub fn from_json(json: &[u8]) -> Result<Self, DlpError> {
        let policy: Self = serde_json::from_slice(json)
            .map_err(|error| DlpError::PolicyParseFailed(error.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }

    fn validate(&self) -> Result<(), DlpError> {
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.action == Action::TtlLink && rule.ttl_seconds.is_none() {
                return Err(DlpError::PolicyParseFailed(format!(
                    "rule {index}: ttl_link requires ttl_seconds"
                )));
            }
            if rule.action != Action::TtlLink && rule.ttl_seconds.is_some() {
                return Err(DlpError::PolicyParseFailed(format!(
                    "rule {index}: ttl_seconds is only valid with ttl_link"
                )));
            }
            if let (Some(minimum), Some(maximum)) =
                (rule.matcher.min_size_bytes, rule.matcher.max_size_bytes)
                && minimum > maximum
            {
                return Err(DlpError::PolicyParseFailed(format!(
                    "rule {index}: min_size_bytes exceeds max_size_bytes"
                )));
            }
        }
        Ok(())
    }
}

/// Stateless policy evaluator. Rules are checked in order; first match wins.
pub struct Interceptor;

impl Interceptor {
    pub fn check(intent: &Intent, policy: &Policy) -> Decision {
        for (index, rule) in policy.rules.iter().enumerate() {
            if rule.channel == intent.channel && rule.matcher.matches(intent) {
                return match rule.action {
                    Action::Allow => Decision::Allow,
                    Action::Block => Decision::Block {
                        reason: rule
                            .reason
                            .clone()
                            .unwrap_or_else(|| format!("blocked by policy rule {index}")),
                    },
                    Action::TtlLink => Decision::AllowWithTtlLink {
                        // Policy validation guarantees this field for ttl_link.
                        ttl_seconds: rule.ttl_seconds.unwrap_or(0),
                    },
                };
            }
        }

        match policy.default {
            DefaultAction::Allow => Decision::Allow,
            DefaultAction::Block => Decision::Block {
                reason: "blocked by policy default".to_owned(),
            },
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    #[serde(rename = "match")]
    matcher: RuleMatch,
    channel: Channel,
    action: Action,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleMatch {
    #[serde(default)]
    tags_any: Option<Vec<String>>,
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    mime_type_prefix: Option<String>,
    #[serde(default)]
    min_size_bytes: Option<u64>,
    #[serde(default)]
    max_size_bytes: Option<u64>,
}

impl RuleMatch {
    fn matches(&self, intent: &Intent) -> bool {
        let tags_match = self.tags_any.as_ref().is_none_or(|tags| {
            tags.iter()
                .any(|tag| intent.tags.iter().any(|candidate| candidate == tag))
        });
        let exact_mime_matches = self
            .mime_type
            .as_ref()
            .is_none_or(|mime| mime == &intent.mime_type);
        let prefix_matches = self
            .mime_type_prefix
            .as_ref()
            .is_none_or(|prefix| intent.mime_type.starts_with(prefix));
        let minimum_matches = self
            .min_size_bytes
            .is_none_or(|minimum| intent.size_bytes >= minimum);
        let maximum_matches = self
            .max_size_bytes
            .is_none_or(|maximum| intent.size_bytes <= maximum);

        tags_match && exact_mime_matches && prefix_matches && minimum_matches && maximum_matches
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Allow,
    Block,
    TtlLink,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DefaultAction {
    Allow,
    #[default]
    Block,
}
