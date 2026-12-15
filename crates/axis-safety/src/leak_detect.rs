// Copyright 2026 Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Credential leak detection using Aho-Corasick fast prefix matching + regex.
//!
//! Scans request and response bodies for known credential patterns.
//! Two-phase: fast prefix scan with Aho-Corasick, then regex confirmation.

use crate::patterns::{CredentialPattern, default_patterns};
use aho_corasick::AhoCorasick;
use std::sync::OnceLock;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LeakDetectError {
    #[error("failed to build pattern matcher: {0}")]
    BuildError(String),
}

/// Action to take when a credential leak is detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeakAction {
    Block,
    Redact,
    Warn,
}

/// A detected credential leak.
#[derive(Debug, Clone)]
pub struct LeakFinding {
    pub pattern_name: &'static str,
    pub description: &'static str,
    pub byte_offset: usize,
    pub matched_text: String,
}

/// Fast credential leak detector.
///
/// Uses Aho-Corasick for fast prefix scanning, then confirms with full regex.
pub struct LeakDetector {
    /// Fast prefix scanner — matches short prefixes of known credential
    /// formats. Built on the first scan, so a sandbox that sends no data
    /// never pays for it.
    prefix_scanner: OnceLock<AhoCorasick>,
    /// Full regex patterns for confirmation, compiled when the prefix scanner
    /// first finds a candidate.
    patterns: OnceLock<Vec<CredentialPattern>>,
}

/// Short prefixes of each pattern, for fast Aho-Corasick scanning.
const CREDENTIAL_PREFIXES: &[&str] = &[
    "sk-",         // openai
    "sk-ant-",     // anthropic
    "AKIA",        // aws access key
    "aws_secret",  // aws secret
    "ghp_",        // github pat
    "github_pat_", // github fine-grained
    "xox",         // slack
    "sk_live_",    // stripe live
    "sk_test_",    // stripe test
    "-----BEGIN",  // pem
    "bearer ",     // bearer token (lowercase)
    "Bearer ",     // bearer token (capitalized)
    "x-api-key",   // generic api key header
    "api_key",     // generic api key
    "api-key",     // generic api key variant
];

fn build_prefix_scanner() -> Result<AhoCorasick, LeakDetectError> {
    AhoCorasick::builder()
        .ascii_case_insensitive(false)
        .build(CREDENTIAL_PREFIXES)
        .map_err(|e| LeakDetectError::BuildError(e.to_string()))
}

impl LeakDetector {
    pub fn new() -> Result<Self, LeakDetectError> {
        Ok(Self {
            prefix_scanner: OnceLock::new(),
            patterns: OnceLock::new(),
        })
    }

    /// Scan a byte buffer for credential leaks.
    ///
    /// Returns all findings. An empty vec means no leaks detected.
    pub fn scan(&self, data: &[u8]) -> Vec<LeakFinding> {
        let mut findings = Vec::new();
        let text = match std::str::from_utf8(data) {
            Ok(t) => t,
            Err(_) => return findings,
        };

        // Phase 1: fast Aho-Corasick prefix scan.
        let prefix_scanner = self.prefix_scanner.get_or_init(|| {
            build_prefix_scanner().expect("the constant credential prefixes always build")
        });
        let mut candidate_regions = Vec::new();
        for mat in prefix_scanner.find_iter(data) {
            // Expand the match region for regex confirmation.
            let start = mat.start();
            let end = (start + 200).min(data.len());
            candidate_regions.push(start..end);
        }

        if candidate_regions.is_empty() {
            return findings;
        }

        // Phase 2: regex confirmation on candidate regions.
        let patterns = self.patterns.get_or_init(default_patterns);
        for region in &candidate_regions {
            let slice = &text[region.clone()];
            for pattern in patterns {
                if let Some(m) = pattern.regex.find(slice) {
                    let absolute_offset = region.start + m.start();
                    // Avoid duplicate findings at the same offset for the same pattern.
                    if findings.iter().any(|f: &LeakFinding| {
                        f.pattern_name == pattern.name && f.byte_offset == absolute_offset
                    }) {
                        continue;
                    }
                    findings.push(LeakFinding {
                        pattern_name: pattern.name,
                        description: pattern.description,
                        byte_offset: absolute_offset,
                        matched_text: Self::redact_match(m.as_str()),
                    });
                }
            }
        }

        findings
    }

    /// Redact a matched credential, showing only the prefix.
    fn redact_match(matched: &str) -> String {
        let show = matched.len().min(8);
        format!("{}...REDACTED", &matched[..show])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_openai_key() {
        let detector = LeakDetector::new().unwrap();
        let data = [
            "Authorization: Bearer ",
            "sk",
            "-abcdefghijklmnopqrstuvwxyz1234567890",
        ]
        .concat();
        let findings = detector.scan(data.as_bytes());
        assert!(!findings.is_empty(), "should detect OpenAI key");
        assert!(findings.iter().any(|f| f.pattern_name == "openai_api_key"));
    }

    #[test]
    fn detect_anthropic_key() {
        let detector = LeakDetector::new().unwrap();
        let data = [
            "key: ",
            "sk",
            "-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ]
        .concat();
        let findings = detector.scan(data.as_bytes());
        assert!(
            findings
                .iter()
                .any(|f| f.pattern_name == "anthropic_api_key")
        );
    }

    #[test]
    fn detect_github_pat() {
        let detector = LeakDetector::new().unwrap();
        let data = ["token: gh", "p_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"].concat();
        let findings = detector.scan(data.as_bytes());
        assert!(findings.iter().any(|f| f.pattern_name == "github_pat"));
    }

    #[test]
    fn detect_pem_key() {
        let detector = LeakDetector::new().unwrap();
        let data = ["-----BEGIN RSA ", "PRIVATE KEY-----\nMIIE..."].concat();
        let findings = detector.scan(data.as_bytes());
        assert!(findings.iter().any(|f| f.pattern_name == "pem_private_key"));
    }

    #[test]
    fn no_false_positive_on_normal_text() {
        let detector = LeakDetector::new().unwrap();
        let data = b"Hello, this is a normal HTTP response with no secrets.";
        let findings = detector.scan(data);
        assert!(findings.is_empty(), "should not flag normal text");
    }

    #[test]
    fn redact_hides_credential() {
        let fixture = ["sk", "-ant-api03-AAAAAAAAAAAAAAAA"].concat();
        let redacted = LeakDetector::redact_match(&fixture);
        assert!(redacted.starts_with("sk-ant-a"));
        assert!(redacted.ends_with("...REDACTED"));
    }

    #[test]
    fn credential_prefix_scanner_builds() {
        build_prefix_scanner().unwrap();
    }
}
