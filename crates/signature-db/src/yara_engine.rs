//! 类 YARA 规则引擎
//!
//! 提供基于字节模式的规则匹配引擎，支持：
//! - 十六进制字节匹配（带通配符）
//! - 字符串匹配
//! - 条件组合

use crate::signature::{MatchLogic, SignatureMatch, SignaturePattern, VirusSignature};
use anyhow::Result;
use tracing::debug;

/// YARA-like 规则匹配引擎
pub struct YaraEngine {
    /// 已加载的规则
    rules: Vec<VirusSignature>,
}

impl YaraEngine {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// 加载规则
    pub fn load_rules(&mut self, rules: Vec<VirusSignature>) {
        self.rules = rules;
    }

    /// 添加单条规则
    pub fn add_rule(&mut self, rule: VirusSignature) {
        self.rules.push(rule);
    }

    /// 扫描字节数据
    pub fn scan_bytes(&self, data: &[u8]) -> Vec<SignatureMatch> {
        let mut matches = Vec::new();

        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            if let Some(m) = self.match_pattern(data, rule) {
                matches.push(m);
            }
        }

        matches
    }

    /// 匹配单个规则
    fn match_pattern(&self, data: &[u8], sig: &VirusSignature) -> Option<SignatureMatch> {
        match &sig.pattern {
            SignaturePattern::ByteSequence { hex_pattern, offset_range } => {
                self.match_byte_sequence(data, hex_pattern, offset_range.as_ref(), sig)
            }
            SignaturePattern::Strings { required_strings, min_match_count, case_insensitive } => {
                self.match_strings(data, required_strings, *min_match_count, *case_insensitive, sig)
            }
            SignaturePattern::Composite { sub_rules, logic, min_match } => {
                self.match_composite(data, sub_rules, *logic, *min_match, sig)
            }
            _ => None,
        }
    }

    /// 十六进制字节序列匹配
    ///
    /// 支持 ?? 通配符，例如: "4D 5A ?? ?? 50 45"
    fn match_byte_sequence(
        &self,
        data: &[u8],
        hex_pattern: &str,
        offset_range: Option<&(u64, u64)>,
        sig: &VirusSignature,
    ) -> Option<SignatureMatch> {
        let pattern_bytes = parse_hex_pattern(hex_pattern);
        if pattern_bytes.is_empty() {
            return None;
        }

        let (start, end) = match offset_range {
            Some(&(s, e)) => (s as usize, (e as usize).min(data.len())),
            None => (0, data.len()),
        };

        if start >= data.len() || end > data.len() {
            return None;
        }

        let search_data = &data[start..end];
        let pat_len = pattern_bytes.len();

        if pat_len > search_data.len() {
            return None;
        }

        for i in 0..=(search_data.len() - pat_len) {
            let mut matched = true;
            for (j, pat_byte) in pattern_bytes.iter().enumerate() {
                match pat_byte {
                    Some(expected) => {
                        if search_data[i + j] != *expected {
                            matched = false;
                            break;
                        }
                    }
                    None => {
                        // 通配符，任意字节匹配
                    }
                }
            }

            if matched {
                debug!(
                    "字节模式匹配成功: {} 在偏移 0x{:X}",
                    sig.threat_name,
                    start + i
                );
                return Some(SignatureMatch {
                    signature: sig.clone(),
                    match_offset: Some((start + i) as u64),
                    matched_data: Some(search_data[i..i + pat_len].to_vec()),
                    confidence: 1.0,
                });
            }
        }

        None
    }

    /// 字符串匹配
    fn match_strings(
        &self,
        data: &[u8],
        required_strings: &[String],
        min_match_count: usize,
        case_insensitive: bool,
        sig: &VirusSignature,
    ) -> Option<SignatureMatch> {
        let text = if case_insensitive {
            String::from_utf8_lossy(data).to_lowercase()
        } else {
            String::from_utf8_lossy(data).to_string()
        };

        let mut match_count = 0;
        for pattern in required_strings {
            let search_pattern = if case_insensitive {
                pattern.to_lowercase()
            } else {
                pattern.clone()
            };
            if text.contains(&search_pattern) {
                match_count += 1;
            }
        }

        if match_count >= min_match_count {
            debug!(
                "字符串匹配成功: {} ({}/{} 匹配)",
                sig.threat_name, match_count, required_strings.len()
            );
            return Some(SignatureMatch {
                signature: sig.clone(),
                match_offset: None,
                matched_data: None,
                confidence: match_count as f64 / required_strings.len() as f64,
            });
        }

        None
    }

    /// 复合规则匹配
    fn match_composite(
        &self,
        data: &[u8],
        sub_rules: &[SignaturePattern],
        logic: MatchLogic,
        min_match: usize,
        sig: &VirusSignature,
    ) -> Option<SignatureMatch> {
        let mut match_count = 0;

        for sub_rule in sub_rules {
            // 创建临时签名进行子规则匹配
            let temp_sig = VirusSignature {
                pattern: sub_rule.clone(),
                ..sig.clone()
            };
            if self.match_pattern(data, &temp_sig).is_some() {
                match_count += 1;
            }
        }

        let matched = match logic {
            MatchLogic::All => match_count == sub_rules.len(),
            MatchLogic::Any => match_count > 0,
            MatchLogic::AtLeast => match_count >= min_match,
        };

        if matched {
            Some(SignatureMatch {
                signature: sig.clone(),
                match_offset: None,
                matched_data: None,
                confidence: match_count as f64 / sub_rules.len() as f64,
            })
        } else {
            None
        }
    }

    /// 规则数量
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
}

impl Default for YaraEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// 解析十六进制模式字符串
///
/// "4D 5A ?? 00 PE" -> [Some(0x4D), Some(0x5A), None, Some(0x00), ...]
fn parse_hex_pattern(pattern: &str) -> Vec<Option<u8>> {
    let mut result = Vec::new();

    for token in pattern.split_whitespace() {
        if token == "??" {
            result.push(None);
        } else if token.len() == 2 {
            if let Ok(byte) = u8::from_str_radix(token, 16) {
                result.push(Some(byte));
            }
        }
        // 忽略无法解析的 token
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_hex_pattern() {
        let pattern = parse_hex_pattern("4D 5A ?? 00");
        assert_eq!(pattern.len(), 4);
        assert_eq!(pattern[0], Some(0x4D));
        assert_eq!(pattern[1], Some(0x5A));
        assert_eq!(pattern[2], None); // 通配符
        assert_eq!(pattern[3], Some(0x00));
    }

    #[test]
    fn test_byte_sequence_match() {
        let engine = YaraEngine::new();
        let data = vec![0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00];

        let sig = VirusSignature {
            id: "TEST-001".into(),
            threat_name: "Test.MZ".into(),
            sig_type: crate::signature::SignatureType::BytePattern,
            category: av_core::threat::ThreatCategory::Suspicious,
            severity: av_core::threat::ThreatSeverity::Medium,
            pattern: SignaturePattern::ByteSequence {
                hex_pattern: "4D 5A ?? 00".into(),
                offset_range: None,
            },
            description: "MZ header test".into(),
            added_at: chrono::Utc::now(),
            db_version: "test".into(),
            enabled: true,
        };

        let result = engine.match_byte_sequence(
            &data,
            "4D 5A ?? 00",
            None,
            &sig,
        );
        assert!(result.is_some());
    }
}
