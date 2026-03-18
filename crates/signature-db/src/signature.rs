//! 签名定义与管理
//!
//! 支持多种签名类型：哈希签名、字节模式签名、行为签名

use av_core::threat::{ThreatCategory, ThreatSeverity};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// 签名类型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SignatureType {
    /// SHA256 哈希匹配
    Sha256Hash,
    /// MD5 哈希匹配
    Md5Hash,
    /// 字节序列模式 (类 YARA)
    BytePattern,
    /// PE 导入表特征
    ImportTablePattern,
    /// PE 节区特征
    SectionPattern,
    /// 字符串特征
    StringPattern,
    /// 复合规则 (多条件组合)
    CompositeRule,
}

/// 病毒签名条目
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirusSignature {
    /// 签名唯一 ID
    pub id: String,
    /// 威胁名称（如 Trojan.Win64.CobaltStrike.A）
    pub threat_name: String,
    /// 签名类型
    pub sig_type: SignatureType,
    /// 威胁类别
    pub category: ThreatCategory,
    /// 严重等级
    pub severity: ThreatSeverity,
    /// 签名数据（根据类型不同有不同含义）
    pub pattern: SignaturePattern,
    /// 描述
    pub description: String,
    /// 添加时间
    pub added_at: DateTime<Utc>,
    /// 特征库版本
    pub db_version: String,
    /// 是否启用
    pub enabled: bool,
}

/// 签名模式数据
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SignaturePattern {
    /// 完整文件哈希
    Hash(String),

    /// 字节序列模式匹配
    /// 支持通配符 ?? 表示任意字节
    /// 例如: "4D 5A ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? PE"
    ByteSequence {
        /// 十六进制字节序列（空格分隔，??为通配符）
        hex_pattern: String,
        /// 搜索偏移范围 (起始, 结束)，None 表示全文件
        offset_range: Option<(u64, u64)>,
    },

    /// PE 导入表特征 - 某些 API 组合
    ImportTable {
        /// 必须包含的 DLL 和函数名
        required_imports: Vec<(String, Vec<String>)>,
        /// 最少匹配数量
        min_match_count: usize,
    },

    /// PE 节区特征
    Section {
        /// 节区名称
        name: Option<String>,
        /// 节区熵值范围
        entropy_range: Option<(f64, f64)>,
        /// 节区特征（可读/可写/可执行组合）
        characteristics: Option<u32>,
    },

    /// 字符串特征
    Strings {
        /// 必须包含的字符串列表
        required_strings: Vec<String>,
        /// 最少匹配数量
        min_match_count: usize,
        /// 是否大小写不敏感
        case_insensitive: bool,
    },

    /// 复合规则（AND / OR 组合）
    Composite {
        /// 子规则列表
        sub_rules: Vec<SignaturePattern>,
        /// 匹配逻辑
        logic: MatchLogic,
        /// 最少匹配数量（用于 AtLeast 逻辑）
        min_match: usize,
    },
}

/// 匹配逻辑
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum MatchLogic {
    /// 所有子规则都必须匹配
    All,
    /// 任意一个子规则匹配
    Any,
    /// 至少 N 个子规则匹配
    AtLeast,
}

/// 签名匹配结果
#[derive(Debug, Clone)]
pub struct SignatureMatch {
    /// 匹配的签名
    pub signature: VirusSignature,
    /// 匹配位置偏移
    pub match_offset: Option<u64>,
    /// 匹配的具体数据
    pub matched_data: Option<Vec<u8>>,
    /// 匹配置信度 (0.0 - 1.0)
    pub confidence: f64,
}

/// 特征库信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureDbInfo {
    /// 特征库版本
    pub version: String,
    /// 签名总数
    pub total_signatures: u64,
    /// 哈希签名数量
    pub hash_signatures: u64,
    /// 模式签名数量
    pub pattern_signatures: u64,
    /// 最后更新时间
    pub last_updated: DateTime<Utc>,
}
