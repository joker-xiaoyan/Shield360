//! # 特征库管理引擎
//!
//! 管理病毒签名数据库，支持：
//! - SHA256/MD5 哈希签名
//! - 字节序列模式匹配（类YARA规则）
//! - PE 导入表/导出表特征
//! - 行为特征规则
//!
//! 使用 SQLite 作为本地存储引擎

pub mod db;
pub mod signature;
pub mod yara_engine;
