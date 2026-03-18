//! SQLite 特征库存储引擎
//!
//! 使用 SQLite 存储和检索病毒签名

use crate::signature::*;
use anyhow::Result;
use parking_lot::Mutex;
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::Arc;
use tracing::{info, warn};

/// 特征库数据库管理器
///
/// 使用 Mutex 保护 Connection（rusqlite::Connection 不是 Sync 的）
pub struct SignatureDatabase {
    conn: Mutex<Connection>,
    info: parking_lot::RwLock<SignatureDbInfo>,
}

// Safety: Connection 被 Mutex 保护，同一时间只有一个线程能访问
unsafe impl Send for SignatureDatabase {}
unsafe impl Sync for SignatureDatabase {}

impl SignatureDatabase {
    /// 打开或创建特征库
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;

        // 启用 WAL 模式提升并发性能
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA cache_size=10000;
             PRAGMA mmap_size=268435456;"
        )?;

        let db = Self {
            conn: Mutex::new(conn),
            info: parking_lot::RwLock::new(SignatureDbInfo {
                version: "0.0.0".into(),
                total_signatures: 0,
                hash_signatures: 0,
                pattern_signatures: 0,
                last_updated: chrono::Utc::now(),
            }),
        };

        db.init_tables()?;
        db.refresh_info()?;

        Ok(db)
    }

    /// 创建内存数据库（用于测试）
    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let db = Self {
            conn: Mutex::new(conn),
            info: parking_lot::RwLock::new(SignatureDbInfo {
                version: "0.0.0".into(),
                total_signatures: 0,
                hash_signatures: 0,
                pattern_signatures: 0,
                last_updated: chrono::Utc::now(),
            }),
        };
        db.init_tables()?;
        Ok(db)
    }

    /// 初始化数据库表
    fn init_tables(&self) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS db_info (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hash_signatures (
                id TEXT PRIMARY KEY,
                threat_name TEXT NOT NULL,
                hash_type TEXT NOT NULL,
                hash_value TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT DEFAULT '',
                db_version TEXT DEFAULT '0.0.0',
                enabled INTEGER DEFAULT 1,
                added_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_hash_value ON hash_signatures(hash_value);
            CREATE INDEX IF NOT EXISTS idx_hash_threat ON hash_signatures(threat_name);

            CREATE TABLE IF NOT EXISTS pattern_signatures (
                id TEXT PRIMARY KEY,
                threat_name TEXT NOT NULL,
                sig_type TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                pattern_data TEXT NOT NULL,
                description TEXT DEFAULT '',
                db_version TEXT DEFAULT '0.0.0',
                enabled INTEGER DEFAULT 1,
                added_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_pattern_threat ON pattern_signatures(threat_name);
            CREATE INDEX IF NOT EXISTS idx_pattern_type ON pattern_signatures(sig_type);

            CREATE TABLE IF NOT EXISTS quarantine (
                id TEXT PRIMARY KEY,
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                threat_name TEXT NOT NULL,
                quarantined_at TEXT NOT NULL,
                restored INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS scan_history (
                id TEXT PRIMARY KEY,
                scan_type TEXT NOT NULL,
                target TEXT NOT NULL,
                threats_found INTEGER DEFAULT 0,
                files_scanned INTEGER DEFAULT 0,
                duration_secs REAL DEFAULT 0.0,
                started_at TEXT NOT NULL,
                finished_at TEXT
            );"
        )?;

        // 初始化 db_info 如果不存在
        conn.execute(
            "INSERT OR IGNORE INTO db_info (key, value) VALUES ('version', '0.1.0')",
            [],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO db_info (key, value) VALUES ('last_updated', ?1)",
            params![chrono::Utc::now().to_rfc3339()],
        )?;

        Ok(())
    }

    /// 刷新特征库信息
    fn refresh_info(&self) -> Result<()> {
        let conn = self.conn.lock();

        let version: String = conn
            .query_row("SELECT value FROM db_info WHERE key='version'", [], |row| {
                row.get(0)
            })
            .unwrap_or_else(|_| "0.0.0".into());

        let hash_count: u64 = conn
            .query_row("SELECT COUNT(*) FROM hash_signatures WHERE enabled=1", [], |row| {
                row.get(0)
            })
            .unwrap_or(0);

        let pattern_count: u64 = conn
            .query_row("SELECT COUNT(*) FROM pattern_signatures WHERE enabled=1", [], |row| {
                row.get(0)
            })
            .unwrap_or(0);

        let mut info = self.info.write();
        info.version = version;
        info.hash_signatures = hash_count;
        info.pattern_signatures = pattern_count;
        info.total_signatures = hash_count + pattern_count;

        Ok(())
    }

    /// 获取特征库信息
    pub fn get_info(&self) -> SignatureDbInfo {
        self.info.read().clone()
    }

    /// 通过哈希查找签名
    pub fn lookup_hash(&self, hash: &str) -> Result<Option<VirusSignature>> {
        let conn = self.conn.lock();
        let hash_lower = hash.to_lowercase();

        let result = conn.query_row(
            "SELECT id, threat_name, hash_type, hash_value, category, severity, description, db_version, added_at
             FROM hash_signatures
             WHERE hash_value = ?1 AND enabled = 1",
            params![hash_lower],
            |row| {
                Ok(VirusSignature {
                    id: row.get(0)?,
                    threat_name: row.get(1)?,
                    sig_type: parse_hash_type(row.get::<_, String>(2)?.as_str()),
                    category: serde_json::from_str(&format!("\"{}\"", row.get::<_, String>(4)?))
                        .unwrap_or(av_core::threat::ThreatCategory::Unknown),
                    severity: serde_json::from_str(&format!("\"{}\"", row.get::<_, String>(5)?))
                        .unwrap_or(av_core::threat::ThreatSeverity::Medium),
                    pattern: SignaturePattern::Hash(row.get(3)?),
                    description: row.get(6)?,
                    added_at: chrono::DateTime::parse_from_rfc3339(&row.get::<_, String>(8)?)
                        .map(|dt| dt.with_timezone(&chrono::Utc))
                        .unwrap_or_else(|_| chrono::Utc::now()),
                    db_version: row.get(7)?,
                    enabled: true,
                })
            },
        );

        match result {
            Ok(sig) => Ok(Some(sig)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// 添加哈希签名
    pub fn add_hash_signature(
        &self,
        id: &str,
        threat_name: &str,
        hash_type: &str,
        hash_value: &str,
        category: &str,
        severity: &str,
        description: &str,
    ) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO hash_signatures
             (id, threat_name, hash_type, hash_value, category, severity, description, db_version, enabled, added_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9)",
            params![
                id,
                threat_name,
                hash_type,
                hash_value.to_lowercase(),
                category,
                severity,
                description,
                self.info.read().version,
                chrono::Utc::now().to_rfc3339(),
            ],
        )?;
        info!("添加哈希签名: {} -> {}", hash_value, threat_name);
        Ok(())
    }

    /// 添加模式签名
    pub fn add_pattern_signature(&self, sig: &VirusSignature) -> Result<()> {
        let conn = self.conn.lock();
        let pattern_json = serde_json::to_string(&sig.pattern)?;
        let category_str = serde_json::to_string(&sig.category)?.trim_matches('"').to_string();
        let severity_str = serde_json::to_string(&sig.severity)?.trim_matches('"').to_string();

        conn.execute(
            "INSERT OR REPLACE INTO pattern_signatures
             (id, threat_name, sig_type, category, severity, pattern_data, description, db_version, enabled, added_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9)",
            params![
                sig.id,
                sig.threat_name,
                format!("{:?}", sig.sig_type),
                category_str,
                severity_str,
                pattern_json,
                sig.description,
                sig.db_version,
                sig.added_at.to_rfc3339(),
            ],
        )?;
        info!("添加模式签名: {} -> {}", sig.id, sig.threat_name);
        Ok(())
    }

    /// 获取所有启用的模式签名
    pub fn get_all_pattern_signatures(&self) -> Result<Vec<VirusSignature>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, threat_name, sig_type, category, severity, pattern_data, description, db_version, added_at
             FROM pattern_signatures WHERE enabled = 1"
        )?;

        let sigs = stmt.query_map([], |row| {
            let pattern_json: String = row.get(5)?;
            let pattern: SignaturePattern = serde_json::from_str(&pattern_json)
                .unwrap_or(SignaturePattern::Hash("invalid".into()));

            Ok(VirusSignature {
                id: row.get(0)?,
                threat_name: row.get(1)?,
                sig_type: parse_sig_type(row.get::<_, String>(2)?.as_str()),
                category: serde_json::from_str(&format!("\"{}\"", row.get::<_, String>(3)?))
                    .unwrap_or(av_core::threat::ThreatCategory::Unknown),
                severity: serde_json::from_str(&format!("\"{}\"", row.get::<_, String>(4)?))
                    .unwrap_or(av_core::threat::ThreatSeverity::Medium),
                pattern,
                description: row.get(6)?,
                db_version: row.get(7)?,
                added_at: chrono::DateTime::parse_from_rfc3339(&row.get::<_, String>(8)?)
                    .map(|dt| dt.with_timezone(&chrono::Utc))
                    .unwrap_or_else(|_| chrono::Utc::now()),
                enabled: true,
            })
        })?;

        let mut result = Vec::new();
        for sig in sigs {
            match sig {
                Ok(s) => result.push(s),
                Err(e) => warn!("读取签名失败: {}", e),
            }
        }
        Ok(result)
    }

    /// 批量导入哈希签名（高性能事务批量导入）
    pub fn batch_import_hashes(&self, entries: &[(String, String, String)]) -> Result<usize> {
        let conn = self.conn.lock();
        let tx = conn.unchecked_transaction()?;
        let mut count = 0;

        {
            let mut stmt = tx.prepare(
                "INSERT OR IGNORE INTO hash_signatures
                 (id, threat_name, hash_type, hash_value, category, severity, description, db_version, enabled, added_at)
                 VALUES (?1, ?2, 'sha256', ?3, 'Unknown', 'Medium', '', ?4, 1, ?5)"
            )?;

            let now = chrono::Utc::now().to_rfc3339();
            let version = self.info.read().version.clone();

            for (id, threat_name, hash_value) in entries {
                stmt.execute(params![id, threat_name, hash_value.to_lowercase(), version, now])?;
                count += 1;
            }
        }

        tx.commit()?;
        info!("批量导入 {} 条哈希签名", count);
        Ok(count)
    }

    /// 获取签名总数
    pub fn signature_count(&self) -> u64 {
        self.info.read().total_signatures
    }

    /// 添加隔离记录
    pub fn add_quarantine_record(
        &self,
        id: &str,
        original_path: &str,
        quarantine_path: &str,
        sha256: &str,
        threat_name: &str,
    ) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO quarantine (id, original_path, quarantine_path, sha256, threat_name, quarantined_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, original_path, quarantine_path, sha256, threat_name, chrono::Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }
}

fn parse_hash_type(s: &str) -> SignatureType {
    match s.to_lowercase().as_str() {
        "sha256" => SignatureType::Sha256Hash,
        "md5" => SignatureType::Md5Hash,
        _ => SignatureType::Sha256Hash,
    }
}

fn parse_sig_type(s: &str) -> SignatureType {
    match s {
        "BytePattern" => SignatureType::BytePattern,
        "ImportTablePattern" => SignatureType::ImportTablePattern,
        "SectionPattern" => SignatureType::SectionPattern,
        "StringPattern" => SignatureType::StringPattern,
        "CompositeRule" => SignatureType::CompositeRule,
        _ => SignatureType::BytePattern,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_db() {
        let db = SignatureDatabase::in_memory().unwrap();
        assert_eq!(db.signature_count(), 0);
    }

    #[test]
    fn test_add_and_lookup_hash() {
        let db = SignatureDatabase::in_memory().unwrap();

        db.add_hash_signature(
            "SIG-001",
            "Trojan.Test.A",
            "sha256",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "Trojan",
            "High",
            "Test trojan signature",
        ).unwrap();

        let result = db.lookup_hash(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ).unwrap();

        assert!(result.is_some());
        let sig = result.unwrap();
        assert_eq!(sig.threat_name, "Trojan.Test.A");
    }
}
