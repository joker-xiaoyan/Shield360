//! 威胁定义与分类
//!
//! 参考360杀毒的威胁分级体系：
//! - 病毒(Virus)、木马(Trojan)、蠕虫(Worm)、勒索软件(Ransomware)
//! - 后门(Backdoor)、Rootkit、间谍软件(Spyware)
//! - 可疑行为(Suspicious)、潜在不需要程序(PUP)

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// 威胁严重等级
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ThreatSeverity {
    /// 信息级 - 仅记录
    Info,
    /// 低风险 - 潜在不需要程序
    Low,
    /// 中风险 - 可疑行为
    Medium,
    /// 高风险 - 确认恶意
    High,
    /// 危急 - 勒索/Rootkit等
    Critical,
}

/// 威胁类别
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ThreatCategory {
    /// 传统病毒 - 感染型
    Virus,
    /// 木马 - 远控/窃密
    Trojan,
    /// 蠕虫 - 自我传播
    Worm,
    /// 勒索软件 - 加密勒索
    Ransomware,
    /// 后门 - 隐蔽访问
    Backdoor,
    /// Rootkit - 内核级隐藏
    Rootkit,
    /// 间谍软件 - 信息窃取
    Spyware,
    /// 广告软件
    Adware,
    /// 挖矿程序
    CoinMiner,
    /// 漏洞利用工具
    Exploit,
    /// Shellcode 注入
    ShellcodeInjection,
    /// DLL 注入
    DllInjection,
    /// 进程镂空 (Process Hollowing)
    ProcessHollowing,
    /// 堆栈欺骗
    StackSpoofing,
    /// VEH/SEH 劫持
    ExceptionHandlerHijack,
    /// 潜在不需要程序
    PotentiallyUnwanted,
    /// 未分类可疑行为
    Suspicious,
    /// 未知
    Unknown,
}

/// 检测来源
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DetectionSource {
    /// 静态文件签名匹配
    SignatureMatch,
    /// PE 结构分析
    PeAnalysis,
    /// 熵值异常检测
    EntropyAnalysis,
    /// 内存扫描 (StackCheck)
    MemoryScan,
    /// 堆栈完整性分析
    StackIntegrity,
    /// 进程行为监控
    BehaviorMonitor,
    /// 文件系统实时监控
    FileSystemMonitor,
    /// 注册表监控
    RegistryMonitor,
    /// 网络流量分析
    NetworkAnalysis,
    /// 启发式分析
    HeuristicAnalysis,
    /// YARA 规则匹配
    YaraRule,
}

/// 处置动作
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ThreatAction {
    /// 仅告警，不处置
    Alert,
    /// 隔离到隔离区
    Quarantine,
    /// 直接删除
    Delete,
    /// 阻止执行
    Block,
    /// 终止进程
    TerminateProcess,
    /// 修复/清除恶意代码
    Repair,
    /// 用户决定
    AskUser,
    /// 忽略（白名单）
    Ignore,
}

/// 威胁检测记录
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatDetection {
    /// 唯一标识
    pub id: Uuid,
    /// 威胁名称（如 Trojan.Win64.CobaltStrike.A）
    pub name: String,
    /// 威胁类别
    pub category: ThreatCategory,
    /// 严重等级
    pub severity: ThreatSeverity,
    /// 检测来源
    pub source: DetectionSource,
    /// 文件路径（如果关联到文件）
    pub file_path: Option<String>,
    /// 进程 ID（如果关联到进程）
    pub process_id: Option<u32>,
    /// 进程名
    pub process_name: Option<String>,
    /// 文件 SHA256 哈希
    pub sha256: Option<String>,
    /// 文件 MD5 哈希
    pub md5: Option<String>,
    /// 匹配的签名/规则 ID
    pub rule_id: Option<String>,
    /// 详细描述
    pub description: String,
    /// 建议的处置动作
    pub recommended_action: ThreatAction,
    /// 实际执行的处置动作
    pub actual_action: Option<ThreatAction>,
    /// 检测时间
    pub detected_at: DateTime<Utc>,
    /// 额外的元数据
    pub metadata: std::collections::HashMap<String, String>,
}

impl ThreatDetection {
    pub fn new(
        name: impl Into<String>,
        category: ThreatCategory,
        severity: ThreatSeverity,
        source: DetectionSource,
        description: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            category,
            severity,
            source,
            file_path: None,
            process_id: None,
            process_name: None,
            sha256: None,
            md5: None,
            rule_id: None,
            description: description.into(),
            recommended_action: ThreatAction::Alert,
            actual_action: None,
            detected_at: Utc::now(),
            metadata: std::collections::HashMap::new(),
        }
    }

    pub fn with_file(mut self, path: impl Into<String>) -> Self {
        self.file_path = Some(path.into());
        self
    }

    pub fn with_process(mut self, pid: u32, name: impl Into<String>) -> Self {
        self.process_id = Some(pid);
        self.process_name = Some(name.into());
        self
    }

    pub fn with_hashes(mut self, sha256: impl Into<String>, md5: impl Into<String>) -> Self {
        self.sha256 = Some(sha256.into());
        self.md5 = Some(md5.into());
        self
    }

    pub fn with_action(mut self, action: ThreatAction) -> Self {
        self.recommended_action = action;
        self
    }

    pub fn with_rule(mut self, rule_id: impl Into<String>) -> Self {
        self.rule_id = Some(rule_id.into());
        self
    }

    pub fn add_metadata(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.metadata.insert(key.into(), value.into());
    }
}

/// 威胁统计
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ThreatStats {
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub quarantined: usize,
    pub deleted: usize,
    pub blocked: usize,
}

impl ThreatStats {
    pub fn add(&mut self, detection: &ThreatDetection) {
        self.total += 1;
        match detection.severity {
            ThreatSeverity::Critical => self.critical += 1,
            ThreatSeverity::High => self.high += 1,
            ThreatSeverity::Medium => self.medium += 1,
            ThreatSeverity::Low => self.low += 1,
            ThreatSeverity::Info => {}
        }
    }
}
