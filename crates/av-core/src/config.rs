//! 全局配置
//!
//! 杀毒软件全局配置，参考360杀毒的配置体系

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// 全局配置
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalConfig {
    /// 安装目录
    pub install_dir: PathBuf,
    /// 特征库目录
    pub signature_dir: PathBuf,
    /// 隔离区目录
    pub quarantine_dir: PathBuf,
    /// 日志目录
    pub log_dir: PathBuf,
    /// 扫描配置
    pub scan: ScanConfig,
    /// 实时防护配置
    pub realtime: RealtimeConfig,
    /// 内存扫描配置
    pub memory: MemoryScanConfig,
    /// 性能配置
    pub performance: PerformanceConfig,
    /// 白名单
    pub whitelist: WhitelistConfig,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        let base_dir = PathBuf::from(r"C:\ProgramData\Shield360");
        Self {
            install_dir: base_dir.clone(),
            signature_dir: base_dir.join("signatures"),
            quarantine_dir: base_dir.join("quarantine"),
            log_dir: base_dir.join("logs"),
            scan: ScanConfig::default(),
            realtime: RealtimeConfig::default(),
            memory: MemoryScanConfig::default(),
            performance: PerformanceConfig::default(),
            whitelist: WhitelistConfig::default(),
        }
    }
}

/// 扫描配置
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    /// 最大扫描文件大小 (字节)，默认 500MB
    pub max_file_size: u64,
    /// 扫描线程数
    pub scan_threads: usize,
    /// 是否扫描压缩包内文件
    pub scan_archives: bool,
    /// 压缩包最大嵌套深度
    pub max_archive_depth: usize,
    /// 快速扫描路径
    pub quick_scan_paths: Vec<String>,
    /// 是否启用启发式扫描
    pub heuristic_enabled: bool,
    /// 启发式敏感度 (1-5)
    pub heuristic_sensitivity: u8,
    /// 扫描超时（秒/文件）
    pub timeout_per_file: u64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_size: 500 * 1024 * 1024,
            scan_threads: num_cpus(),
            scan_archives: true,
            max_archive_depth: 3,
            quick_scan_paths: vec![
                // 用户目录下的高风险位置
                r"C:\Users".into(),
                // 常见恶意软件落地位置
                r"C:\ProgramData".into(),
                // 启动项
                r"C:\Windows\Temp".into(),
            ],
            heuristic_enabled: true,
            heuristic_sensitivity: 3,
            timeout_per_file: 30,
        }
    }
}

/// 实时防护配置
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealtimeConfig {
    /// 是否启用文件实时监控
    pub file_monitor_enabled: bool,
    /// 是否启用进程监控
    pub process_monitor_enabled: bool,
    /// 是否启用注册表保护
    pub registry_protection_enabled: bool,
    /// 是否启用网络过滤
    pub network_filter_enabled: bool,
    /// 监控的文件扩展名
    pub monitored_extensions: Vec<String>,
    /// 自动处置策略
    pub auto_action: AutoActionPolicy,
}

impl Default for RealtimeConfig {
    fn default() -> Self {
        Self {
            file_monitor_enabled: true,
            process_monitor_enabled: true,
            registry_protection_enabled: true,
            network_filter_enabled: false,
            monitored_extensions: vec![
                "exe", "dll", "sys", "scr", "bat", "cmd", "ps1", "vbs",
                "js", "wsf", "msi", "msp", "com", "pif", "hta", "cpl",
            ].into_iter().map(String::from).collect(),
            auto_action: AutoActionPolicy::Quarantine,
        }
    }
}

/// 自动处置策略
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum AutoActionPolicy {
    /// 仅告警
    AlertOnly,
    /// 自动隔离
    Quarantine,
    /// 自动删除
    Delete,
    /// 自动阻止执行
    Block,
    /// 询问用户
    AskUser,
}

/// 内存扫描配置 (StackCheck 集成)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryScanConfig {
    /// 是否启用内存扫描
    pub enabled: bool,
    /// 堆栈扫描最大深度
    pub max_stack_depth: usize,
    /// 是否挂起目标线程
    pub suspend_threads: bool,
    /// 是否扫描系统进程
    pub scan_system_processes: bool,
    /// 定期内存扫描间隔（秒），0为禁用
    pub periodic_scan_interval: u64,
    /// 可疑进程行为阈值
    pub suspicious_threshold: u32,
}

impl Default for MemoryScanConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_stack_depth: 10,
            suspend_threads: true,
            scan_system_processes: false,
            periodic_scan_interval: 300,
            suspicious_threshold: 2,
        }
    }
}

/// 性能配置
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceConfig {
    /// CPU 使用率限制 (百分比, 0表示无限制)
    pub cpu_limit_percent: u8,
    /// 内存使用限制 (MB, 0表示无限制)
    pub memory_limit_mb: u64,
    /// IO 优先级 (Low/Normal/High)
    pub io_priority: IoPriority,
    /// 空闲时进行全盘扫描
    pub idle_scan_enabled: bool,
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        Self {
            cpu_limit_percent: 50,
            memory_limit_mb: 512,
            io_priority: IoPriority::Low,
            idle_scan_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum IoPriority {
    Low,
    Normal,
    High,
}

/// 白名单配置
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhitelistConfig {
    /// 白名单文件路径
    pub file_paths: Vec<String>,
    /// 白名单文件哈希 (SHA256)
    pub file_hashes: Vec<String>,
    /// 白名单进程名
    pub process_names: Vec<String>,
    /// 白名单目录（不扫描）
    pub excluded_dirs: Vec<String>,
}

impl Default for WhitelistConfig {
    fn default() -> Self {
        Self {
            file_paths: Vec::new(),
            file_hashes: Vec::new(),
            process_names: Vec::new(),
            excluded_dirs: vec![
                r"C:\ProgramData\Shield360".into(),
                // 微软系统目录（大量签名文件，跳过）
                r"C:\Windows\WinSxS".into(),
                r"C:\Windows\Installer".into(),
                r"C:\Windows\assembly".into(),
                r"C:\Windows\Microsoft.NET".into(),
                r"C:\Windows\servicing".into(),
                r"C:\Windows\SoftwareDistribution".into(),
            ],
        }
    }
}

/// 获取 CPU 核心数
fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}
