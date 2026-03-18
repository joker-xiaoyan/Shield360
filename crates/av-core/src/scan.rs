//! 扫描相关的核心 trait 和类型定义
//!
//! 所有扫描引擎都实现统一的 Scanner trait，支持异步扫描。

use crate::threat::ThreatDetection;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// 扫描目标类型
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ScanTarget {
    /// 单个文件
    File(String),
    /// 目录（递归扫描）
    Directory(String),
    /// 指定进程 PID
    Process(u32),
    /// 全部进程
    AllProcesses,
    /// 全盘扫描
    FullScan,
    /// 快速扫描（关键位置）
    QuickScan,
    /// 自定义路径列表
    Custom(Vec<String>),
}

/// 扫描类型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanType {
    /// 静态文件扫描
    FileScan,
    /// 内存扫描
    MemoryScan,
    /// 进程扫描
    ProcessScan,
    /// 综合全扫描
    FullScan,
    /// 快速扫描
    QuickScan,
    /// 实时防护扫描（对新建/修改文件）
    RealtimeScan,
}

/// 扫描状态
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanStatus {
    /// 排队等待
    Queued,
    /// 正在扫描
    Running,
    /// 已暂停
    Paused,
    /// 扫描完成
    Completed,
    /// 扫描失败
    Failed,
    /// 已取消
    Cancelled,
}

/// 扫描进度
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    /// 扫描任务 ID
    pub task_id: Uuid,
    /// 当前状态
    pub status: ScanStatus,
    /// 已扫描项目数
    pub scanned_items: u64,
    /// 总项目数（如果已知）
    pub total_items: Option<u64>,
    /// 已发现威胁数
    pub threats_found: u64,
    /// 当前正在扫描的项目
    pub current_item: Option<String>,
    /// 扫描速率（项/秒）
    pub scan_rate: f64,
    /// 已用时间（秒）
    pub elapsed_secs: f64,
    /// 预估剩余时间（秒）
    pub eta_secs: Option<f64>,
}

/// 扫描结果
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    /// 扫描任务 ID
    pub task_id: Uuid,
    /// 扫描类型
    pub scan_type: ScanType,
    /// 扫描目标
    pub target: ScanTarget,
    /// 最终状态
    pub status: ScanStatus,
    /// 发现的威胁列表
    pub detections: Vec<ThreatDetection>,
    /// 已扫描文件数
    pub files_scanned: u64,
    /// 已扫描进程数
    pub processes_scanned: u64,
    /// 已扫描内存区域数
    pub memory_regions_scanned: u64,
    /// 开始时间
    pub started_at: DateTime<Utc>,
    /// 结束时间
    pub finished_at: Option<DateTime<Utc>>,
    /// 扫描耗时（秒）
    pub duration_secs: f64,
    /// 错误信息（如果有）
    pub errors: Vec<String>,
}

impl ScanResult {
    pub fn new(task_id: Uuid, scan_type: ScanType, target: ScanTarget) -> Self {
        Self {
            task_id,
            scan_type,
            target,
            status: ScanStatus::Running,
            detections: Vec::new(),
            files_scanned: 0,
            processes_scanned: 0,
            memory_regions_scanned: 0,
            started_at: Utc::now(),
            finished_at: None,
            duration_secs: 0.0,
            errors: Vec::new(),
        }
    }

    pub fn complete(&mut self) {
        self.status = ScanStatus::Completed;
        self.finished_at = Some(Utc::now());
        self.duration_secs = (Utc::now() - self.started_at).num_milliseconds() as f64 / 1000.0;
    }

    pub fn fail(&mut self, error: String) {
        self.status = ScanStatus::Failed;
        self.finished_at = Some(Utc::now());
        self.errors.push(error);
        self.duration_secs = (Utc::now() - self.started_at).num_milliseconds() as f64 / 1000.0;
    }

    pub fn add_detection(&mut self, detection: ThreatDetection) {
        self.detections.push(detection);
    }

    pub fn threat_count(&self) -> usize {
        self.detections.len()
    }

    pub fn has_threats(&self) -> bool {
        !self.detections.is_empty()
    }
}

/// 扫描引擎统一 trait
///
/// 所有扫描引擎（文件扫描、内存扫描、进程监控等）都实现此 trait
pub trait Scanner: Send + Sync {
    /// 引擎名称
    fn name(&self) -> &str;

    /// 引擎版本
    fn version(&self) -> &str;

    /// 是否已初始化
    fn is_initialized(&self) -> bool;
}

/// 文件扫描能力
pub trait FileScanCapable: Scanner {
    /// 扫描单个文件，返回检测结果列表
    fn scan_file(&self, path: &str) -> Result<Vec<ThreatDetection>, Box<dyn std::error::Error + Send + Sync>>;

    /// 批量扫描文件
    fn scan_files(&self, paths: &[String]) -> Result<Vec<ThreatDetection>, Box<dyn std::error::Error + Send + Sync>> {
        let mut all_detections = Vec::new();
        for path in paths {
            match self.scan_file(path) {
                Ok(detections) => all_detections.extend(detections),
                Err(e) => {
                    tracing::warn!("扫描文件失败 {}: {}", path, e);
                }
            }
        }
        Ok(all_detections)
    }
}

/// 进程扫描能力
pub trait ProcessScanCapable: Scanner {
    /// 扫描指定进程
    fn scan_process(&self, pid: u32) -> Result<Vec<ThreatDetection>, Box<dyn std::error::Error + Send + Sync>>;

    /// 扫描所有进程
    fn scan_all_processes(&self) -> Result<Vec<ThreatDetection>, Box<dyn std::error::Error + Send + Sync>>;
}

/// 实时监控能力
pub trait RealtimeMonitorCapable: Scanner {
    /// 启动实时监控
    fn start_monitoring(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;

    /// 停止实时监控
    fn stop_monitoring(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;

    /// 是否正在监控
    fn is_monitoring(&self) -> bool;
}
