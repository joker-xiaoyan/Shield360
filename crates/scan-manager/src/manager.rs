//! 扫描管理器
//!
//! 统一调度文件扫描、内存扫描、进程扫描，管理扫描任务队列

use anyhow::Result;
use av_core::config::GlobalConfig;
use av_core::scan::*;
use av_core::threat::{ThreatDetection, ThreatStats};
use chrono::Utc;
use crossbeam_channel::{Receiver, Sender};
use file_scanner::engine::{FileScanEngine, FileScanResult, FileScannerConfig};
use memory_scanner::engine::MemoryScanEngine;
use parking_lot::RwLock;
use process_monitor::detector::ProcessDetector;
use process_monitor::enumerator;
use signature_db::db::SignatureDatabase;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{error, info, warn};
use uuid::Uuid;

/// 扫描任务
#[derive(Debug, Clone)]
pub struct ScanTask {
    pub id: Uuid,
    pub scan_type: ScanType,
    pub target: ScanTarget,
    pub status: ScanStatus,
    pub created_at: chrono::DateTime<Utc>,
}

/// 扫描管理器
pub struct ScanManager {
    /// 文件扫描引擎
    file_scanner: Arc<FileScanEngine>,
    /// 内存扫描引擎
    memory_scanner: Arc<MemoryScanEngine>,
    /// 进程检测器
    process_detector: ProcessDetector,
    /// 特征库
    sig_db: Arc<SignatureDatabase>,
    /// 活跃的扫描任务
    active_tasks: Arc<RwLock<HashMap<Uuid, ScanTask>>>,
    /// 扫描结果历史
    results: Arc<RwLock<Vec<ScanResult>>>,
    /// 全局配置
    config: GlobalConfig,
}

impl ScanManager {
    /// 创建扫描管理器
    pub fn new(config: GlobalConfig, sig_db: Arc<SignatureDatabase>) -> Result<Self> {
        let file_scanner = Arc::new(FileScanEngine::new(
            FileScannerConfig {
                max_file_size: config.scan.max_file_size,
                scan_threads: config.scan.scan_threads,
                heuristic_enabled: config.scan.heuristic_enabled,
                heuristic_sensitivity: config.scan.heuristic_sensitivity,
                ..Default::default()
            },
            sig_db.clone(),
        ));

        let memory_scanner = Arc::new(MemoryScanEngine::new(
            config.memory.max_stack_depth,
            config.memory.suspend_threads,
            config.memory.scan_system_processes,
        ));

        info!("扫描管理器初始化完成");

        Ok(Self {
            file_scanner,
            memory_scanner,
            process_detector: ProcessDetector::new(),
            sig_db,
            active_tasks: Arc::new(RwLock::new(HashMap::new())),
            results: Arc::new(RwLock::new(Vec::new())),
            config,
        })
    }

    /// 执行快速扫描（支持进度回调）
    pub fn quick_scan_with_progress(
        &self,
        progress_tx: Option<Sender<(u64, Option<u64>, String)>>,
    ) -> Result<ScanResult> {
        let task_id = Uuid::new_v4();
        let target = ScanTarget::QuickScan;
        let mut result = ScanResult::new(task_id, ScanType::QuickScan, target.clone());

        info!("🔍 开始快速扫描 (ID: {})", task_id);

        // 注册任务
        self.register_task(task_id, ScanType::QuickScan, target);

        // 1. 扫描关键路径的文件
        let quick_paths = &self.config.scan.quick_scan_paths;
        match self.file_scanner.quick_scan(quick_paths, progress_tx) {
            Ok(file_results) => {
                result.files_scanned = file_results.len() as u64;
                for fr in &file_results {
                    for detection in &fr.detections {
                        result.add_detection(detection.clone());
                    }
                }
            }
            Err(e) => {
                warn!("快速文件扫描错误: {}", e);
                result.errors.push(format!("文件扫描错误: {}", e));
            }
        }

        // 2. 进程行为扫描
        match self.process_detector.scan_all_processes() {
            Ok(detections) => {
                result.processes_scanned = enumerator::enumerate_processes()
                    .map(|p| p.len() as u64)
                    .unwrap_or(0);
                for detection in detections {
                    result.add_detection(detection);
                }
            }
            Err(e) => {
                warn!("进程扫描错误: {}", e);
                result.errors.push(format!("进程扫描错误: {}", e));
            }
        }

        result.complete();
        self.finish_task(task_id);
        self.store_result(result.clone());

        info!(
            "✅ 快速扫描完成: 文件={} 进程={} 威胁={} 耗时={:.1}s",
            result.files_scanned,
            result.processes_scanned,
            result.threat_count(),
            result.duration_secs,
        );

        Ok(result)
    }

    /// 执行快速扫描（无进度回调，兼容旧接口）
    pub fn quick_scan(&self) -> Result<ScanResult> {
        self.quick_scan_with_progress(None)
    }

    /// 执行全盘扫描（支持进度回调）
    pub fn full_scan_with_progress(
        &self,
        progress_tx: Option<Sender<(u64, Option<u64>, String)>>,
    ) -> Result<ScanResult> {
        let task_id = Uuid::new_v4();
        let target = ScanTarget::FullScan;
        let mut result = ScanResult::new(task_id, ScanType::FullScan, target.clone());

        info!("🔍 开始全盘扫描 (ID: {})", task_id);
        self.register_task(task_id, ScanType::FullScan, target);

        // 1. 扫描所有磁盘
        let drives = get_drive_letters();
        for drive in &drives {
            info!("扫描磁盘: {}", drive);
            match self.file_scanner.scan_directory(drive, progress_tx.clone()) {
                Ok(file_results) => {
                    result.files_scanned += file_results.len() as u64;
                    for fr in &file_results {
                        for detection in &fr.detections {
                            result.add_detection(detection.clone());
                        }
                    }
                }
                Err(e) => {
                    warn!("磁盘扫描错误 {}: {}", drive, e);
                }
            }
        }

        // 2. 全进程扫描
        match self.process_detector.scan_all_processes() {
            Ok(detections) => {
                result.processes_scanned = enumerator::enumerate_processes()
                    .map(|p| p.len() as u64)
                    .unwrap_or(0);
                for detection in detections {
                    result.add_detection(detection);
                }
            }
            Err(e) => {
                result.errors.push(format!("进程扫描错误: {}", e));
            }
        }

        // 3. 全系统内存扫描 (StackCheck)
        if self.config.memory.enabled {
            match self.memory_scanner.scan_all_processes() {
                Ok(detections) => {
                    for detection in detections {
                        result.add_detection(detection);
                    }
                }
                Err(e) => {
                    result.errors.push(format!("内存扫描错误: {}", e));
                }
            }
        }

        result.complete();
        self.finish_task(task_id);
        self.store_result(result.clone());

        info!(
            "✅ 全盘扫描完成: 文件={} 进程={} 威胁={} 耗时={:.1}s",
            result.files_scanned,
            result.processes_scanned,
            result.threat_count(),
            result.duration_secs,
        );

        Ok(result)
    }

    /// 执行全盘扫描（无进度回调，兼容旧接口）
    pub fn full_scan(&self) -> Result<ScanResult> {
        self.full_scan_with_progress(None)
    }

    /// 扫描单个文件
    pub fn scan_file(&self, path: &str) -> Result<ScanResult> {
        let task_id = Uuid::new_v4();
        let target = ScanTarget::File(path.into());
        let mut result = ScanResult::new(task_id, ScanType::FileScan, target);

        match self.file_scanner.scan_single_file(path) {
            Ok(fr) => {
                result.files_scanned = 1;
                for detection in fr.detections {
                    result.add_detection(detection);
                }
            }
            Err(e) => {
                result.fail(format!("扫描失败: {}", e));
                return Ok(result);
            }
        }

        result.complete();
        Ok(result)
    }

    /// 扫描指定目录
    pub fn scan_directory(&self, path: &str) -> Result<ScanResult> {
        let task_id = Uuid::new_v4();
        let target = ScanTarget::Directory(path.into());
        let mut result = ScanResult::new(task_id, ScanType::FileScan, target);

        match self.file_scanner.scan_directory(path, None) {
            Ok(file_results) => {
                result.files_scanned = file_results.len() as u64;
                for fr in &file_results {
                    for detection in &fr.detections {
                        result.add_detection(detection.clone());
                    }
                }
            }
            Err(e) => {
                result.fail(format!("目录扫描失败: {}", e));
                return Ok(result);
            }
        }

        result.complete();
        Ok(result)
    }

    /// 扫描所有进程（行为检测 + 内存扫描，支持进度回调）
    pub fn scan_all_processes_with_progress(
        &self,
        progress_tx: Option<Sender<(u64, Option<u64>, String)>>,
    ) -> Result<ScanResult> {
        let task_id = Uuid::new_v4();
        let target = ScanTarget::QuickScan; // 表示全系统进程
        let mut result = ScanResult::new(task_id, ScanType::ProcessScan, target.clone());

        info!("🔍 开始全进程扫描 (ID: {})", task_id);
        self.register_task(task_id, ScanType::ProcessScan, target);

        // 获取所有进程列表
        let processes = enumerator::enumerate_processes().unwrap_or_default();
        let total = processes.len() as u64;

        // 1. 进程行为检测（可疑进程名、父子关系、可疑路径等）
        if let Some(ref tx) = progress_tx {
            let _ = tx.send((0, Some(total), "正在检测进程行为...".to_string()));
        }
        match self.process_detector.scan_all_processes() {
            Ok(detections) => {
                result.processes_scanned = total;
                for detection in detections {
                    result.add_detection(detection);
                }
            }
            Err(e) => {
                warn!("进程行为检测错误: {}", e);
                result.errors.push(format!("进程行为检测错误: {}", e));
            }
        }

        // 2. 逐进程内存扫描（堆栈 + 内存区域）
        if self.config.memory.enabled {
            for (idx, proc_info) in processes.iter().enumerate() {
                let progress_msg = format!("内存扫描: {} (PID={})", proc_info.name, proc_info.pid);
                if let Some(ref tx) = progress_tx {
                    let _ = tx.send((idx as u64 + 1, Some(total), progress_msg));
                }

                match self.memory_scanner.full_scan_process(proc_info.pid) {
                    Ok(detections) => {
                        for detection in detections {
                            result.add_detection(detection);
                        }
                    }
                    Err(e) => {
                        // 很多系统进程无法扫描，仅记录 debug 级别日志
                        tracing::debug!(
                            "内存扫描跳过 PID={} ({}): {}",
                            proc_info.pid,
                            proc_info.name,
                            e
                        );
                    }
                }
            }
        } else {
            // 内存扫描未启用时，使用全局堆栈扫描作为替代
            if let Some(ref tx) = progress_tx {
                let _ = tx.send((total / 2, Some(total), "正在执行全局堆栈扫描...".to_string()));
            }
            match self.memory_scanner.scan_all_processes() {
                Ok(detections) => {
                    for detection in detections {
                        result.add_detection(detection);
                    }
                }
                Err(e) => {
                    warn!("全局堆栈扫描错误: {}", e);
                    result.errors.push(format!("全局堆栈扫描错误: {}", e));
                }
            }
        }

        if let Some(ref tx) = progress_tx {
            let _ = tx.send((total, Some(total), "扫描完成".to_string()));
        }

        result.complete();
        self.finish_task(task_id);
        self.store_result(result.clone());

        info!(
            "✅ 全进程扫描完成: 进程={} 威胁={} 耗时={:.1}s",
            result.processes_scanned,
            result.threat_count(),
            result.duration_secs,
        );

        Ok(result)
    }

    /// 扫描所有进程（无进度回调）
    pub fn scan_all_processes(&self) -> Result<ScanResult> {
        self.scan_all_processes_with_progress(None)
    }

    /// 扫描指定进程（堆栈 + 内存区域）
    pub fn scan_process(&self, pid: u32) -> Result<ScanResult> {
        let task_id = Uuid::new_v4();
        let target = ScanTarget::Process(pid);
        let mut result = ScanResult::new(task_id, ScanType::MemoryScan, target);

        match self.memory_scanner.full_scan_process(pid) {
            Ok(detections) => {
                result.processes_scanned = 1;
                for detection in detections {
                    result.add_detection(detection);
                }
            }
            Err(e) => {
                result.fail(format!("进程扫描失败: {}", e));
                return Ok(result);
            }
        }

        result.complete();
        Ok(result)
    }

    /// 获取威胁统计
    pub fn get_stats(&self) -> ThreatStats {
        let results = self.results.read();
        let mut stats = ThreatStats::default();

        for result in results.iter() {
            for detection in &result.detections {
                stats.add(detection);
            }
        }

        stats
    }

    /// 获取活跃任务
    pub fn active_task_count(&self) -> usize {
        self.active_tasks.read().len()
    }

    /// 获取特征库信息
    pub fn signature_info(&self) -> signature_db::signature::SignatureDbInfo {
        self.sig_db.get_info()
    }

    // ---- 内部方法 ----

    fn register_task(&self, id: Uuid, scan_type: ScanType, target: ScanTarget) {
        self.active_tasks.write().insert(
            id,
            ScanTask {
                id,
                scan_type,
                target,
                status: ScanStatus::Running,
                created_at: Utc::now(),
            },
        );
    }

    fn finish_task(&self, id: Uuid) {
        self.active_tasks.write().remove(&id);
    }

    fn store_result(&self, result: ScanResult) {
        let mut results = self.results.write();
        results.push(result);
        // 最多保留 100 条历史
        if results.len() > 100 {
            results.remove(0);
        }
    }
}

/// 获取系统盘符列表
fn get_drive_letters() -> Vec<String> {
    let mut drives = Vec::new();

    // 检查 A-Z 盘符
    for letter in b'C'..=b'Z' {
        let drive = format!("{}:\\", letter as char);
        if std::path::Path::new(&drive).exists() {
            drives.push(drive);
        }
    }

    drives
}
