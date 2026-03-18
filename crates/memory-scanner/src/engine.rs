//! 内存扫描统一引擎
//!
//! 整合 StackCheck 堆栈扫描 + 内存区域扫描的统一引擎

use anyhow::Result;
use av_core::scan::{ProcessScanCapable, Scanner};
use av_core::threat::ThreatDetection;
use crate::region_scanner::RegionScanner;
use crate::stack_scanner::StackScanner;
use tracing::{info, warn};

/// 内存扫描引擎
pub struct MemoryScanEngine {
    /// 堆栈扫描器 (StackCheck)
    stack_scanner: StackScanner,
    /// 是否启用内存区域扫描
    region_scan_enabled: bool,
    initialized: bool,
}

impl MemoryScanEngine {
    pub fn new(
        max_stack_depth: usize,
        suspend_threads: bool,
        scan_system: bool,
    ) -> Self {
        let stack_scanner = StackScanner::new()
            .with_max_depth(max_stack_depth as i32)
            .with_suspend(suspend_threads)
            .with_system_scan(scan_system);

        info!(
            "内存扫描引擎初始化: stack_depth={} suspend={} system={}",
            max_stack_depth, suspend_threads, scan_system
        );

        Self {
            stack_scanner,
            region_scan_enabled: true,
            initialized: true,
        }
    }

    /// 综合扫描指定进程（堆栈 + 内存区域）
    pub fn full_scan_process(&self, pid: u32) -> Result<Vec<ThreatDetection>> {
        let mut all_detections = Vec::new();

        // 1. StackCheck 堆栈扫描
        match self.stack_scanner.scan_process(pid) {
            Ok(detections) => {
                if !detections.is_empty() {
                    info!("堆栈扫描 PID={}: 发现 {} 个威胁", pid, detections.len());
                }
                all_detections.extend(detections);
            }
            Err(e) => {
                warn!("堆栈扫描 PID={} 失败: {}", pid, e);
            }
        }

        // 2. 内存区域扫描
        if self.region_scan_enabled {
            match RegionScanner::scan_process_memory(pid) {
                Ok(detections) => {
                    all_detections.extend(detections);
                }
                Err(e) => {
                    warn!("内存区域扫描 PID={} 失败: {}", pid, e);
                }
            }
        }

        Ok(all_detections)
    }

    /// 扫描所有进程
    pub fn scan_all_processes(&self) -> Result<Vec<ThreatDetection>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.stack_scanner.scan_all_processes()?)
    }
}

impl Scanner for MemoryScanEngine {
    fn name(&self) -> &str {
        "Shield360-MemoryScanner"
    }

    fn version(&self) -> &str {
        "0.1.0"
    }

    fn is_initialized(&self) -> bool {
        self.initialized
    }
}

impl ProcessScanCapable for MemoryScanEngine {
    fn scan_process(&self, pid: u32) -> Result<Vec<ThreatDetection>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.full_scan_process(pid)?)
    }

    fn scan_all_processes(&self) -> Result<Vec<ThreatDetection>, Box<dyn std::error::Error + Send + Sync>> {
        MemoryScanEngine::scan_all_processes(self)
    }
}
