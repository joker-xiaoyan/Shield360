//! 统一实时防护引擎
//!
//! 整合文件系统监控 + 进程监控 + 内存扫描的实时防护

use anyhow::Result;
use av_core::config::GlobalConfig;
use av_core::event::SystemEvent;
use av_core::scan::RealtimeMonitorCapable;
use av_core::scan::Scanner;
use crossbeam_channel::{Receiver, Sender};
use file_scanner::engine::{FileScanEngine, FileScannerConfig};
use memory_scanner::engine::MemoryScanEngine;
use process_monitor::detector::ProcessDetector;
use process_monitor::watcher::ProcessWatcher;
use signature_db::db::SignatureDatabase;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::{error, info, warn};

use crate::fs_monitor::{FileChangeType, FileSystemMonitor};

/// 实时防护引擎
pub struct RealtimeProtectionEngine {
    /// 文件系统监控
    fs_monitor: Option<FileSystemMonitor>,
    /// 进程监视器
    process_watcher: Option<ProcessWatcher>,
    /// 文件扫描引擎
    file_scanner: Arc<FileScanEngine>,
    /// 内存扫描引擎
    memory_scanner: Arc<MemoryScanEngine>,
    /// 进程检测器
    process_detector: ProcessDetector,
    /// 事件通道
    event_tx: Sender<SystemEvent>,
    event_rx: Receiver<SystemEvent>,
    /// 是否正在运行
    running: Arc<AtomicBool>,
}

impl RealtimeProtectionEngine {
    pub fn new(
        config: &GlobalConfig,
        sig_db: Arc<SignatureDatabase>,
    ) -> Result<Self> {
        let (event_tx, event_rx) = crossbeam_channel::unbounded();

        // 创建文件扫描引擎
        let file_scanner = Arc::new(FileScanEngine::new(
            FileScannerConfig {
                heuristic_sensitivity: config.scan.heuristic_sensitivity,
                heuristic_enabled: config.scan.heuristic_enabled,
                ..Default::default()
            },
            sig_db.clone(),
        ));

        // 创建内存扫描引擎
        let memory_scanner = Arc::new(MemoryScanEngine::new(
            config.memory.max_stack_depth,
            config.memory.suspend_threads,
            config.memory.scan_system_processes,
        ));

        // 文件系统监控
        let fs_monitor = if config.realtime.file_monitor_enabled {
            let watch_paths = vec![
                PathBuf::from(r"C:\Users"),
                PathBuf::from(r"C:\ProgramData"),
                PathBuf::from(r"C:\Windows\Temp"),
            ];

            Some(FileSystemMonitor::new(
                watch_paths,
                config.realtime.monitored_extensions.clone(),
                Some(event_tx.clone()),
            ))
        } else {
            None
        };

        // 进程监视器
        let process_watcher = if config.realtime.process_monitor_enabled {
            Some(ProcessWatcher::new(Some(event_tx.clone())))
        } else {
            None
        };

        Ok(Self {
            fs_monitor,
            process_watcher,
            file_scanner,
            memory_scanner,
            process_detector: ProcessDetector::new(),
            event_tx,
            event_rx,
            running: Arc::new(AtomicBool::new(false)),
        })
    }

    /// 启动实时防护
    pub fn start(&self) -> Result<()> {
        self.running.store(true, Ordering::Relaxed);

        // 启动文件系统监控
        if let Some(ref fs) = self.fs_monitor {
            let scanner = self.file_scanner.clone();
            let event_tx = self.event_tx.clone();

            fs.on_file_change(Box::new(move |path, change_type| {
                match change_type {
                    FileChangeType::Created | FileChangeType::Modified => {
                        // 对新建/修改的文件自动扫描
                        match scanner.scan_single_file(&path) {
                            Ok(result) => {
                                for detection in result.detections {
                                    info!("🛡️ 实时防护: 检测到威胁 {} -> {}", path, detection.name);
                                    let _ = event_tx.send(SystemEvent::ThreatDetected(detection));
                                }
                            }
                            Err(e) => {
                                warn!("实时扫描失败 {}: {}", path, e);
                            }
                        }
                    }
                    _ => {}
                }
            }));

            fs.start()?;
            info!("🛡️ 文件系统实时监控已启动");
        }

        // 启动进程监控
        if let Some(ref pw) = self.process_watcher {
            pw.start()?;
            info!("🛡️ 进程监控已启动");
        }

        // 启动事件处理循环
        let event_rx = self.event_rx.clone();
        let running = self.running.clone();
        let file_scanner = self.file_scanner.clone();
        let memory_scanner = self.memory_scanner.clone();

        std::thread::Builder::new()
            .name("realtime-event-loop".into())
            .spawn(move || {
                info!("实时防护事件处理循环启动");
                while running.load(Ordering::Relaxed) {
                    match event_rx.recv_timeout(std::time::Duration::from_secs(1)) {
                        Ok(event) => {
                            handle_event(&event, &file_scanner, &memory_scanner);
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    }
                }
                info!("实时防护事件处理循环退出");
            })?;

        info!("🛡️ Shield360 实时防护已全面启动");
        Ok(())
    }

    /// 停止实时防护
    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);

        if let Some(ref fs) = self.fs_monitor {
            fs.stop();
        }
        if let Some(ref pw) = self.process_watcher {
            pw.stop();
        }

        info!("🛡️ 实时防护已停止");
    }

    /// 获取事件接收器
    pub fn event_receiver(&self) -> Receiver<SystemEvent> {
        self.event_rx.clone()
    }
}

impl Scanner for RealtimeProtectionEngine {
    fn name(&self) -> &str {
        "Shield360-RealtimeProtection"
    }

    fn version(&self) -> &str {
        "0.1.0"
    }

    fn is_initialized(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }
}

impl RealtimeMonitorCapable for RealtimeProtectionEngine {
    fn start_monitoring(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.start()?)
    }

    fn stop_monitoring(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.stop();
        Ok(())
    }

    fn is_monitoring(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }
}

/// 处理系统事件
fn handle_event(
    event: &SystemEvent,
    file_scanner: &Arc<FileScanEngine>,
    memory_scanner: &Arc<MemoryScanEngine>,
) {
    match event {
        SystemEvent::ThreatDetected(detection) => {
            info!(
                "🔴 威胁告警: [{}] {} | 来源: {:?} | 文件: {:?} | 进程: {:?}",
                format!("{:?}", detection.severity),
                detection.name,
                detection.source,
                detection.file_path,
                detection.process_name,
            );
        }
        SystemEvent::ProcessCreated { pid, name, path, parent_pid } => {
            info!(
                "🟢 新进程: {} (PID:{}) <- 父进程 PID:{} | Path: {}",
                name, pid, parent_pid, path
            );

            // 1. 扫描新进程的可执行文件
            if !path.is_empty() {
                let exe_path = std::path::Path::new(path);
                if exe_path.exists() {
                    match file_scanner.scan_single_file(path) {
                        Ok(result) => {
                            for detection in &result.detections {
                                warn!(
                                    "🛡️ 实时防护 | 新进程文件可疑: {} (PID:{}) -> {} [{:?}]",
                                    name, pid, detection.name, detection.severity
                                );
                            }
                        }
                        Err(e) => {
                            // 某些系统进程文件可能无法读取，不报错
                            tracing::debug!("新进程文件扫描跳过 {} (PID:{}): {}", name, pid, e);
                        }
                    }
                }
            }

            // 2. 扫描新进程的内存（堆栈 + 内存区域）
            match memory_scanner.full_scan_process(*pid) {
                Ok(detections) => {
                    for detection in &detections {
                        warn!(
                            "🛡️ 实时防护 | 新进程内存可疑: {} (PID:{}) -> {} [{:?}]",
                            name, pid, detection.name, detection.severity
                        );
                    }
                }
                Err(e) => {
                    // 很多进程无法读取内存（权限不足等），仅记录 debug
                    tracing::debug!("新进程内存扫描跳过 {} (PID:{}): {}", name, pid, e);
                }
            }
        }
        SystemEvent::ProcessTerminated { pid, name } => {
            info!("🔴 进程退出: {} (PID:{})", name, pid);
        }
        SystemEvent::FileOperation { operation, path, process_pid } => {
            info!(
                "📁 文件操作: {:?} {} (进程: {:?})",
                operation, path, process_pid
            );
        }
        _ => {
            info!("📌 系统事件: {:?}", std::mem::discriminant(event));
        }
    }
}
