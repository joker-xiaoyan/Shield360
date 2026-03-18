//! # Shield360 Windows 服务守护进程
//!
//! 作为 Windows 服务运行，提供持续的后台防护。
//! 可通过 `sc create` 注册为系统服务。

use anyhow::Result;
use av_core::config::GlobalConfig;
use realtime_protect::protection::RealtimeProtectionEngine;
use signature_db::db::SignatureDatabase;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::{error, info};

static RUNNING: AtomicBool = AtomicBool::new(true);

fn main() -> Result<()> {
    // 初始化日志
    let config = GlobalConfig::default();
    std::fs::create_dir_all(&config.log_dir).ok();
    std::fs::create_dir_all(&config.signature_dir).ok();

    // 使用文件日志
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .with_target(false)
        .init();

    info!("🛡️ Shield360 服务启动");

    // 打开特征库
    let sig_db_path = config.signature_dir.join("shield360.db");
    let sig_db = Arc::new(SignatureDatabase::open(&sig_db_path)?);
    info!("特征库已加载: {} 条签名", sig_db.signature_count());

    // 创建实时防护引擎
    let protection = RealtimeProtectionEngine::new(&config, sig_db.clone())?;

    // 启动实时防护
    protection.start()?;
    info!("🛡️ 实时防护已启动");

    // 定期内存扫描
    let memory_scan_interval = config.memory.periodic_scan_interval;
    if memory_scan_interval > 0 {
        let sig_db_clone = sig_db.clone();
        let config_clone = config.clone();

        std::thread::Builder::new()
            .name("periodic-memory-scan".into())
            .spawn(move || {
                info!("定期内存扫描线程启动 (间隔: {}s)", memory_scan_interval);
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(memory_scan_interval));

                    if !RUNNING.load(Ordering::Relaxed) {
                        break;
                    }

                    info!("执行定期内存扫描...");
                    let scanner = memory_scanner::engine::MemoryScanEngine::new(
                        config_clone.memory.max_stack_depth,
                        config_clone.memory.suspend_threads,
                        config_clone.memory.scan_system_processes,
                    );

                    match scanner.scan_all_processes() {
                        Ok(detections) => {
                            if detections.is_empty() {
                                info!("定期内存扫描完成: 未发现异常");
                            } else {
                                for detection in &detections {
                                    info!(
                                        "🔴 内存威胁: {} | {:?} | {:?}",
                                        detection.name, detection.severity, detection.source
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            error!("定期内存扫描失败: {}", e);
                        }
                    }
                }
            })?;
    }

    // 主线程等待（服务模式）
    info!("Shield360 服务正在运行...");

    // 在控制台模式下等待 Ctrl+C
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
        if !RUNNING.load(Ordering::Relaxed) {
            break;
        }
    }

    // 清理
    protection.stop();
    info!("🛡️ Shield360 服务已停止");

    Ok(())
}
