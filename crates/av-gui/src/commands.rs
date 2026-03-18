//! Tauri 命令层
//!
//! 暴露给前端调用的所有 IPC 命令

use crate::state::{AppState, ProtectionEvent, QuarantineItem, ScanHistoryEntry, ThreatItem};
use crossbeam_channel;
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, State, Window};
use tracing::info;

// ==================== 数据结构 ====================

#[derive(Debug, Clone, Serialize)]
pub struct SystemStatus {
    pub protection_active: bool,
    pub signature_count: u64,
    pub signature_version: String,
    pub last_scan_time: Option<String>,
    pub threats_blocked: usize,
    pub engine_version: String,
    pub running_processes: usize,
    pub is_scanning: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtectionStatus {
    pub file_monitor: bool,
    pub process_monitor: bool,
    pub memory_scan: bool,
    pub realtime_active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanProgress {
    pub scan_type: String,
    pub status: String,
    pub files_scanned: u64,
    pub processes_scanned: u64,
    pub threats_found: usize,
    pub current_item: Option<String>,
    pub duration_secs: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignatureInfo {
    pub version: String,
    pub total_signatures: u64,
    pub hash_signatures: u64,
    pub pattern_signatures: u64,
    pub last_updated: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigData {
    pub max_file_size_mb: u64,
    pub scan_threads: usize,
    pub heuristic_enabled: bool,
    pub heuristic_sensitivity: u8,
    pub memory_scan_enabled: bool,
    pub max_stack_depth: usize,
    pub suspend_threads: bool,
    pub periodic_scan_interval: u64,
    pub auto_action: String,
    pub file_monitor_enabled: bool,
    pub process_monitor_enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateConfigRequest {
    pub max_file_size_mb: Option<u64>,
    pub scan_threads: Option<usize>,
    pub heuristic_enabled: Option<bool>,
    pub heuristic_sensitivity: Option<u8>,
    pub memory_scan_enabled: Option<bool>,
    pub max_stack_depth: Option<usize>,
    pub periodic_scan_interval: Option<u64>,
    pub auto_action: Option<String>,
    pub file_monitor_enabled: Option<bool>,
    pub process_monitor_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanResultResponse {
    pub success: bool,
    pub scan_type: String,
    pub files_scanned: u64,
    pub processes_scanned: u64,
    pub threats_found: usize,
    pub duration_secs: f64,
    pub detections: Vec<ThreatItem>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreatStatsResponse {
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub quarantined: usize,
}

// ==================== 窗口控制命令 ====================

#[tauri::command]
pub fn window_minimize(window: Window) {
    window.minimize().ok();
}

#[tauri::command]
pub fn window_maximize(window: Window) {
    if window.is_maximized().unwrap_or(false) {
        window.unmaximize().ok();
    } else {
        window.maximize().ok();
    }
}

#[tauri::command]
pub fn window_close(window: Window) {
    window.close().ok();
}

// ==================== 系统状态命令 ====================

#[tauri::command]
pub fn get_system_status(state: State<'_, Arc<AppState>>) -> Result<SystemStatus, String> {
    let history = state.scan_history.read();
    let last_scan_time = history.first().map(|h| h.started_at.clone());
    let threats_blocked: usize = history.iter().map(|h| h.threats_found).sum();

    let running_processes = process_monitor::enumerator::enumerate_processes()
        .map(|p| p.len())
        .unwrap_or(0);

    let sig_info = state.sig_db.get_info();

    Ok(SystemStatus {
        protection_active: state.protection_running.load(Ordering::Relaxed),
        signature_count: sig_info.total_signatures,
        signature_version: sig_info.version.clone(),
        last_scan_time,
        threats_blocked,
        engine_version: "0.1.0".into(),
        running_processes,
        is_scanning: state.is_any_scan_running(),
    })
}

#[tauri::command]
pub fn get_protection_status(state: State<'_, Arc<AppState>>) -> Result<ProtectionStatus, String> {
    let config = state.config.read();
    Ok(ProtectionStatus {
        file_monitor: config.realtime.file_monitor_enabled,
        process_monitor: config.realtime.process_monitor_enabled,
        memory_scan: config.memory.enabled,
        realtime_active: state.protection_running.load(Ordering::Relaxed),
    })
}

// ==================== 扫描命令 ====================

#[tauri::command]
pub fn start_quick_scan(
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Result<(), String> {
    let scan_type_key = "QuickScan";
    if !state.try_start_scan(scan_type_key) {
        return Err("快速扫描已在进行中".into());
    }

    // 发送扫描开始事件
    app.emit("scan-started", serde_json::json!({"type": scan_type_key}))
        .ok();

    // 在后台线程执行扫描，不阻塞 UI
    let state_clone = state.inner().clone();
    let app_clone = app.clone();
    let scan_type_owned = scan_type_key.to_string();

    std::thread::spawn(move || {
        // 创建进度通道
        let (progress_tx, progress_rx) = crossbeam_channel::unbounded::<(u64, Option<u64>, String)>();

        // 启动进度上报线程
        let app_progress = app_clone.clone();
        let st = scan_type_owned.clone();
        let progress_thread = std::thread::spawn(move || {
            while let Ok((scanned, total, current_file)) = progress_rx.recv() {
                // 通过 Tauri 事件推送进度到前端，携带 scan_type
                let _ = app_progress.emit("scan-progress", serde_json::json!({
                    "scan_type": st,
                    "scanned": scanned,
                    "total": total,
                    "current_file": current_file,
                }));
            }
        });

        let result = {
            let manager = state_clone.scan_manager.read();
            if let Some(ref mgr) = *manager {
                mgr.quick_scan_with_progress(Some(progress_tx))
                    .map_err(|e| e.to_string())
            } else {
                Err("扫描管理器未初始化".into())
            }
        };

        // 等待进度线程结束
        let _ = progress_thread.join();

        state_clone.finish_scan(&scan_type_owned);

        match result {
            Ok(scan_result) => {
                state_clone.record_scan(&scan_result);
                let mut response = build_scan_response(&scan_result);
                response.scan_type = scan_type_owned;
                app_clone.emit("scan-completed", &response).ok();
            }
            Err(e) => {
                app_clone.emit("scan-error", serde_json::json!({
                    "scan_type": scan_type_owned,
                    "error": e,
                })).ok();
            }
        }
    });

    Ok(())
}

#[tauri::command]
pub fn start_full_scan(
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Result<(), String> {
    let scan_type_key = "FullScan";
    if !state.try_start_scan(scan_type_key) {
        return Err("全盘扫描已在进行中".into());
    }

    app.emit("scan-started", serde_json::json!({"type": scan_type_key}))
        .ok();

    let state_clone = state.inner().clone();
    let app_clone = app.clone();
    let scan_type_owned = scan_type_key.to_string();

    std::thread::spawn(move || {
        let (progress_tx, progress_rx) = crossbeam_channel::unbounded::<(u64, Option<u64>, String)>();

        let app_progress = app_clone.clone();
        let st = scan_type_owned.clone();
        let progress_thread = std::thread::spawn(move || {
            while let Ok((scanned, total, current_file)) = progress_rx.recv() {
                let _ = app_progress.emit("scan-progress", serde_json::json!({
                    "scan_type": st,
                    "scanned": scanned,
                    "total": total,
                    "current_file": current_file,
                }));
            }
        });

        let result = {
            let manager = state_clone.scan_manager.read();
            if let Some(ref mgr) = *manager {
                mgr.full_scan_with_progress(Some(progress_tx))
                    .map_err(|e| e.to_string())
            } else {
                Err("扫描管理器未初始化".into())
            }
        };

        let _ = progress_thread.join();
        state_clone.finish_scan(&scan_type_owned);

        match result {
            Ok(scan_result) => {
                state_clone.record_scan(&scan_result);
                let mut response = build_scan_response(&scan_result);
                response.scan_type = scan_type_owned;
                app_clone.emit("scan-completed", &response).ok();
            }
            Err(e) => {
                app_clone.emit("scan-error", serde_json::json!({
                    "scan_type": scan_type_owned,
                    "error": e,
                })).ok();
            }
        }
    });

    Ok(())
}

#[tauri::command]
pub fn scan_file(
    path: String,
    state: State<'_, Arc<AppState>>,
) -> Result<ScanResultResponse, String> {
    let manager = state.scan_manager.read();
    if let Some(ref mgr) = *manager {
        let result = mgr.scan_file(&path).map_err(|e| e.to_string())?;
        state.record_scan(&result);
        Ok(build_scan_response(&result))
    } else {
        Err("扫描管理器未初始化".into())
    }
}

#[tauri::command]
pub fn scan_directory(
    path: String,
    state: State<'_, Arc<AppState>>,
) -> Result<ScanResultResponse, String> {
    let manager = state.scan_manager.read();
    if let Some(ref mgr) = *manager {
        let result = mgr.scan_directory(&path).map_err(|e| e.to_string())?;
        state.record_scan(&result);
        Ok(build_scan_response(&result))
    } else {
        Err("扫描管理器未初始化".into())
    }
}

#[tauri::command]
pub fn scan_process(
    pid: u32,
    state: State<'_, Arc<AppState>>,
) -> Result<ScanResultResponse, String> {
    let manager = state.scan_manager.read();
    if let Some(ref mgr) = *manager {
        let result = mgr.scan_process(pid).map_err(|e| e.to_string())?;
        state.record_scan(&result);
        Ok(build_scan_response(&result))
    } else {
        Err("扫描管理器未初始化".into())
    }
}

#[tauri::command]
pub fn scan_all_processes(
    state: State<'_, Arc<AppState>>,
    app: AppHandle,
) -> Result<(), String> {
    let scan_type_key = "ProcessScan";
    if !state.try_start_scan(scan_type_key) {
        return Err("进程扫描已在进行中".into());
    }

    app.emit(
        "scan-started",
        serde_json::json!({"type": scan_type_key}),
    )
    .ok();

    let state_clone = state.inner().clone();
    let app_clone = app.clone();
    let scan_type_owned = scan_type_key.to_string();

    std::thread::spawn(move || {
        // 创建进度通道
        let (progress_tx, progress_rx) = crossbeam_channel::unbounded::<(u64, Option<u64>, String)>();

        // 启动进度上报线程
        let app_progress = app_clone.clone();
        let st = scan_type_owned.clone();
        let progress_thread = std::thread::spawn(move || {
            while let Ok((scanned, total, current_file)) = progress_rx.recv() {
                let _ = app_progress.emit("scan-progress", serde_json::json!({
                    "scan_type": st,
                    "scanned": scanned,
                    "total": total,
                    "current_file": current_file,
                }));
            }
        });

        let result = {
            let manager = state_clone.scan_manager.read();
            if let Some(ref mgr) = *manager {
                mgr.scan_all_processes_with_progress(Some(progress_tx))
                    .map_err(|e| e.to_string())
            } else {
                Err("扫描管理器未初始化".into())
            }
        };

        // 等待进度线程结束
        let _ = progress_thread.join();

        state_clone.finish_scan(&scan_type_owned);

        match result {
            Ok(scan_result) => {
                state_clone.record_scan(&scan_result);
                let mut response = build_scan_response(&scan_result);
                response.scan_type = scan_type_owned;
                app_clone.emit("scan-completed", &response).ok();
            }
            Err(e) => {
                app_clone.emit("scan-error", serde_json::json!({
                    "scan_type": scan_type_owned,
                    "error": e,
                })).ok();
            }
        }
    });

    Ok(())
}

#[tauri::command]
pub fn cancel_scan(scan_type: Option<String>, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    if let Some(st) = scan_type {
        state.finish_scan(&st);
        info!("扫描已取消: {}", st);
    } else {
        // 不传类型时取消所有
        let mut scans = state.active_scans.write();
        scans.clear();
        info!("所有扫描已取消");
    }
    Ok(())
}

// ==================== 实时防护命令 ====================

#[tauri::command]
pub fn toggle_realtime_protection(
    enable: bool,
    state: State<'_, Arc<AppState>>,
) -> Result<bool, String> {
    if enable {
        if state.protection_running.load(Ordering::Relaxed) {
            return Ok(true);
        }

        let config = state.config.read().clone();
        let sig_db = state.sig_db.clone();

        match realtime_protect::protection::RealtimeProtectionEngine::new(&config, sig_db) {
            Ok(engine) => match engine.start() {
                Ok(()) => {
                    *state.protection.write() = Some(engine);
                    state.protection_running.store(true, Ordering::Relaxed);
                    info!("实时防护已启动");
                    Ok(true)
                }
                Err(e) => Err(format!("启动实时防护失败: {}", e)),
            },
            Err(e) => Err(format!("创建防护引擎失败: {}", e)),
        }
    } else {
        let mut protection = state.protection.write();
        if let Some(ref engine) = *protection {
            engine.stop();
        }
        *protection = None;
        state.protection_running.store(false, Ordering::Relaxed);
        info!("实时防护已停止");
        Ok(false)
    }
}

// ==================== 历史与统计命令 ====================

#[tauri::command]
pub fn get_scan_history(state: State<'_, Arc<AppState>>) -> Result<Vec<ScanHistoryEntry>, String> {
    Ok(state.scan_history.read().clone())
}

#[tauri::command]
pub fn get_threat_stats(state: State<'_, Arc<AppState>>) -> Result<ThreatStatsResponse, String> {
    let history = state.scan_history.read();
    let mut stats = ThreatStatsResponse {
        total: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        quarantined: 0,
    };

    for entry in history.iter() {
        for detection in &entry.detections {
            stats.total += 1;
            match detection.severity.as_str() {
                "Critical" => stats.critical += 1,
                "High" => stats.high += 1,
                "Medium" => stats.medium += 1,
                "Low" => stats.low += 1,
                _ => {}
            }
        }
    }

    Ok(stats)
}

// ==================== 特征库命令 ====================

#[tauri::command]
pub fn get_signature_info(state: State<'_, Arc<AppState>>) -> Result<SignatureInfo, String> {
    let info = state.sig_db.get_info();
    Ok(SignatureInfo {
        version: info.version.clone(),
        total_signatures: info.total_signatures,
        hash_signatures: info.hash_signatures,
        pattern_signatures: info.pattern_signatures,
        last_updated: info.last_updated.format("%Y-%m-%d %H:%M:%S").to_string(),
    })
}

#[tauri::command]
pub fn import_signatures(
    file_path: String,
    state: State<'_, Arc<AppState>>,
) -> Result<u64, String> {
    let content = std::fs::read_to_string(&file_path).map_err(|e| e.to_string())?;
    let mut entries = Vec::new();

    for (i, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() >= 2 {
            entries.push((
                format!("IMPORT-{:06}", i),
                parts[0].trim().to_string(),
                parts[1].trim().to_string(),
            ));
        }
    }

    let count = state
        .sig_db
        .batch_import_hashes(&entries)
        .map_err(|e| e.to_string())?;
    Ok(count as u64)
}

#[tauri::command]
pub fn add_hash_signature(
    name: String,
    hash: String,
    category: String,
    severity: String,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    let id = format!(
        "MANUAL-{}",
        uuid::Uuid::new_v4()
            .to_string()
            .split('-')
            .next()
            .unwrap()
    );
    state
        .sig_db
        .add_hash_signature(&id, &name, "sha256", &hash, &category, &severity, "")
        .map_err(|e| e.to_string())?;
    Ok(())
}

// ==================== 配置命令 ====================

#[tauri::command]
pub fn get_config(state: State<'_, Arc<AppState>>) -> Result<ConfigData, String> {
    let config = state.config.read();
    Ok(ConfigData {
        max_file_size_mb: config.scan.max_file_size / (1024 * 1024),
        scan_threads: config.scan.scan_threads,
        heuristic_enabled: config.scan.heuristic_enabled,
        heuristic_sensitivity: config.scan.heuristic_sensitivity,
        memory_scan_enabled: config.memory.enabled,
        max_stack_depth: config.memory.max_stack_depth,
        suspend_threads: config.memory.suspend_threads,
        periodic_scan_interval: config.memory.periodic_scan_interval,
        auto_action: format!("{:?}", config.realtime.auto_action),
        file_monitor_enabled: config.realtime.file_monitor_enabled,
        process_monitor_enabled: config.realtime.process_monitor_enabled,
    })
}

#[tauri::command]
pub fn update_config(
    req: UpdateConfigRequest,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    let mut config = state.config.write();

    if let Some(v) = req.max_file_size_mb {
        config.scan.max_file_size = v * 1024 * 1024;
    }
    if let Some(v) = req.scan_threads {
        config.scan.scan_threads = v;
    }
    if let Some(v) = req.heuristic_enabled {
        config.scan.heuristic_enabled = v;
    }
    if let Some(v) = req.heuristic_sensitivity {
        config.scan.heuristic_sensitivity = v;
    }
    if let Some(v) = req.memory_scan_enabled {
        config.memory.enabled = v;
    }
    if let Some(v) = req.max_stack_depth {
        config.memory.max_stack_depth = v;
    }
    if let Some(v) = req.periodic_scan_interval {
        config.memory.periodic_scan_interval = v;
    }
    if let Some(ref v) = req.auto_action {
        config.realtime.auto_action = match v.as_str() {
            "AlertOnly" => av_core::config::AutoActionPolicy::AlertOnly,
            "Quarantine" => av_core::config::AutoActionPolicy::Quarantine,
            "Delete" => av_core::config::AutoActionPolicy::Delete,
            "Block" => av_core::config::AutoActionPolicy::Block,
            _ => av_core::config::AutoActionPolicy::AskUser,
        };
    }
    if let Some(v) = req.file_monitor_enabled {
        config.realtime.file_monitor_enabled = v;
    }
    if let Some(v) = req.process_monitor_enabled {
        config.realtime.process_monitor_enabled = v;
    }

    drop(config);

    // 同步更新定期扫描间隔（无需重启线程，原子变量即时生效）
    if let Some(v) = req.periodic_scan_interval {
        state.update_periodic_interval(v);
    }

    // 重建扫描管理器
    state.rebuild_scan_manager().map_err(|e| e.to_string())?;

    info!("配置已更新");
    Ok(())
}

// ==================== 进程列表 ====================

#[tauri::command]
pub fn get_process_list() -> Result<Vec<ProcessInfo>, String> {
    let processes =
        process_monitor::enumerator::enumerate_processes().map_err(|e| e.to_string())?;

    Ok(processes
        .into_iter()
        .map(|p| ProcessInfo {
            pid: p.pid,
            name: p.name.clone(),
            path: p.exe_path.clone(),
        })
        .collect())
}

// ==================== 威胁处置命令 ====================

#[tauri::command]
pub fn quarantine_threat(threat_id: String, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    // 在历史记录中查找威胁的详细信息
    let history = state.scan_history.read();
    let mut file_path = None;
    let mut threat_name = String::new();
    let mut category = String::new();
    let mut severity = String::new();

    for entry in history.iter() {
        if let Some(detection) = entry.detections.iter().find(|d| d.id == threat_id) {
            file_path = detection.file_path.clone();
            threat_name = detection.name.clone();
            category = detection.category.clone();
            severity = detection.severity.clone();
            break;
        }
    }
    drop(history);

    if let Some(path) = file_path {
        state.quarantine_file(&threat_id, &path, &threat_name, &category, &severity)
            .map_err(|e| e.to_string())?;
        info!("隔离威胁: {} -> {}", threat_id, path);
        Ok(())
    } else {
        Err("未找到威胁关联的文件路径".into())
    }
}

#[tauri::command]
pub fn delete_threat(threat_id: String, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    // 在历史记录中查找文件路径
    let history = state.scan_history.read();
    let mut file_path = None;
    for entry in history.iter() {
        if let Some(detection) = entry.detections.iter().find(|d| d.id == threat_id) {
            file_path = detection.file_path.clone();
            break;
        }
    }
    drop(history);

    if let Some(path) = file_path {
        let p = std::path::Path::new(&path);
        if p.exists() {
            std::fs::remove_file(p).map_err(|e| format!("删除文件失败: {}", e))?;
        }
        info!("删除威胁文件: {} ({})", threat_id, path);
        Ok(())
    } else {
        Err("未找到威胁关联的文件路径".into())
    }
}

#[tauri::command]
pub fn ignore_threat(threat_id: String, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    // 找到文件路径并加入白名单
    let history = state.scan_history.read();
    let mut file_path = None;
    for entry in history.iter() {
        if let Some(detection) = entry.detections.iter().find(|d| d.id == threat_id) {
            file_path = detection.file_path.clone();
            break;
        }
    }
    drop(history);

    if let Some(path) = file_path {
        let mut config = state.config.write();
        if !config.whitelist.file_paths.contains(&path) {
            config.whitelist.file_paths.push(path.clone());
        }
        info!("忽略威胁并加入白名单: {} -> {}", threat_id, path);
        Ok(())
    } else {
        info!("忽略威胁: {}", threat_id);
        Ok(())
    }
}

// ==================== 隔离区管理命令 ====================

#[tauri::command]
pub fn get_quarantine_list(state: State<'_, Arc<AppState>>) -> Result<Vec<QuarantineItem>, String> {
    Ok(state.quarantine_items.read().clone())
}

#[tauri::command]
pub fn restore_quarantine(item_id: String, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    state.restore_quarantine_file(&item_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_quarantine(item_id: String, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    state.delete_quarantine_file(&item_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn clear_quarantine(state: State<'_, Arc<AppState>>) -> Result<usize, String> {
    let items = state.quarantine_items.read().clone();
    let count = items.len();
    for item in &items {
        let _ = state.delete_quarantine_file(&item.id);
    }
    Ok(count)
}

// ==================== 白名单管理命令 ====================

#[derive(Debug, Clone, Serialize)]
pub struct WhitelistData {
    pub file_paths: Vec<String>,
    pub file_hashes: Vec<String>,
    pub process_names: Vec<String>,
    pub excluded_dirs: Vec<String>,
}

#[tauri::command]
pub fn get_whitelist(state: State<'_, Arc<AppState>>) -> Result<WhitelistData, String> {
    let config = state.config.read();
    Ok(WhitelistData {
        file_paths: config.whitelist.file_paths.clone(),
        file_hashes: config.whitelist.file_hashes.clone(),
        process_names: config.whitelist.process_names.clone(),
        excluded_dirs: config.whitelist.excluded_dirs.clone(),
    })
}

#[tauri::command]
pub fn add_whitelist_path(path: String, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    let mut config = state.config.write();
    if !config.whitelist.file_paths.contains(&path) {
        config.whitelist.file_paths.push(path.clone());
        info!("添加白名单文件: {}", path);
    }
    Ok(())
}

#[tauri::command]
pub fn add_whitelist_dir(dir: String, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    let mut config = state.config.write();
    if !config.whitelist.excluded_dirs.contains(&dir) {
        config.whitelist.excluded_dirs.push(dir.clone());
        info!("添加白名单目录: {}", dir);
    }
    Ok(())
}

#[tauri::command]
pub fn add_whitelist_process(name: String, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    let mut config = state.config.write();
    if !config.whitelist.process_names.contains(&name) {
        config.whitelist.process_names.push(name.clone());
        info!("添加白名单进程: {}", name);
    }
    Ok(())
}

#[tauri::command]
pub fn remove_whitelist_item(
    item_type: String,
    value: String,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    let mut config = state.config.write();
    match item_type.as_str() {
        "file" => config.whitelist.file_paths.retain(|p| p != &value),
        "dir" => config.whitelist.excluded_dirs.retain(|d| d != &value),
        "process" => config.whitelist.process_names.retain(|n| n != &value),
        "hash" => config.whitelist.file_hashes.retain(|h| h != &value),
        _ => return Err(format!("未知的白名单类型: {}", item_type)),
    }
    info!("移除白名单 {}: {}", item_type, value);
    Ok(())
}

// ==================== 实时防护事件日志 ====================

#[tauri::command]
pub fn get_protection_events(state: State<'_, Arc<AppState>>) -> Result<Vec<ProtectionEvent>, String> {
    Ok(state.protection_events.read().clone())
}

// ==================== 系统启动项管理 ====================

#[derive(Debug, Clone, Serialize)]
pub struct StartupItem {
    pub name: String,
    pub path: String,
    pub location: String,  // "Registry" / "StartupFolder" / "ScheduledTask"
    pub enabled: bool,
    pub publisher: Option<String>,
}

#[tauri::command]
pub fn get_startup_items() -> Result<Vec<StartupItem>, String> {
    let mut items = Vec::new();

    // 从注册表读取启动项 (HKCU\...\Run)
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;

        // 使用 reg query 获取启动项
        let locations = [
            (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "用户启动项"),
            (r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", "系统启动项"),
        ];

        for (key, label) in locations {
            if let Ok(output) = Command::new("reg")
                .args(["query", key])
                .output()
            {
                let stdout = String::from_utf8_lossy(&output.stdout);
                for line in stdout.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with("HKEY_") {
                        continue;
                    }

                    // 格式: "名称    REG_SZ    值"
                    let parts: Vec<&str> = line.splitn(3, "    ").collect();
                    if parts.len() >= 3 {
                        let name = parts[0].trim().to_string();
                        let path = parts[2].trim().to_string();
                        items.push(StartupItem {
                            name,
                            path,
                            location: label.to_string(),
                            enabled: true,
                            publisher: None,
                        });
                    }
                }
            }
        }

        // 获取用户启动文件夹的项
        if let Ok(userprofile) = std::env::var("USERPROFILE") {
            let startup_folder = format!(
                r"{}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
                userprofile
            );
            if let Ok(entries) = std::fs::read_dir(&startup_folder) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        items.push(StartupItem {
                            name: name.to_string(),
                            path: entry.path().to_string_lossy().to_string(),
                            location: "启动文件夹".to_string(),
                            enabled: true,
                            publisher: None,
                        });
                    }
                }
            }
        }
    }

    Ok(items)
}

// ==================== 辅助函数 ====================

fn build_scan_response(result: &av_core::scan::ScanResult) -> ScanResultResponse {
    ScanResultResponse {
        success: result.status == av_core::scan::ScanStatus::Completed,
        scan_type: format!("{:?}", result.scan_type),
        files_scanned: result.files_scanned,
        processes_scanned: result.processes_scanned,
        threats_found: result.detections.len(),
        duration_secs: result.duration_secs,
        detections: result
            .detections
            .iter()
            .map(|d| ThreatItem {
                id: d.id.to_string(),
                name: d.name.clone(),
                category: format!("{:?}", d.category),
                severity: format!("{:?}", d.severity),
                source: format!("{:?}", d.source),
                file_path: d.file_path.clone(),
                process_id: d.process_id,
                process_name: d.process_name.clone(),
                description: d.description.clone(),
                action: format!("{:?}", d.recommended_action),
                detected_at: d.detected_at.format("%Y-%m-%d %H:%M:%S").to_string(),
            })
            .collect(),
        errors: result.errors.clone(),
    }
}
