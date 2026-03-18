//! 应用状态管理
//!
//! 维护全局的扫描引擎、特征库和防护状态

use anyhow::Result;
use av_core::config::GlobalConfig;
use parking_lot::RwLock;
use scan_manager::manager::ScanManager;
use signature_db::db::SignatureDatabase;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tauri::Emitter;
use tracing::{info, warn, error};

/// 应用全局状态
pub struct AppState {
    /// 全局配置
    pub config: RwLock<GlobalConfig>,
    /// 特征库
    pub sig_db: Arc<SignatureDatabase>,
    /// 扫描管理器
    pub scan_manager: RwLock<Option<ScanManager>>,
    /// 实时防护引擎
    pub protection: RwLock<Option<realtime_protect::protection::RealtimeProtectionEngine>>,
    /// 实时防护是否运行中
    pub protection_running: AtomicBool,
    /// 当前活跃的扫描任务类型集合（支持不同类型并发，同类型互斥）
    pub active_scans: RwLock<HashSet<String>>,
    /// 扫描历史
    pub scan_history: RwLock<Vec<ScanHistoryEntry>>,
    /// 隔离区项目列表
    pub quarantine_items: RwLock<Vec<QuarantineItem>>,
    /// 实时防护事件日志
    pub protection_events: RwLock<Vec<ProtectionEvent>>,
    /// 定期扫描线程是否运行中
    pub periodic_scan_running: AtomicBool,
    /// 当前定期扫描间隔（秒），用于动态调整；0 表示禁用
    pub periodic_scan_interval: AtomicU64,
}

/// 扫描历史记录
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScanHistoryEntry {
    pub id: String,
    pub scan_type: String,
    pub status: String,
    pub files_scanned: u64,
    pub processes_scanned: u64,
    pub threats_found: usize,
    pub duration_secs: f64,
    pub started_at: String,
    pub detections: Vec<ThreatItem>,
    pub errors: Vec<String>,
}

/// 前端展示用的威胁项
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ThreatItem {
    pub id: String,
    pub name: String,
    pub category: String,
    pub severity: String,
    pub source: String,
    pub file_path: Option<String>,
    pub process_id: Option<u32>,
    pub process_name: Option<String>,
    pub description: String,
    pub action: String,
    pub detected_at: String,
}

/// 隔离区项目
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    /// 原始文件路径
    pub original_path: String,
    /// 隔离区中的文件名（加密后的）
    pub quarantine_name: String,
    /// 威胁名称
    pub threat_name: String,
    /// 威胁类别
    pub category: String,
    /// 严重等级
    pub severity: String,
    /// 文件大小（字节）
    pub file_size: u64,
    /// 隔离时间
    pub quarantined_at: String,
}

/// 实时防护事件
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProtectionEvent {
    pub id: String,
    /// 事件类型：threat_blocked / file_scanned / process_blocked
    pub event_type: String,
    /// 事件描述
    pub description: String,
    /// 相关文件路径
    pub file_path: Option<String>,
    /// 相关进程
    pub process_name: Option<String>,
    /// 威胁名（如果是威胁事件）
    pub threat_name: Option<String>,
    /// 采取的操作
    pub action_taken: String,
    /// 事件时间
    pub timestamp: String,
}

impl AppState {
    pub fn new() -> Result<Self> {
        let config = GlobalConfig::default();

        // 确保目录存在
        std::fs::create_dir_all(&config.signature_dir).ok();
        std::fs::create_dir_all(&config.quarantine_dir).ok();
        std::fs::create_dir_all(&config.log_dir).ok();

        // 打开特征库
        let sig_db_path = config.signature_dir.join("shield360.db");
        let sig_db = Arc::new(SignatureDatabase::open(&sig_db_path)?);

        // 创建扫描管理器
        let scan_manager = ScanManager::new(config.clone(), sig_db.clone())?;

        // 加载持久化的历史和隔离区数据
        let scan_history = Self::load_json_data(&config.log_dir.join("scan_history.json"))
            .unwrap_or_default();
        let quarantine_items = Self::load_json_data(&config.quarantine_dir.join("quarantine_index.json"))
            .unwrap_or_default();
        let protection_events: Vec<ProtectionEvent> = Vec::new();

        let periodic_interval = config.memory.periodic_scan_interval;

        Ok(Self {
            config: RwLock::new(config),
            sig_db,
            scan_manager: RwLock::new(Some(scan_manager)),
            protection: RwLock::new(None),
            protection_running: AtomicBool::new(false),
            active_scans: RwLock::new(HashSet::new()),
            scan_history: RwLock::new(scan_history),
            quarantine_items: RwLock::new(quarantine_items),
            protection_events: RwLock::new(protection_events),
            periodic_scan_running: AtomicBool::new(false),
            periodic_scan_interval: AtomicU64::new(periodic_interval),
        })
    }

    /// 尝试启动一个扫描任务（同类型互斥，不同类型可并发）
    /// 返回 true 表示成功启动，false 表示该类型已在进行中
    pub fn try_start_scan(&self, scan_type: &str) -> bool {
        let mut scans = self.active_scans.write();
        if scans.contains(scan_type) {
            false
        } else {
            scans.insert(scan_type.to_string());
            true
        }
    }

    /// 标记某类型的扫描已完成
    pub fn finish_scan(&self, scan_type: &str) {
        let mut scans = self.active_scans.write();
        scans.remove(scan_type);
    }

    /// 检查是否有任何扫描正在进行
    pub fn is_any_scan_running(&self) -> bool {
        !self.active_scans.read().is_empty()
    }

    /// 重建扫描管理器（配置变更后）
    pub fn rebuild_scan_manager(&self) -> Result<()> {
        let config = self.config.read().clone();
        let manager = ScanManager::new(config, self.sig_db.clone())?;
        *self.scan_manager.write() = Some(manager);
        Ok(())
    }

    /// 更新定期扫描间隔（配置变更后调用）
    pub fn update_periodic_interval(&self, new_interval: u64) {
        let old = self.periodic_scan_interval.swap(new_interval, Ordering::Relaxed);
        if old != new_interval {
            if new_interval == 0 {
                info!("定期内存扫描已禁用");
            } else {
                info!("定期内存扫描间隔已更新: {}s -> {}s", old, new_interval);
            }
        }
    }

    /// 启动定期内存扫描后台线程
    /// 该线程会读取 `periodic_scan_interval` 原子变量来决定间隔，
    /// 配置更新时只需修改原子变量，无需重启线程。
    pub fn start_periodic_scan_thread(self: &Arc<Self>, app_handle: tauri::AppHandle) {
        // 避免重复启动
        if self.periodic_scan_running.swap(true, Ordering::Relaxed) {
            warn!("定期扫描线程已在运行，跳过重复启动");
            return;
        }

        let state = Arc::clone(self);
        std::thread::Builder::new()
            .name("periodic-memory-scan".into())
            .spawn(move || {
                info!("🔄 定期内存扫描线程已启动");

                loop {
                    let interval = state.periodic_scan_interval.load(Ordering::Relaxed);

                    // interval == 0 表示禁用，但线程不退出，继续轮询等待
                    if interval == 0 {
                        std::thread::sleep(std::time::Duration::from_secs(5));
                        continue;
                    }

                    // 分段休眠，每 5 秒检查一次间隔是否变更
                    let mut slept = 0u64;
                    loop {
                        let current_interval = state.periodic_scan_interval.load(Ordering::Relaxed);
                        if current_interval == 0 || slept >= current_interval {
                            break;
                        }
                        let sleep_step = std::cmp::min(5, current_interval - slept);
                        std::thread::sleep(std::time::Duration::from_secs(sleep_step));
                        slept += sleep_step;
                    }

                    // 再次检查是否禁用
                    let interval = state.periodic_scan_interval.load(Ordering::Relaxed);
                    if interval == 0 {
                        continue;
                    }

                    info!("⏰ 执行定期内存扫描...");

                    // 通知前端开始被动扫描
                    let _ = app_handle.emit("periodic-scan-started", serde_json::json!({
                        "message": "定期内存扫描已开始"
                    }));

                    let result = {
                        let manager = state.scan_manager.read();
                        if let Some(ref mgr) = *manager {
                            mgr.scan_all_processes()
                        } else {
                            continue;
                        }
                    };

                    match result {
                        Ok(scan_result) => {
                            let threat_count = scan_result.detections.len();
                            let processes = scan_result.processes_scanned;
                            let duration = scan_result.duration_secs;

                            // 记录到扫描历史
                            state.record_scan(&scan_result);

                            // 记录为防护事件
                            let event_desc = if threat_count > 0 {
                                format!(
                                    "定期内存扫描完成: 扫描 {} 个进程，发现 {} 个威胁 ({:.1}s)",
                                    processes, threat_count, duration
                                )
                            } else {
                                format!(
                                    "定期内存扫描完成: 扫描 {} 个进程，未发现异常 ({:.1}s)",
                                    processes, duration
                                )
                            };

                            state.add_protection_event(ProtectionEvent {
                                id: uuid::Uuid::new_v4().to_string(),
                                event_type: "periodic_scan".to_string(),
                                description: event_desc.clone(),
                                file_path: None,
                                process_name: None,
                                threat_name: if threat_count > 0 {
                                    Some(format!("{} 个威胁", threat_count))
                                } else {
                                    None
                                },
                                action_taken: "自动扫描".to_string(),
                                timestamp: chrono::Local::now()
                                    .format("%Y-%m-%d %H:%M:%S")
                                    .to_string(),
                            });

                            // 通知前端
                            let _ = app_handle.emit("periodic-scan-completed", serde_json::json!({
                                "processes_scanned": processes,
                                "threat_count": threat_count,
                                "duration_secs": duration,
                                "message": event_desc,
                            }));

                            if threat_count > 0 {
                                warn!("⚠️ 定期扫描发现 {} 个威胁！", threat_count);
                            } else {
                                info!("✅ 定期内存扫描完成: {} 个进程, 无异常", processes);
                            }
                        }
                        Err(e) => {
                            error!("❌ 定期内存扫描失败: {}", e);
                            let _ = app_handle.emit("periodic-scan-error", serde_json::json!({
                                "error": e.to_string(),
                            }));
                        }
                    }
                }
            })
            .ok();
    }

    /// 从 JSON 文件加载数据
    fn load_json_data<T: serde::de::DeserializeOwned>(path: &PathBuf) -> Option<T> {
        let content = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(&content).ok()
    }

    /// 保存数据到 JSON 文件
    fn save_json_data<T: serde::Serialize>(path: &PathBuf, data: &T) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let json = serde_json::to_string_pretty(data)
            .map_err(|e| anyhow::anyhow!("JSON 序列化失败: {}", e))?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// 持久化扫描历史到磁盘
    pub fn persist_scan_history(&self) {
        let config = self.config.read();
        let history = self.scan_history.read();
        let path = config.log_dir.join("scan_history.json");
        if let Err(e) = Self::save_json_data(&path, &*history) {
            tracing::warn!("保存扫描历史失败: {}", e);
        }
    }

    /// 持久化隔离区索引到磁盘
    pub fn persist_quarantine_index(&self) {
        let config = self.config.read();
        let items = self.quarantine_items.read();
        let path = config.quarantine_dir.join("quarantine_index.json");
        if let Err(e) = Self::save_json_data(&path, &*items) {
            tracing::warn!("保存隔离区索引失败: {}", e);
        }
    }

    /// 隔离文件：将文件移动到隔离区（加密/重命名）
    pub fn quarantine_file(
        &self,
        threat_id: &str,
        file_path: &str,
        threat_name: &str,
        category: &str,
        severity: &str,
    ) -> Result<()> {
        let config = self.config.read();
        let quarantine_dir = config.quarantine_dir.clone();
        drop(config);

        std::fs::create_dir_all(&quarantine_dir)?;

        let source = PathBuf::from(file_path);
        if !source.exists() {
            anyhow::bail!("文件不存在: {}", file_path);
        }

        // 获取文件大小
        let file_size = std::fs::metadata(&source)
            .map(|m| m.len())
            .unwrap_or(0);

        // 隔离区文件名：使用 threat_id + .quarantine 后缀
        let quarantine_name = format!("{}.quarantine", threat_id);
        let dest = quarantine_dir.join(&quarantine_name);

        // 移动文件到隔离区
        std::fs::rename(&source, &dest)
            .or_else(|_| {
                // rename 跨盘符会失败，改用 copy + delete
                std::fs::copy(&source, &dest)?;
                std::fs::remove_file(&source)?;
                Ok::<_, std::io::Error>(())
            })
            .map_err(|e| anyhow::anyhow!("隔离文件失败: {}", e))?;

        // 记录到隔离区索引
        let item = QuarantineItem {
            id: threat_id.to_string(),
            original_path: file_path.to_string(),
            quarantine_name,
            threat_name: threat_name.to_string(),
            category: category.to_string(),
            severity: severity.to_string(),
            file_size,
            quarantined_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        };
        self.quarantine_items.write().push(item);
        self.persist_quarantine_index();

        tracing::info!("🔒 文件已隔离: {} -> {}", file_path, dest.display());
        Ok(())
    }

    /// 从隔离区恢复文件
    pub fn restore_quarantine_file(&self, item_id: &str) -> Result<()> {
        let config = self.config.read();
        let quarantine_dir = config.quarantine_dir.clone();
        drop(config);

        let mut items = self.quarantine_items.write();
        let idx = items.iter().position(|i| i.id == item_id)
            .ok_or_else(|| anyhow::anyhow!("隔离项不存在: {}", item_id))?;

        let item = &items[idx];
        let src = quarantine_dir.join(&item.quarantine_name);
        let dest = PathBuf::from(&item.original_path);

        // 确保目标目录存在
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).ok();
        }

        std::fs::rename(&src, &dest)
            .or_else(|_| {
                std::fs::copy(&src, &dest)?;
                std::fs::remove_file(&src)?;
                Ok::<_, std::io::Error>(())
            })
            .map_err(|e| anyhow::anyhow!("恢复文件失败: {}", e))?;

        tracing::info!("🔓 文件已恢复: {} -> {}", src.display(), dest.display());
        items.remove(idx);
        drop(items);
        self.persist_quarantine_index();
        Ok(())
    }

    /// 永久删除隔离区文件
    pub fn delete_quarantine_file(&self, item_id: &str) -> Result<()> {
        let config = self.config.read();
        let quarantine_dir = config.quarantine_dir.clone();
        drop(config);

        let mut items = self.quarantine_items.write();
        let idx = items.iter().position(|i| i.id == item_id)
            .ok_or_else(|| anyhow::anyhow!("隔离项不存在: {}", item_id))?;

        let item = &items[idx];
        let path = quarantine_dir.join(&item.quarantine_name);

        if path.exists() {
            std::fs::remove_file(&path)
                .map_err(|e| anyhow::anyhow!("删除隔离文件失败: {}", e))?;
        }

        tracing::info!("🗑️ 隔离文件已永久删除: {}", item.original_path);
        items.remove(idx);
        drop(items);
        self.persist_quarantine_index();
        Ok(())
    }

    /// 添加实时防护事件
    pub fn add_protection_event(&self, event: ProtectionEvent) {
        let mut events = self.protection_events.write();
        events.insert(0, event);
        if events.len() > 200 {
            events.truncate(200);
        }
    }

    /// 记录扫描结果到历史
    pub fn record_scan(&self, result: &av_core::scan::ScanResult) {
        let entry = ScanHistoryEntry {
            id: result.task_id.to_string(),
            scan_type: format!("{:?}", result.scan_type),
            status: format!("{:?}", result.status),
            files_scanned: result.files_scanned,
            processes_scanned: result.processes_scanned,
            threats_found: result.detections.len(),
            duration_secs: result.duration_secs,
            started_at: result.started_at.format("%Y-%m-%d %H:%M:%S").to_string(),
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
        };

        let mut history = self.scan_history.write();
        history.insert(0, entry);
        if history.len() > 50 {
            history.truncate(50);
        }
        drop(history);
        self.persist_scan_history();
    }
}
