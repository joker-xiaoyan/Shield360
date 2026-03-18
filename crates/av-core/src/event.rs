//! 事件系统
//!
//! 统一的事件总线，用于模块间通信。
//! 参考360杀毒的事件驱动架构。

use crate::threat::{ThreatAction, ThreatDetection};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// 系统事件类型
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SystemEvent {
    /// 威胁检测到
    ThreatDetected(ThreatDetection),

    /// 威胁已处置
    ThreatHandled {
        threat_id: String,
        action: ThreatAction,
        success: bool,
    },

    /// 扫描开始
    ScanStarted {
        task_id: String,
        scan_type: String,
    },

    /// 扫描进度更新
    ScanProgress {
        task_id: String,
        scanned: u64,
        total: Option<u64>,
        current_item: Option<String>,
    },

    /// 扫描完成
    ScanCompleted {
        task_id: String,
        threats_found: usize,
        duration_secs: f64,
    },

    /// 实时防护状态变更
    RealtimeProtectionChanged {
        enabled: bool,
    },

    /// 新进程启动
    ProcessCreated {
        pid: u32,
        name: String,
        path: String,
        parent_pid: u32,
    },

    /// 进程终止
    ProcessTerminated {
        pid: u32,
        name: String,
    },

    /// 文件操作检测
    FileOperation {
        operation: FileOpType,
        path: String,
        process_pid: Option<u32>,
    },

    /// 特征库更新
    SignatureUpdated {
        version: String,
        signatures_count: u64,
    },

    /// 系统状态变更
    SystemStatus {
        message: String,
    },
}

/// 文件操作类型
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum FileOpType {
    Create,
    Modify,
    Delete,
    Rename,
    Execute,
}

/// 带时间戳的事件
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimestampedEvent {
    pub event: SystemEvent,
    pub timestamp: DateTime<Utc>,
}

impl TimestampedEvent {
    pub fn new(event: SystemEvent) -> Self {
        Self {
            event,
            timestamp: Utc::now(),
        }
    }
}

/// 事件回调类型
pub type EventCallback = Box<dyn Fn(&TimestampedEvent) + Send + Sync>;

/// 事件总线
///
/// 支持多个订阅者，线程安全
pub struct EventBus {
    subscribers: parking_lot::RwLock<Vec<EventCallback>>,
}

impl EventBus {
    pub fn new() -> Self {
        Self {
            subscribers: parking_lot::RwLock::new(Vec::new()),
        }
    }

    /// 订阅事件
    pub fn subscribe(&self, callback: EventCallback) {
        self.subscribers.write().push(callback);
    }

    /// 发布事件
    pub fn publish(&self, event: SystemEvent) {
        let timestamped = TimestampedEvent::new(event);
        let subscribers = self.subscribers.read();
        for callback in subscribers.iter() {
            callback(&timestamped);
        }
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

// 手动实现，因为 EventCallback 不能自动 derive Debug
impl std::fmt::Debug for EventBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventBus")
            .field("subscriber_count", &self.subscribers.read().len())
            .finish()
    }
}
