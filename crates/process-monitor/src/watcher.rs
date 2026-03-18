//! 进程活动监视器
//!
//! 通过轮询方式监控进程的创建和终止
//! （生产环境可升级为 ETW 或 minifilter 驱动）

use anyhow::Result;
use av_core::event::{FileOpType, SystemEvent};
use crossbeam_channel::Sender;
use dashmap::DashMap;
use parking_lot::RwLock;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, error, info, warn};

use crate::enumerator;

/// 进程监视器
pub struct ProcessWatcher {
    /// 是否正在运行
    running: Arc<AtomicBool>,
    /// 已知进程集合 (PID -> 进程名)
    known_processes: Arc<DashMap<u32, String>>,
    /// 事件发送通道
    event_tx: Option<Sender<SystemEvent>>,
    /// 轮询间隔
    poll_interval: Duration,
    /// 监控线程句柄
    thread_handle: RwLock<Option<std::thread::JoinHandle<()>>>,
}

impl ProcessWatcher {
    pub fn new(event_tx: Option<Sender<SystemEvent>>) -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            known_processes: Arc::new(DashMap::new()),
            event_tx,
            poll_interval: Duration::from_millis(500),
            thread_handle: RwLock::new(None),
        }
    }

    /// 设置轮询间隔
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// 启动进程监控
    pub fn start(&self) -> Result<()> {
        if self.running.load(Ordering::Relaxed) {
            return Ok(());
        }

        // 初始化已知进程列表
        if let Ok(processes) = enumerator::enumerate_processes() {
            for p in processes {
                self.known_processes.insert(p.pid, p.name);
            }
            info!("进程监控初始化: 已知 {} 个进程", self.known_processes.len());
        }

        self.running.store(true, Ordering::Relaxed);

        let running = self.running.clone();
        let known = self.known_processes.clone();
        let event_tx = self.event_tx.clone();
        let interval = self.poll_interval;

        let handle = std::thread::Builder::new()
            .name("process-watcher".into())
            .spawn(move || {
                info!("进程监控线程启动");

                while running.load(Ordering::Relaxed) {
                    if let Err(e) = poll_process_changes(&known, &event_tx) {
                        warn!("进程轮询出错: {}", e);
                    }
                    std::thread::sleep(interval);
                }

                info!("进程监控线程退出");
            })?;

        *self.thread_handle.write() = Some(handle);
        Ok(())
    }

    /// 停止进程监控
    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        info!("进程监控已停止");
    }

    /// 是否正在运行
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    /// 获取当前已知进程列表
    pub fn get_known_processes(&self) -> Vec<(u32, String)> {
        self.known_processes
            .iter()
            .map(|entry| (*entry.key(), entry.value().clone()))
            .collect()
    }
}

/// 轮询进程变化
fn poll_process_changes(
    known: &DashMap<u32, String>,
    event_tx: &Option<Sender<SystemEvent>>,
) -> Result<()> {
    let current_processes = enumerator::enumerate_processes()?;

    // 构建当前进程 PID 集合
    let current_pids: HashSet<u32> = current_processes.iter().map(|p| p.pid).collect();

    // 检测新进程
    for proc in &current_processes {
        if !known.contains_key(&proc.pid) {
            debug!(
                "🟢 新进程: PID={} Name={} Path={:?}",
                proc.pid, proc.name, proc.exe_path
            );

            known.insert(proc.pid, proc.name.clone());

            if let Some(tx) = event_tx {
                let _ = tx.send(SystemEvent::ProcessCreated {
                    pid: proc.pid,
                    name: proc.name.clone(),
                    path: proc.exe_path.clone().unwrap_or_default(),
                    parent_pid: proc.parent_pid,
                });
            }
        }
    }

    // 检测终止的进程
    let terminated: Vec<(u32, String)> = known
        .iter()
        .filter(|entry| !current_pids.contains(entry.key()))
        .map(|entry| (*entry.key(), entry.value().clone()))
        .collect();

    for (pid, name) in terminated {
        debug!("🔴 进程终止: PID={} Name={}", pid, name);
        known.remove(&pid);

        if let Some(tx) = event_tx {
            let _ = tx.send(SystemEvent::ProcessTerminated { pid, name });
        }
    }

    Ok(())
}

impl Drop for ProcessWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}
