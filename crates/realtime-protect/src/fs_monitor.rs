//! 文件系统实时监控
//!
//! 使用 Windows ReadDirectoryChangesW API 监控文件变化，
//! 对新建/修改的可执行文件自动触发扫描。

use anyhow::Result;
use av_core::event::SystemEvent;
use crossbeam_channel::Sender;
use parking_lot::RwLock;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, error, info, warn};
use windows::Win32::Foundation::*;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::IO::*;

/// 文件系统监控器
pub struct FileSystemMonitor {
    /// 监控路径列表
    watch_paths: Vec<PathBuf>,
    /// 监控的文件扩展名
    monitored_extensions: Vec<String>,
    /// 是否正在运行
    running: Arc<AtomicBool>,
    /// 事件发送通道
    event_tx: Option<Sender<SystemEvent>>,
    /// 文件变更回调（路径, 操作类型）
    file_change_callback: Arc<RwLock<Option<Box<dyn Fn(String, FileChangeType) + Send + Sync>>>>,
}

/// 文件变更类型
#[derive(Debug, Clone, Copy)]
pub enum FileChangeType {
    Created,
    Modified,
    Deleted,
    Renamed,
}

impl FileSystemMonitor {
    pub fn new(
        watch_paths: Vec<PathBuf>,
        monitored_extensions: Vec<String>,
        event_tx: Option<Sender<SystemEvent>>,
    ) -> Self {
        Self {
            watch_paths,
            monitored_extensions,
            running: Arc::new(AtomicBool::new(false)),
            event_tx,
            file_change_callback: Arc::new(RwLock::new(None)),
        }
    }

    /// 设置文件变更回调
    pub fn on_file_change(&self, callback: Box<dyn Fn(String, FileChangeType) + Send + Sync>) {
        *self.file_change_callback.write() = Some(callback);
    }

    /// 启动文件系统监控
    pub fn start(&self) -> Result<()> {
        if self.running.load(Ordering::Relaxed) {
            return Ok(());
        }

        self.running.store(true, Ordering::Relaxed);

        for watch_path in &self.watch_paths {
            let path = watch_path.clone();
            let running = self.running.clone();
            let extensions = self.monitored_extensions.clone();
            let event_tx = self.event_tx.clone();
            let callback = self.file_change_callback.clone();

            std::thread::Builder::new()
                .name(format!("fs-monitor-{}", path.display()))
                .spawn(move || {
                    info!("开始监控目录: {}", path.display());
                    if let Err(e) = watch_directory(&path, &running, &extensions, &event_tx, &callback) {
                        error!("文件系统监控错误 {}: {}", path.display(), e);
                    }
                    info!("停止监控目录: {}", path.display());
                })?;
        }

        info!(
            "文件系统监控已启动: {} 个目录, {} 个扩展名过滤",
            self.watch_paths.len(),
            self.monitored_extensions.len()
        );

        Ok(())
    }

    /// 停止监控
    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        info!("文件系统监控已停止");
    }

    /// 是否正在运行
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }
}

/// 使用 ReadDirectoryChangesW 监控单个目录
fn watch_directory(
    path: &Path,
    running: &AtomicBool,
    extensions: &[String],
    event_tx: &Option<Sender<SystemEvent>>,
    callback: &Arc<RwLock<Option<Box<dyn Fn(String, FileChangeType) + Send + Sync>>>>,
) -> Result<()> {
    unsafe {
        let path_wide: Vec<u16> = path
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let handle = CreateFileW(
            windows::core::PCWSTR(path_wide.as_ptr()),
            FILE_LIST_DIRECTORY.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            None,
        )?;

        if handle.is_invalid() {
            return Err(anyhow::anyhow!("无法打开目录句柄: {}", path.display()));
        }

        let mut buffer = vec![0u8; 64 * 1024]; // 64KB 缓冲区

        while running.load(Ordering::Relaxed) {
            let mut bytes_returned = 0u32;

            let success = ReadDirectoryChangesW(
                handle,
                buffer.as_mut_ptr() as *mut _,
                buffer.len() as u32,
                true, // 递归监控子目录
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_LAST_WRITE
                    | FILE_NOTIFY_CHANGE_CREATION,
                Some(&mut bytes_returned),
                None,
                None,
            );

            if success.is_err() || bytes_returned == 0 {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }

            // 解析通知缓冲区
            let mut offset = 0usize;
            loop {
                if offset + std::mem::size_of::<FILE_NOTIFY_INFORMATION>() > bytes_returned as usize {
                    break;
                }

                let info = &*(buffer.as_ptr().add(offset) as *const FILE_NOTIFY_INFORMATION);
                let name_len = info.FileNameLength as usize / 2;

                if name_len > 0 && offset + 12 + name_len * 2 <= bytes_returned as usize {
                    let name_ptr = (buffer.as_ptr().add(offset + 12)) as *const u16;
                    let name_slice = std::slice::from_raw_parts(name_ptr, name_len);
                    let filename = String::from_utf16_lossy(name_slice);
                    let full_path = path.join(&filename);
                    let full_path_str = full_path.to_string_lossy().to_string();

                    // 检查扩展名过滤
                    let should_process = if extensions.is_empty() {
                        true
                    } else if let Some(ext) = full_path.extension() {
                        let ext_lower = ext.to_string_lossy().to_lowercase();
                        extensions.iter().any(|e| e == &ext_lower)
                    } else {
                        false
                    };

                    if should_process {
                        let change_type = match info.Action {
                            FILE_ACTION_ADDED => FileChangeType::Created,
                            FILE_ACTION_REMOVED => FileChangeType::Deleted,
                            FILE_ACTION_MODIFIED => FileChangeType::Modified,
                            FILE_ACTION_RENAMED_OLD_NAME | FILE_ACTION_RENAMED_NEW_NAME => {
                                FileChangeType::Renamed
                            }
                            _ => FileChangeType::Modified,
                        };

                        debug!("文件变更: {:?} -> {}", change_type, full_path_str);

                        // 发送事件
                        if let Some(tx) = event_tx {
                            let op = match change_type {
                                FileChangeType::Created => av_core::event::FileOpType::Create,
                                FileChangeType::Modified => av_core::event::FileOpType::Modify,
                                FileChangeType::Deleted => av_core::event::FileOpType::Delete,
                                FileChangeType::Renamed => av_core::event::FileOpType::Rename,
                            };
                            let _ = tx.send(SystemEvent::FileOperation {
                                operation: op,
                                path: full_path_str.clone(),
                                process_pid: None,
                            });
                        }

                        // 调用回调
                        if let Some(ref cb) = *callback.read() {
                            cb(full_path_str, change_type);
                        }
                    }
                }

                if info.NextEntryOffset == 0 {
                    break;
                }
                offset += info.NextEntryOffset as usize;
            }
        }

        let _ = CloseHandle(handle);
    }

    Ok(())
}
