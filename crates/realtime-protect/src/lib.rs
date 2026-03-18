//! # 实时防护引擎
//!
//! 提供持续的系统防护能力：
//! - 文件系统实时监控（ReadDirectoryChangesW）
//! - 进程创建拦截
//! - 注册表保护
//! - 统一的事件响应

pub mod fs_monitor;
pub mod protection;
