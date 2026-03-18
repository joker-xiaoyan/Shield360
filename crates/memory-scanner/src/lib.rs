//! # 内存扫描引擎
//!
//! 集成 StackCheck 进行内存级威胁检测：
//! - 堆栈扫描（Shellcode注入、VEH/SEH劫持、堆栈欺骗）
//! - 进程内存区域扫描
//! - 可疑内存分配检测（RWX 页面）
//! - 注入代码检测

pub mod stack_scanner;
pub mod region_scanner;
pub mod engine;
