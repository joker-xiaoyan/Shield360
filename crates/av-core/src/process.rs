//! 进程信息收集工具

use serde::{Deserialize, Serialize};

/// 进程信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// 进程 ID
    pub pid: u32,
    /// 父进程 ID
    pub parent_pid: u32,
    /// 进程名
    pub name: String,
    /// 可执行文件完整路径
    pub exe_path: Option<String>,
    /// 命令行参数
    pub command_line: Option<String>,
    /// 加载的模块/DLL列表
    pub modules: Vec<ModuleInfo>,
    /// 线程数
    pub thread_count: u32,
    /// 进程创建时间
    pub create_time: Option<u64>,
    /// 内存使用量 (bytes)
    pub memory_usage: u64,
    /// 是否是系统进程
    pub is_system: bool,
    /// 进程签名信息
    pub signature: Option<SignatureInfo>,
}

/// 模块(DLL)信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleInfo {
    /// 模块名
    pub name: String,
    /// 模块完整路径
    pub path: String,
    /// 基地址
    pub base_address: u64,
    /// 大小
    pub size: u32,
}

/// 签名验证信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureInfo {
    /// 是否已签名
    pub is_signed: bool,
    /// 签名者
    pub signer: Option<String>,
    /// 签名是否有效
    pub is_valid: bool,
    /// 签名详情
    pub details: Option<String>,
}

/// 进程树节点
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessTreeNode {
    pub process: ProcessInfo,
    pub children: Vec<ProcessTreeNode>,
}
