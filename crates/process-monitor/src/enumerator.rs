//! 进程枚举器
//!
//! 使用 Windows API 枚举系统中所有运行的进程和模块

use anyhow::Result;
use av_core::process::{ModuleInfo, ProcessInfo};
use tracing::{debug, warn};
use windows::Win32::Foundation::*;
use windows::Win32::System::Diagnostics::ToolHelp::*;
use windows::Win32::System::Threading::*;
use windows::Win32::System::ProcessStatus::*;

/// 枚举所有运行中的进程
pub fn enumerate_processes() -> Result<Vec<ProcessInfo>> {
    let mut processes = Vec::new();

    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?;
        if snapshot.is_invalid() {
            return Err(anyhow::anyhow!("创建进程快照失败"));
        }

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let name = String::from_utf16_lossy(
                    &entry.szExeFile[..entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len())]
                );

                let pid = entry.th32ProcessID;
                let parent_pid = entry.th32ParentProcessID;
                let thread_count = entry.cntThreads;

                let mut process_info = ProcessInfo {
                    pid,
                    parent_pid,
                    name: name.clone(),
                    exe_path: None,
                    command_line: None,
                    modules: Vec::new(),
                    thread_count,
                    create_time: None,
                    memory_usage: 0,
                    is_system: pid < 10,
                    signature: None,
                };

                // 尝试获取进程详细信息
                if let Ok(handle) = OpenProcess(
                    PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                    false,
                    pid,
                ) {
                    // 获取进程路径
                    let mut path_buf = [0u16; 260];
                    let mut size = path_buf.len() as u32;
                    if QueryFullProcessImageNameW(
                        handle,
                        PROCESS_NAME_WIN32,
                        windows::core::PWSTR(path_buf.as_mut_ptr()),
                        &mut size,
                    ).is_ok() {
                        let exe_path = String::from_utf16_lossy(&path_buf[..size as usize]);
                        process_info.exe_path = Some(exe_path);
                    }

                    // 获取内存使用
                    let mut mem_counters = PROCESS_MEMORY_COUNTERS::default();
                    mem_counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
                    if GetProcessMemoryInfo(
                        handle,
                        &mut mem_counters,
                        std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
                    ).is_ok() {
                        process_info.memory_usage = mem_counters.WorkingSetSize as u64;
                    }

                    let _ = CloseHandle(handle);
                }

                processes.push(process_info);

                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }

        let _ = CloseHandle(snapshot);
    }

    debug!("枚举到 {} 个进程", processes.len());
    Ok(processes)
}

/// 获取指定进程的加载模块
pub fn enumerate_process_modules(pid: u32) -> Result<Vec<ModuleInfo>> {
    let mut modules = Vec::new();

    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)?;
        if snapshot.is_invalid() {
            return Ok(modules);
        }

        let mut entry = MODULEENTRY32W {
            dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };

        if Module32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let name = String::from_utf16_lossy(
                    &entry.szModule[..entry.szModule.iter().position(|&c| c == 0).unwrap_or(entry.szModule.len())]
                );
                let path = String::from_utf16_lossy(
                    &entry.szExePath[..entry.szExePath.iter().position(|&c| c == 0).unwrap_or(entry.szExePath.len())]
                );

                modules.push(ModuleInfo {
                    name,
                    path,
                    base_address: entry.modBaseAddr as u64,
                    size: entry.modBaseSize,
                });

                if Module32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }

        let _ = CloseHandle(snapshot);
    }

    Ok(modules)
}

/// 通过名称查找进程 PID
pub fn find_process_by_name(name: &str) -> Result<Vec<u32>> {
    let processes = enumerate_processes()?;
    let name_lower = name.to_lowercase();

    Ok(processes
        .into_iter()
        .filter(|p| p.name.to_lowercase().contains(&name_lower))
        .map(|p| p.pid)
        .collect())
}
