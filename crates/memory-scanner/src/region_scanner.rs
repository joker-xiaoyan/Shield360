//! 进程内存区域扫描器
//!
//! 扫描进程的虚拟内存区域，检测：
//! - RWX (可读+可写+可执行) 页面
//! - 未关联到模块的可执行内存
//! - 可疑的内存区域特征

use anyhow::Result;
use av_core::threat::{DetectionSource, ThreatCategory, ThreatDetection, ThreatSeverity, ThreatAction};
use tracing::{debug, info, warn};
use windows::Win32::Foundation::*;
use windows::Win32::System::Diagnostics::Debug::*;
use windows::Win32::System::Memory::*;
use windows::Win32::System::Threading::*;

/// 内存区域信息
#[derive(Debug, Clone)]
pub struct MemoryRegionInfo {
    pub base_address: u64,
    pub region_size: u64,
    pub allocation_protect: u32,
    pub protect: u32,
    pub state: u32,
    pub region_type: u32,
}

impl MemoryRegionInfo {
    /// 是否为可读+可写+可执行
    pub fn is_rwx(&self) -> bool {
        self.protect == PAGE_EXECUTE_READWRITE.0 || self.protect == PAGE_EXECUTE_WRITECOPY.0
    }

    /// 是否为可执行
    pub fn is_executable(&self) -> bool {
        matches!(
            self.protect,
            x if x == PAGE_EXECUTE.0
                || x == PAGE_EXECUTE_READ.0
                || x == PAGE_EXECUTE_READWRITE.0
                || x == PAGE_EXECUTE_WRITECOPY.0
        )
    }

    /// 是否为已提交的内存
    pub fn is_committed(&self) -> bool {
        self.state == MEM_COMMIT.0
    }

    /// 是否为私有内存（非映射文件）
    pub fn is_private(&self) -> bool {
        self.region_type == MEM_PRIVATE.0
    }
}

/// 内存区域扫描器
pub struct RegionScanner;

impl RegionScanner {
    /// 枚举进程的所有内存区域
    pub fn enumerate_regions(pid: u32) -> Result<Vec<MemoryRegionInfo>> {
        let mut regions = Vec::new();

        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)?;
            let mut address: usize = 0;

            loop {
                let mut mbi = MEMORY_BASIC_INFORMATION::default();
                let result = VirtualQueryEx(
                    handle,
                    Some(address as *const _),
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                );

                if result == 0 {
                    break;
                }

                regions.push(MemoryRegionInfo {
                    base_address: mbi.BaseAddress as u64,
                    region_size: mbi.RegionSize as u64,
                    allocation_protect: mbi.AllocationProtect.0,
                    protect: mbi.Protect.0,
                    state: mbi.State.0,
                    region_type: mbi.Type.0,
                });

                address = mbi.BaseAddress as usize + mbi.RegionSize;
                if address < mbi.BaseAddress as usize {
                    break;
                }
            }

            let _ = CloseHandle(handle);
        }

        Ok(regions)
    }

    /// 扫描进程内存区域，检测可疑特征
    pub fn scan_process_memory(pid: u32) -> Result<Vec<ThreatDetection>> {
        let regions = Self::enumerate_regions(pid)?;
        let mut detections = Vec::new();

        let mut rwx_count = 0u32;
        let mut private_exec_count = 0u32;

        for region in &regions {
            if !region.is_committed() {
                continue;
            }

            if region.is_rwx() {
                rwx_count += 1;
                debug!(
                    "RWX 页面: PID={} Addr=0x{:016X} Size=0x{:X}",
                    pid, region.base_address, region.region_size
                );
            }

            if region.is_private() && region.is_executable() {
                private_exec_count += 1;
            }
        }

        if rwx_count > 3 {
            let mut detection = ThreatDetection::new(
                format!("Memory.RWX.PID{}", pid),
                ThreatCategory::ShellcodeInjection,
                ThreatSeverity::High,
                DetectionSource::MemoryScan,
                format!(
                    "进程 PID={} 中检测到 {} 个 RWX (可读+可写+可执行) 内存页面\n\
                     正常进程极少需要 RWX 内存，这可能是代码注入的迹象",
                    pid, rwx_count
                ),
            )
            .with_process(pid, "")
            .with_action(ThreatAction::Alert);

            detection.add_metadata("rwx_count", rwx_count.to_string());
            detections.push(detection);
        }

        if private_exec_count > 10 {
            let mut detection = ThreatDetection::new(
                format!("Memory.PrivateExec.PID{}", pid),
                ThreatCategory::Suspicious,
                ThreatSeverity::Medium,
                DetectionSource::MemoryScan,
                format!(
                    "进程 PID={} 中检测到 {} 个私有可执行内存区域\n\
                     过多的私有可执行内存可能表示动态代码生成或注入",
                    pid, private_exec_count
                ),
            )
            .with_process(pid, "");

            detection.add_metadata("private_exec_count", private_exec_count.to_string());
            detections.push(detection);
        }

        Ok(detections)
    }

    /// 读取进程内存区域数据
    pub fn read_process_memory(pid: u32, address: u64, size: usize) -> Result<Vec<u8>> {
        unsafe {
            let handle = OpenProcess(PROCESS_VM_READ, false, pid)?;
            let mut buffer = vec![0u8; size];
            let mut bytes_read = 0usize;

            ReadProcessMemory(
                handle,
                address as *const _,
                buffer.as_mut_ptr() as *mut _,
                size,
                Some(&mut bytes_read),
            )?;

            let _ = CloseHandle(handle);
            buffer.truncate(bytes_read);
            Ok(buffer)
        }
    }
}
