//! StackCheck 集成 - 堆栈扫描器
//!
//! 将 stackcheck-rs 的堆栈分析能力集成为杀毒引擎的内存扫描组件。
//! 能检测：Shellcode注入、VEH/SEH劫持、堆栈欺骗、模块信息剥离等。

use anyhow::Result;
use av_core::threat::{
    DetectionSource, ThreatAction, ThreatCategory, ThreatDetection, ThreatSeverity,
};
use stackcheck::scanner::StackCheck;
use stackcheck::types::{StackScanConfig, SuspiciousLevel};
use tracing::{debug, error, info, warn};

/// StackCheck 堆栈扫描器（对 stackcheck crate 的封装）
pub struct StackScanner {
    /// 最大堆栈深度
    max_depth: i32,
    /// 是否挂起线程
    suspend_thread: bool,
    /// 是否扫描系统进程
    include_system_threads: bool,
}

impl StackScanner {
    pub fn new() -> Self {
        Self {
            max_depth: 10,
            suspend_thread: true,
            include_system_threads: false,
        }
    }

    pub fn with_max_depth(mut self, depth: i32) -> Self {
        self.max_depth = depth;
        self
    }

    pub fn with_suspend(mut self, suspend: bool) -> Self {
        self.suspend_thread = suspend;
        self
    }

    pub fn with_system_scan(mut self, scan_system: bool) -> Self {
        self.include_system_threads = scan_system;
        self
    }

    /// 扫描指定进程的所有线程堆栈
    pub fn scan_process(&self, pid: u32) -> Result<Vec<ThreatDetection>> {
        info!("开始堆栈扫描: PID={}", pid);

        let config = StackScanConfig {
            max_depth: self.max_depth,
            suspend_thread: self.suspend_thread,
            include_system_threads: self.include_system_threads,
            target_process_id: pid,
            verbose: false,
            debug_integrity: false,
        };

        let eye = match StackCheck::new(&config) {
            Ok(result) => result,
            Err(e) => {
                warn!("堆栈扫描失败 PID={}: {}", pid, e);
                return Ok(Vec::new());
            }
        };

        let result = eye.get_result();
        let mut detections = Vec::new();

        for thread in &result.threads {
            for frame in &thread.stack_frames {
                match frame.suspicious_level {
                    SuspiciousLevel::None | SuspiciousLevel::Stripped => continue,

                    SuspiciousLevel::Shellcode => {
                        let mut detection = ThreatDetection::new(
                            format!("Memory.Shellcode.PID{}.TID{}", thread.process_id, thread.thread_id),
                            ThreatCategory::ShellcodeInjection,
                            ThreatSeverity::Critical,
                            DetectionSource::MemoryScan,
                            format!(
                                "在进程 PID={} 线程 TID={} 中检测到 Shellcode 执行\n\
                                 PC=0x{:016X} SP=0x{:016X}\n\
                                 该内存区域无关联模块，疑似注入代码",
                                thread.process_id,
                                thread.thread_id,
                                frame.addr_pc,
                                frame.addr_stack,
                            ),
                        )
                        .with_process(thread.process_id, "")
                        .with_action(ThreatAction::TerminateProcess);

                        detection.add_metadata("thread_id", thread.thread_id.to_string());
                        detection.add_metadata("rip", format!("0x{:016X}", frame.addr_pc));
                        detection.add_metadata("rsp", format!("0x{:016X}", frame.addr_stack));

                        if frame.has_disassembly {
                            detection.add_metadata("disassembly", frame.disassembly_result.clone());
                        }

                        detections.push(detection);
                    }

                    SuspiciousLevel::Veh => {
                        let mut detection = ThreatDetection::new(
                            format!("Memory.VEH.PID{}.TID{}", thread.process_id, thread.thread_id),
                            ThreatCategory::ExceptionHandlerHijack,
                            ThreatSeverity::High,
                            DetectionSource::MemoryScan,
                            format!(
                                "在进程 PID={} 线程 TID={} 中检测到 VEH (向量异常处理) 劫持\n\
                                 通过 VEH 分发器调用了未关联到任何模块的代码",
                                thread.process_id, thread.thread_id,
                            ),
                        )
                        .with_process(thread.process_id, "");

                        detection.add_metadata("thread_id", thread.thread_id.to_string());
                        detection.add_metadata("detection_type", "VEH Hijack".to_string());
                        detections.push(detection);
                    }

                    SuspiciousLevel::Seh => {
                        let mut detection = ThreatDetection::new(
                            format!("Memory.SEH.PID{}.TID{}", thread.process_id, thread.thread_id),
                            ThreatCategory::ExceptionHandlerHijack,
                            ThreatSeverity::High,
                            DetectionSource::MemoryScan,
                            format!(
                                "在进程 PID={} 线程 TID={} 中检测到 SEH (结构化异常处理) 劫持\n\
                                 SEH 处理函数指向未关联到任何模块的代码",
                                thread.process_id, thread.thread_id,
                            ),
                        )
                        .with_process(thread.process_id, "");

                        detection.add_metadata("thread_id", thread.thread_id.to_string());
                        detection.add_metadata("detection_type", "SEH Hijack".to_string());
                        detections.push(detection);
                    }

                    SuspiciousLevel::StackSpoofing => {
                        let mut detection = ThreatDetection::new(
                            format!("Memory.StackSpoof.PID{}.TID{}", thread.process_id, thread.thread_id),
                            ThreatCategory::StackSpoofing,
                            ThreatSeverity::High,
                            DetectionSource::StackIntegrity,
                            format!(
                                "在进程 PID={} 线程 TID={} 中检测到堆栈欺骗\n\
                                 堆栈帧的返回地址与 CALL 指令不匹配，可能使用了 SleepMask 或调用栈伪造技术",
                                thread.process_id, thread.thread_id,
                            ),
                        )
                        .with_process(thread.process_id, "");

                        detection.add_metadata("thread_id", thread.thread_id.to_string());
                        detection.add_metadata("detection_type", "Stack Spoofing".to_string());
                        detections.push(detection);
                    }
                }
            }
        }

        let suspicious_count: usize = result.threads.iter()
            .flat_map(|t| &t.stack_frames)
            .filter(|f| f.suspicious_level != SuspiciousLevel::None && f.suspicious_level != SuspiciousLevel::Stripped)
            .count();

        if suspicious_count > 0 {
            info!(
                "堆栈扫描 PID={}: 扫描 {} 个线程，{} 个帧，发现 {} 个可疑帧",
                pid, result.total_threads, result.total_frames, suspicious_count,
            );
        } else {
            debug!(
                "堆栈扫描 PID={}: 扫描 {} 个线程，{} 个帧，未发现异常",
                pid, result.total_threads, result.total_frames,
            );
        }

        Ok(detections)
    }

    /// 扫描所有进程
    pub fn scan_all_processes(&self) -> Result<Vec<ThreatDetection>> {
        info!("开始全系统堆栈扫描...");

        let config = StackScanConfig {
            max_depth: self.max_depth,
            suspend_thread: self.suspend_thread,
            include_system_threads: self.include_system_threads,
            target_process_id: 0, // 0 表示扫描所有进程
            verbose: false,
            debug_integrity: false,
        };

        let eye = match StackCheck::new(&config) {
            Ok(result) => result,
            Err(e) => {
                error!("全系统堆栈扫描失败: {}", e);
                return Ok(Vec::new());
            }
        };

        let result = eye.get_result();
        let mut detections = Vec::new();

        for thread in &result.threads {
            for frame in &thread.stack_frames {
                if frame.suspicious_level == SuspiciousLevel::None
                    || frame.suspicious_level == SuspiciousLevel::Stripped
                {
                    continue;
                }

                let (category, severity) = match frame.suspicious_level {
                    SuspiciousLevel::Shellcode => {
                        (ThreatCategory::ShellcodeInjection, ThreatSeverity::Critical)
                    }
                    SuspiciousLevel::Veh | SuspiciousLevel::Seh => {
                        (ThreatCategory::ExceptionHandlerHijack, ThreatSeverity::High)
                    }
                    SuspiciousLevel::StackSpoofing => {
                        (ThreatCategory::StackSpoofing, ThreatSeverity::High)
                    }
                    _ => continue,
                };

                let detection = ThreatDetection::new(
                    format!(
                        "Memory.{:?}.PID{}.TID{}",
                        frame.suspicious_level, thread.process_id, thread.thread_id
                    ),
                    category,
                    severity,
                    DetectionSource::MemoryScan,
                    format!(
                        "PID={} TID={} 检测到 {:?} | PC=0x{:016X} Module='{}' Symbol='{}'",
                        thread.process_id,
                        thread.thread_id,
                        frame.suspicious_level,
                        frame.addr_pc,
                        frame.module_name,
                        frame.symbol_name,
                    ),
                )
                .with_process(thread.process_id, "");

                detections.push(detection);
            }
        }

        info!(
            "全系统堆栈扫描完成: {} 个线程, {} 个帧, {} 个威胁",
            result.total_threads,
            result.total_frames,
            detections.len(),
        );

        Ok(detections)
    }
}

impl Default for StackScanner {
    fn default() -> Self {
        Self::new()
    }
}
