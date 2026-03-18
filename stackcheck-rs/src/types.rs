//! Core data types for StackCheck

use serde::{Deserialize, Serialize};
use std::fmt;

/// Suspicious level for stack frame
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SuspiciousLevel {
    /// Normal: both module and symbol resolved
    None = 0,
    /// Module found but no symbols (e.g., stripped DLL)
    Stripped = 1,
    /// No module info (likely shellcode/manual allocation)
    Shellcode = 2,
    /// Stack integrity check failed (SleepMask/CallStack spoofer detected)
    StackSpoofing = 3,
    /// Vectored Exception Handler (detected via exception dispatch symbols)
    Veh = 4,
    /// Structured Exception Handler (detected via SEH handler symbols)
    Seh = 5,
}

impl fmt::Display for SuspiciousLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SuspiciousLevel::None => write!(f, "NONE"),
            SuspiciousLevel::Stripped => write!(f, "STRIPPED"),
            SuspiciousLevel::Shellcode => write!(f, "SHELLCODE"),
            SuspiciousLevel::StackSpoofing => write!(f, "STACK SPOOFING"),
            SuspiciousLevel::Veh => write!(f, "VEH"),
            SuspiciousLevel::Seh => write!(f, "SEH"),
        }
    }
}

impl Default for SuspiciousLevel {
    fn default() -> Self {
        SuspiciousLevel::None
    }
}

/// Stack integrity check result
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackIntegrityCheck {
    /// Is stack instruction valid (not encrypted)
    pub is_valid: bool,
    /// Found call instruction at return address
    pub has_call_instruction: bool,
    /// Found jmp instruction (tail call detection)
    pub has_jmp_instruction: bool,
    /// Calculated call target address
    pub call_target: u64,
    /// Offset of instruction from return address
    pub call_offset: i32,
    /// Call type (direct/indirect-reg/tail-call/etc)
    pub call_type: String,
    /// Full instruction string (e.g., "call rax")
    pub instruction_str: String,
    /// Call target matches next frame's return address
    pub integrity_verified: bool,
    /// Detailed validation result message
    pub error_message: String,
}

/// Stack frame with symbol information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackFrameInfo {
    /// Program counter address
    pub addr_pc: u64,
    /// Return address
    pub addr_return: u64,
    /// Frame pointer
    pub addr_frame: u64,
    /// Stack pointer
    pub addr_stack: u64,
    /// Module name (e.g., "kernel32.dll")
    pub module_name: String,
    /// Symbol name (e.g., "CreateFileW")
    pub symbol_name: String,
    /// Displacement from symbol start
    pub symbol_displacement: u64,
    /// Module base address
    pub module_base: u64,
    /// Suspicious level
    pub suspicious_level: SuspiciousLevel,
    /// Stack integrity check result
    pub integrity: StackIntegrityCheck,
    /// Whether disassembly data is available
    pub has_disassembly: bool,
    /// Disassembly result text
    pub disassembly_result: String,
    /// Raw machine code bytes
    pub raw_bytes: Vec<u8>,
}

impl Default for StackFrameInfo {
    fn default() -> Self {
        Self {
            addr_pc: 0,
            addr_return: 0,
            addr_frame: 0,
            addr_stack: 0,
            module_name: String::new(),
            symbol_name: String::new(),
            symbol_displacement: 0,
            module_base: 0,
            suspicious_level: SuspiciousLevel::None,
            integrity: StackIntegrityCheck::default(),
            has_disassembly: false,
            disassembly_result: String::new(),
            raw_bytes: Vec::new(),
        }
    }
}

/// Thread stack info node
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadStackNode {
    /// Thread ID
    pub thread_id: u32,
    /// Process ID
    pub process_id: u32,
    /// Has valid context
    pub has_context: bool,
    /// RIP (instruction pointer)
    pub context_rip: u64,
    /// RSP (stack pointer)
    pub context_rsp: u64,
    /// Stack frame list with symbol information
    pub stack_frames: Vec<StackFrameInfo>,
}

impl Default for ThreadStackNode {
    fn default() -> Self {
        Self {
            thread_id: 0,
            process_id: 0,
            has_context: false,
            context_rip: 0,
            context_rsp: 0,
            stack_frames: Vec::new(),
        }
    }
}

/// Memory read record (for tracking ReadMemoryCallback data)
#[derive(Debug, Clone)]
pub struct MemoryReadRecord {
    /// Address that was read
    pub address: u64,
    /// Data that was read
    pub data: Vec<u8>,
    /// Size of read
    pub size: u32,
    /// Success status
    pub success: bool,
}

impl Default for MemoryReadRecord {
    fn default() -> Self {
        Self {
            address: 0,
            data: Vec::new(),
            size: 0,
            success: false,
        }
    }
}

/// Stack scan configuration
#[derive(Debug, Clone)]
pub struct StackScanConfig {
    /// Max walk depth
    pub max_depth: i32,
    /// Suspend thread for accuracy
    pub suspend_thread: bool,
    /// Include system process (pid < 10)
    pub include_system_threads: bool,
    /// Specific process ID to scan (0 = all processes)
    pub target_process_id: u32,
    /// Verbose mode: show all frames (false = only show unresolved frames)
    pub verbose: bool,
    /// Debug mode: show integrity check details for all frames
    pub debug_integrity: bool,
}

impl Default for StackScanConfig {
    fn default() -> Self {
        Self {
            max_depth: 10,
            suspend_thread: true,
            include_system_threads: false,
            target_process_id: 0,
            verbose: false,
            debug_integrity: false,
        }
    }
}

/// Stack scan result
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackScanResult {
    /// All thread data
    pub threads: Vec<ThreadStackNode>,
    /// Statistics: total threads
    pub total_threads: u32,
    /// Statistics: total frames
    pub total_frames: u32,
}

impl StackScanResult {
    /// Iterate all threads
    pub fn for_each_thread<F>(&self, mut callback: F)
    where
        F: FnMut(&ThreadStackNode),
    {
        for node in &self.threads {
            callback(node);
        }
    }

    /// Find specific thread
    pub fn find_thread(&self, thread_id: u32) -> Option<&ThreadStackNode> {
        self.threads.iter().find(|node| node.thread_id == thread_id)
    }

    /// Get all threads of specific process
    pub fn get_process_threads(&self, process_id: u32) -> Vec<&ThreadStackNode> {
        self.threads
            .iter()
            .filter(|node| node.process_id == process_id)
            .collect()
    }
}
