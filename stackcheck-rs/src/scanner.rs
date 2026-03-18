//! Stack scanning core functionality

use crate::disasm::Disassembler;
use crate::error::{Result, StackCheckError};
use crate::integrity::{is_seh_handler_symbol, is_veh_dispatch_symbol, IntegrityVerifier};
use crate::types::*;

use std::ffi::c_void;
use std::mem;

use windows::Win32::Foundation::{CloseHandle, HANDLE, BOOL, TRUE};
use windows::Win32::System::Diagnostics::Debug::{
    ReadProcessMemory, StackWalk64, SymCleanup, SymFromAddr, SymFunctionTableAccess64,
    SymGetModuleBase64, SymGetModuleInfo64, SymInitialize, SymSetOptions, GetThreadContext,
    ADDRESS_MODE, IMAGEHLP_MODULE64, STACKFRAME64, SYMBOL_INFO,
    SYMOPT_DEFERRED_LOADS, SYMOPT_LOAD_LINES, SYMOPT_UNDNAME,
    CONTEXT, CONTEXT_FLAGS,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, Thread32First, Thread32Next,
    PROCESSENTRY32W, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, OpenThread, ResumeThread,
    SuspendThread, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
};

const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const MAX_SYM_NAME: usize = 256;
// CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT
const CONTEXT_FULL: u32 = 0x10001F;

/// Memory read tracker for StackWalk64 callback
struct MemoryReadTracker {
    records: Vec<MemoryReadRecord>,
}

impl MemoryReadTracker {
    const fn new_const() -> Self {
        Self {
            records: Vec::new(),
        }
    }

    fn record_read(&mut self, address: u64, data: &[u8], success: bool) {
        let record = MemoryReadRecord {
            address,
            data: data.to_vec(),
            size: data.len() as u32,
            success,
        };

        self.records.push(record);
        if self.records.len() > 1000 {
            self.records.remove(0);
        }
    }

    fn find_nearby_address(&self, target_addr: u64, range: u64) -> Option<&MemoryReadRecord> {
        self.records.iter().rev().find(|r| {
            r.success && target_addr >= r.address && target_addr < r.address + r.size as u64 + range
        })
    }

    fn clear(&mut self) {
        self.records.clear();
    }
}

// Thread-local storage for memory tracker (used by callback)
thread_local! {
    static MEMORY_TRACKER: std::cell::RefCell<MemoryReadTracker> = 
        const { std::cell::RefCell::new(MemoryReadTracker::new_const()) };
    static CURRENT_PROCESS: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
}

/// ReadProcessMemory callback for StackWalk64
unsafe extern "system" fn read_memory_callback(
    h_process: HANDLE,
    lp_base_address: u64,
    lp_buffer: *mut c_void,
    n_size: u32,
    lp_number_of_bytes_read: *mut u32,
) -> BOOL {
    let mut bytes_read: usize = 0;
    
    let result = ReadProcessMemory(
        h_process,
        lp_base_address as *const c_void,
        lp_buffer,
        n_size as usize,
        Some(&mut bytes_read),
    );

    if !lp_number_of_bytes_read.is_null() {
        *lp_number_of_bytes_read = bytes_read as u32;
    }

    // Record this memory read
    if result.is_ok() && bytes_read > 0 {
        let data = std::slice::from_raw_parts(lp_buffer as *const u8, bytes_read);
        MEMORY_TRACKER.with(|tracker| {
            tracker.borrow_mut().record_read(lp_base_address, data, true);
        });
    }

    if result.is_ok() { TRUE } else { BOOL(0) }
}

/// FunctionTableAccess callback for StackWalk64
unsafe extern "system" fn function_table_access_callback(
    h_process: HANDLE,
    addr_base: u64,
) -> *mut c_void {
    SymFunctionTableAccess64(h_process, addr_base)
}

/// GetModuleBase callback for StackWalk64
unsafe extern "system" fn get_module_base_callback(
    h_process: HANDLE,
    address: u64,
) -> u64 {
    SymGetModuleBase64(h_process, address)
}

/// StackCheck - Core stack scanning class
pub struct StackCheck {
    result: StackScanResult,
    disasm: Disassembler,
}

impl StackCheck {
    /// Create new StackCheck and collect all thread stack data
    pub fn new(config: &StackScanConfig) -> Result<Self> {
        let disasm = Disassembler::new()?;
        let mut eye = Self {
            result: StackScanResult::default(),
            disasm,
        };
        eye.collect_all_threads(config)?;
        Ok(eye)
    }

    /// Get scan result
    pub fn get_result(&self) -> &StackScanResult {
        &self.result
    }

    /// Get total threads count
    pub fn get_total_threads(&self) -> u32 {
        self.result.total_threads
    }

    /// Get total frames count
    pub fn get_total_frames(&self) -> u32 {
        self.result.total_frames
    }

    /// Iterate all threads
    pub fn for_each_thread<F>(&self, callback: F)
    where
        F: FnMut(&ThreadStackNode),
    {
        self.result.for_each_thread(callback);
    }

    /// Collect all threads
    fn collect_all_threads(&mut self, config: &StackScanConfig) -> Result<()> {
        let snapshot = unsafe {
            CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD, 0)?
        };

        if snapshot.is_invalid() {
            return Err(StackCheckError::SnapshotError("Failed to create snapshot".into()));
        }

        // Collect target process IDs
        let mut process_ids: Vec<u32> = Vec::new();
        let mut pe32: PROCESSENTRY32W = unsafe { mem::zeroed() };
        pe32.dwSize = mem::size_of::<PROCESSENTRY32W>() as u32;

        unsafe {
            if Process32FirstW(snapshot, &mut pe32).is_ok() {
                loop {
                    if config.target_process_id != 0 {
                        if pe32.th32ProcessID == config.target_process_id {
                            process_ids.push(pe32.th32ProcessID);
                        }
                    } else if config.include_system_threads || pe32.th32ProcessID >= 10 {
                        process_ids.push(pe32.th32ProcessID);
                    }

                    if Process32NextW(snapshot, &mut pe32).is_err() {
                        break;
                    }
                }
            }
        }

        // Enumerate threads
        let mut te32: THREADENTRY32 = unsafe { mem::zeroed() };
        te32.dwSize = mem::size_of::<THREADENTRY32>() as u32;

        let current_pid = unsafe { GetCurrentProcessId() };

        unsafe {
            if Thread32First(snapshot, &mut te32).is_ok() {
                loop {
                    // Skip current process
                    if te32.th32OwnerProcessID == current_pid {
                        if Thread32Next(snapshot, &mut te32).is_err() {
                            break;
                        }
                        continue;
                    }

                    // Check if belongs to target process
                    if process_ids.contains(&te32.th32OwnerProcessID) {
                        if let Ok(node) = self.collect_single_thread(
                            te32.th32OwnerProcessID,
                            te32.th32ThreadID,
                            config,
                        ) {
                            self.result.total_frames += node.stack_frames.len() as u32;
                            self.result.total_threads += 1;
                            self.result.threads.push(node);
                        }
                    }

                    if Thread32Next(snapshot, &mut te32).is_err() {
                        break;
                    }
                }
            }
        }

        unsafe { CloseHandle(snapshot)? };
        Ok(())
    }

    /// Collect single thread stack
    fn collect_single_thread(
        &self,
        process_id: u32,
        thread_id: u32,
        config: &StackScanConfig,
    ) -> Result<ThreadStackNode> {
        let mut node = ThreadStackNode {
            thread_id,
            process_id,
            ..Default::default()
        };

        let h_process = unsafe {
            OpenProcess(PROCESS_ALL_ACCESS, false, process_id)
                .map_err(|e| StackCheckError::ProcessOpenError {
                    pid: process_id,
                    message: e.to_string(),
                })?
        };

        let h_thread = unsafe {
            match OpenThread(THREAD_ALL_ACCESS, false, thread_id) {
                Ok(h) => h,
                Err(e) => {
                    CloseHandle(h_process)?;
                    return Err(StackCheckError::ThreadOpenError {
                        tid: thread_id,
                        message: e.to_string(),
                    });
                }
            }
        };

        // Suspend thread if needed
        let suspended = if config.suspend_thread {
            let count = unsafe { SuspendThread(h_thread) };
            count != u32::MAX
        } else {
            false
        };

        // Get thread context
        let mut context: CONTEXT = unsafe { mem::zeroed() };
        context.ContextFlags = CONTEXT_FLAGS(CONTEXT_FULL);

        let context_result = unsafe { GetThreadContext(h_thread, &mut context) };

        if context_result.is_ok() {
            node.has_context = true;
            node.context_rip = context.Rip;
            node.context_rsp = context.Rsp;
            node.stack_frames = self.walk_stack(h_process, h_thread, &context, config.max_depth);
        }

        // Resume thread
        if suspended {
            unsafe { ResumeThread(h_thread) };
        }

        unsafe {
            CloseHandle(h_thread)?;
            CloseHandle(h_process)?;
        }

        Ok(node)
    }

    /// Walk stack frames
    fn walk_stack(
        &self,
        h_process: HANDLE,
        h_thread: HANDLE,
        context: &CONTEXT,
        max_depth: i32,
    ) -> Vec<StackFrameInfo> {
        let mut frames = Vec::new();

        // Clear memory tracker
        MEMORY_TRACKER.with(|tracker| tracker.borrow_mut().clear());
        CURRENT_PROCESS.with(|p| p.set(h_process.0 as isize));

        // Initialize symbols for target process
        unsafe {
            SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES);
            if SymInitialize(h_process, None, true).is_err() {
                return frames;
            }
        }

        // Initialize stack frame
        let mut stack_frame: STACKFRAME64 = unsafe { mem::zeroed() };
        stack_frame.AddrPC.Offset = context.Rip;
        stack_frame.AddrPC.Mode = ADDRESS_MODE(3); // AddrModeFlat
        stack_frame.AddrFrame.Offset = context.Rbp;
        stack_frame.AddrFrame.Mode = ADDRESS_MODE(3);
        stack_frame.AddrStack.Offset = context.Rsp;
        stack_frame.AddrStack.Mode = ADDRESS_MODE(3);

        let mut context_copy = *context;

        for _ in 0..max_depth {
            let walk_result = unsafe {
                StackWalk64(
                    IMAGE_FILE_MACHINE_AMD64 as u32,
                    h_process,
                    h_thread,
                    &mut stack_frame,
                    &mut context_copy as *mut CONTEXT as *mut c_void,
                    Some(read_memory_callback),
                    Some(function_table_access_callback),
                    Some(get_module_base_callback),
                    None,
                )
            };

            if !walk_result.as_bool() {
                break;
            }

            // Create frame info and resolve symbols
            let mut frame_info = StackFrameInfo {
                addr_pc: stack_frame.AddrPC.Offset,
                addr_return: stack_frame.AddrReturn.Offset,
                addr_frame: stack_frame.AddrFrame.Offset,
                addr_stack: stack_frame.AddrStack.Offset,
                ..Default::default()
            };

            self.resolve_symbol(h_process, stack_frame.AddrPC.Offset, &mut frame_info);

            // If suspicious shellcode, disassemble
            if frame_info.suspicious_level == SuspiciousLevel::Shellcode {
                let suspicious_addr = stack_frame.AddrPC.Offset;

                // Try to find from memory tracker first
                let record = MEMORY_TRACKER.with(|tracker| {
                    tracker.borrow().find_nearby_address(suspicious_addr, 0x1000).cloned()
                });

                if let Some(record) = record {
                    let offset = if suspicious_addr >= record.address {
                        (suspicious_addr - record.address) as usize
                    } else {
                        0
                    };
                    let code = if offset < record.data.len() {
                        &record.data[offset..]
                    } else {
                        &record.data
                    };
                    let _ = self.disasm.disassemble_suspicious_code(code, suspicious_addr, &mut frame_info);
                } else {
                    // Read directly from process
                    let mut buffer = [0u8; 256];
                    let mut bytes_read: usize = 0;
                    unsafe {
                        if ReadProcessMemory(
                            h_process,
                            suspicious_addr as *const c_void,
                            buffer.as_mut_ptr() as *mut c_void,
                            256,
                            Some(&mut bytes_read),
                        ).is_ok() && bytes_read > 0 {
                            let _ = self.disasm.disassemble_suspicious_code(
                                &buffer[..bytes_read],
                                suspicious_addr,
                                &mut frame_info,
                            );
                        }
                    }
                }
            }

            frames.push(frame_info);

            if stack_frame.AddrReturn.Offset == 0 {
                break;
            }
        }

        // Perform stack integrity check for consecutive frames
        let verifier = IntegrityVerifier::new(&self.disasm);
        for i in 0..frames.len().saturating_sub(1) {
            let return_addr = frames[i].addr_return;
            if return_addr == 0 {
                continue;
            }

            // Read code before return address for integrity check
            let search_bytes = 128usize;
            let search_start = return_addr.saturating_sub(search_bytes as u64);
            let mut code_buffer = vec![0u8; search_bytes];
            let mut bytes_read: usize = 0;

            unsafe {
                let _ = ReadProcessMemory(
                    h_process,
                    search_start as *const c_void,
                    code_buffer.as_mut_ptr() as *mut c_void,
                    search_bytes,
                    Some(&mut bytes_read),
                );
            }

            if bytes_read > 0 {
                code_buffer.truncate(bytes_read);
                
                // Need to split borrows
                let next_frame = frames[i + 1].clone();
                let current_frame = &frames[i];
                let mut integrity = StackIntegrityCheck::default();
                
                verifier.verify_stack_integrity(
                    h_process,
                    current_frame,
                    &next_frame,
                    &code_buffer,
                    search_start,
                    &mut integrity,
                );

                // Update suspicious level based on integrity check
                if !integrity.integrity_verified && frames[i].suspicious_level == SuspiciousLevel::None {
                    frames[i].suspicious_level = SuspiciousLevel::StackSpoofing;
                }
                frames[i].integrity = integrity;
            }
        }

        // Detect VEH and SEH
        for i in 0..frames.len().saturating_sub(1) {
            let next_module = &frames[i + 1].module_name;
            let next_level = frames[i + 1].suspicious_level;
            
            if next_module == "???" && next_level == SuspiciousLevel::Shellcode {
                if is_veh_dispatch_symbol(&frames[i].symbol_name) {
                    frames[i + 1].suspicious_level = SuspiciousLevel::Veh;
                } else if is_seh_handler_symbol(&frames[i].symbol_name) {
                    frames[i + 1].suspicious_level = SuspiciousLevel::Seh;
                }
            }
        }

        // Cleanup symbols
        unsafe { let _ = SymCleanup(h_process); }

        frames
    }

    /// Resolve symbol information for an address
    fn resolve_symbol(&self, h_process: HANDLE, address: u64, frame_info: &mut StackFrameInfo) {
        // Get module information
        let mut module_info: IMAGEHLP_MODULE64 = unsafe { mem::zeroed() };
        module_info.SizeOfStruct = mem::size_of::<IMAGEHLP_MODULE64>() as u32;

        let has_module = unsafe { SymGetModuleInfo64(h_process, address, &mut module_info).is_ok() };

        if has_module {
            frame_info.module_base = module_info.BaseOfImage;
            let image_name = unsafe {
                std::ffi::CStr::from_ptr(module_info.ImageName.as_ptr())
                    .to_string_lossy()
                    .to_string()
            };
            // Extract just the filename from full path
            frame_info.module_name = image_name
                .rsplit(|c| c == '\\' || c == '/')
                .next()
                .unwrap_or(&image_name)
                .to_string();
        } else {
            frame_info.module_name = "???".to_string();
            frame_info.module_base = 0;
        }

        // Get symbol information
        let mut buffer = vec![0u8; mem::size_of::<SYMBOL_INFO>() + MAX_SYM_NAME];
        let symbol = buffer.as_mut_ptr() as *mut SYMBOL_INFO;
        
        unsafe {
            (*symbol).SizeOfStruct = mem::size_of::<SYMBOL_INFO>() as u32;
            (*symbol).MaxNameLen = MAX_SYM_NAME as u32;
        }

        let mut displacement: u64 = 0;
        let has_symbol = unsafe {
            SymFromAddr(h_process, address, Some(&mut displacement), symbol).is_ok()
        };

        if has_symbol {
            let name = unsafe {
                let name_ptr = (*symbol).Name.as_ptr();
                let name_len = (*symbol).NameLen as usize;
                std::str::from_utf8_unchecked(std::slice::from_raw_parts(name_ptr as *const u8, name_len))
            };
            frame_info.symbol_name = name.to_string();
            frame_info.symbol_displacement = displacement;
            frame_info.suspicious_level = SuspiciousLevel::None;
        } else {
            frame_info.symbol_name = "???".to_string();
            frame_info.symbol_displacement = 0;

            // Determine suspicious level
            if has_module {
                // Has module but no symbol -> stripped PE/no debug symbols (normal)
                frame_info.suspicious_level = SuspiciousLevel::None;
            } else {
                // No module info -> likely shellcode
                frame_info.suspicious_level = SuspiciousLevel::Shellcode;
            }
        }
    }
}

/// Find process ID by name
pub fn find_process_id_by_name(process_name: &str) -> Result<u32> {
    let snapshot = unsafe {
        CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?
    };

    if snapshot.is_invalid() {
        return Err(StackCheckError::SnapshotError("Failed to create snapshot".into()));
    }

    let mut pe32: PROCESSENTRY32W = unsafe { mem::zeroed() };
    pe32.dwSize = mem::size_of::<PROCESSENTRY32W>() as u32;

    let target_lower = process_name.to_lowercase();
    let mut found_pid: Option<u32> = None;

    unsafe {
        if Process32FirstW(snapshot, &mut pe32).is_ok() {
            loop {
                // Convert wide string to String
                let current_name: String = pe32
                    .szExeFile
                    .iter()
                    .take_while(|&&c| c != 0)
                    .map(|&c| char::from_u32(c as u32).unwrap_or('?'))
                    .collect();

                if current_name.to_lowercase() == target_lower {
                    found_pid = Some(pe32.th32ProcessID);
                    break;
                }

                if Process32NextW(snapshot, &mut pe32).is_err() {
                    break;
                }
            }
        }
        CloseHandle(snapshot)?;
    }

    found_pid.ok_or_else(|| StackCheckError::ProcessNotFound(process_name.to_string()))
}
