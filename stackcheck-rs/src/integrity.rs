//! Stack integrity verification

use crate::disasm::Disassembler;
use crate::types::{StackFrameInfo, StackIntegrityCheck};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Diagnostics::Debug::{
    SymGetModuleInfo64, IMAGEHLP_MODULE64,
};
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
};

/// Stack integrity verifier
pub struct IntegrityVerifier<'a> {
    disasm: &'a Disassembler,
}

impl<'a> IntegrityVerifier<'a> {
    pub fn new(disasm: &'a Disassembler) -> Self {
        Self { disasm }
    }

    /// Check if module is a system DLL
    fn is_system_dll(h_process: HANDLE, address: u64) -> bool {
        let mut module_info: IMAGEHLP_MODULE64 = unsafe { std::mem::zeroed() };
        module_info.SizeOfStruct = std::mem::size_of::<IMAGEHLP_MODULE64>() as u32;

        unsafe {
            if SymGetModuleInfo64(h_process, address, &mut module_info).is_err() {
                return false;
            }
        }

        let image_name = unsafe {
            std::ffi::CStr::from_ptr(module_info.ImageName.as_ptr())
                .to_string_lossy()
                .to_lowercase()
        };

        // Extract filename from full path
        let file_name = image_name
            .rsplit(|c| c == '\\' || c == '/')
            .next()
            .unwrap_or(&image_name);

        matches!(
            file_name,
            "ntdll.dll" | "kernel32.dll" | "kernelbase.dll"
        )
    }

    /// Check if memory is executable
    fn is_executable_memory(h_process: HANDLE, address: u64) -> bool {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        
        unsafe {
            let result = VirtualQueryEx(
                h_process,
                Some(address as *const _),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );

            if result == 0 {
                return false;
            }

            mbi.State == MEM_COMMIT && 
            (mbi.Protect.contains(PAGE_EXECUTE_READ) ||
             mbi.Protect.contains(PAGE_EXECUTE_READWRITE) ||
             mbi.Protect.contains(PAGE_EXECUTE_WRITECOPY))
        }
    }

    /// Verify stack integrity between consecutive frames
    pub fn verify_stack_integrity(
        &self,
        h_process: HANDLE,
        current_frame: &StackFrameInfo,
        next_frame: &StackFrameInfo,
        code_before_return: &[u8],
        search_start: u64,
        integrity: &mut StackIntegrityCheck,
    ) {
        // Reset all fields
        *integrity = StackIntegrityCheck::default();

        let module_name = &current_frame.module_name;

        // Fast path: Special System Modules (Skip verification entirely)
        if module_name == "wow64cpu.dll" || 
           module_name == "wow64.dll" || 
           module_name == "wow64win.dll" {
            integrity.integrity_verified = true;
            integrity.is_valid = true;
            integrity.call_type = "wow64-thunk".to_string();
            integrity.error_message = "✅ EXEMPTED: WOW64 CPU thunk (non-standard calling convention)".to_string();
            return;
        }

        if module_name == "conhost.exe" {
            integrity.integrity_verified = true;
            integrity.is_valid = true;
            integrity.call_type = "system-component".to_string();
            integrity.error_message = "✅ EXEMPTED: Console Host (stripped symbols are normal)".to_string();
            return;
        }

        if module_name == "smartscreen.exe" || module_name == "SmartScreen.DLL" {
            integrity.integrity_verified = true;
            integrity.is_valid = true;
            integrity.call_type = "system-security".to_string();
            integrity.error_message = "✅ EXEMPTED: SmartScreen (COM/RPC plugin architecture)".to_string();
            return;
        }

        let return_address = current_frame.addr_return;
        let next_pc = next_frame.addr_pc;

        let summary = format!(
            "ReturnAddr: {:#018X} -> NextPC: {:#018X}",
            return_address, next_pc
        );

        // Step 1: Standard Search (128 bytes)
        let mut debug_info = String::new();
        let found = self.disasm.find_call_or_jmp_before_return(
            code_before_return,
            search_start,
            return_address,
            &mut debug_info,
        );

        if let Some(insn) = found {
            integrity.call_offset = (return_address as i64 - (insn.address + insn.size as u64) as i64) as i32;

            if insn.is_call {
                integrity.has_call_instruction = true;
                integrity.instruction_str = format!("{} {}", insn.mnemonic, insn.op_str);

                if insn.is_direct {
                    // Direct call
                    integrity.call_target = insn.target.unwrap_or(0);
                    integrity.call_type = "direct".to_string();

                    if integrity.call_target == next_pc {
                        integrity.integrity_verified = true;
                        integrity.is_valid = true;
                        integrity.error_message = format!(
                            "{}{}\n    ✅ VERIFIED: Direct call target matches next PC",
                            summary, debug_info
                        );
                    } else {
                        // Check if nextPC has module
                        let mut module_info: IMAGEHLP_MODULE64 = unsafe { std::mem::zeroed() };
                        module_info.SizeOfStruct = std::mem::size_of::<IMAGEHLP_MODULE64>() as u32;

                        let has_module = unsafe {
                            SymGetModuleInfo64(h_process, next_pc, &mut module_info).is_ok()
                        };

                        if has_module {
                            integrity.integrity_verified = true;
                            integrity.is_valid = true;
                            integrity.call_type = "trampoline".to_string();
                            let module_name = unsafe {
                                std::ffi::CStr::from_ptr(module_info.ImageName.as_ptr())
                                    .to_string_lossy()
                            };
                            integrity.error_message = format!(
                                "{}{}\n    ✅ Trampoline: Target in {}",
                                summary, debug_info, module_name
                            );
                        } else {
                            integrity.integrity_verified = false;
                            integrity.is_valid = false;
                            integrity.error_message = format!(
                                "{}{}\n    ❌ SUSPICIOUS: Call {:#018X} != NextPC {:#018X} (no module)",
                                summary, debug_info, integrity.call_target, next_pc
                            );
                        }
                    }
                } else if insn.reg_name.is_some() {
                    // Register indirect call
                    integrity.call_type = "indirect-reg".to_string();
                    integrity.integrity_verified = true;
                    integrity.is_valid = true;
                    integrity.error_message = format!(
                        "{}{}\n    ✅ Normal: Indirect call (register)",
                        summary, debug_info
                    );
                } else if insn.is_rip_relative {
                    // RIP-relative indirect call
                    integrity.call_target = insn.target.unwrap_or(0);
                    integrity.call_type = "indirect-rip".to_string();

                    if integrity.call_target == next_pc {
                        integrity.integrity_verified = true;
                        integrity.is_valid = true;
                        integrity.error_message = format!(
                            "{}{}\n    ✅ VERIFIED: RIP-relative call matches",
                            summary, debug_info
                        );
                    } else {
                        integrity.integrity_verified = true;
                        integrity.is_valid = true;
                        integrity.error_message = format!(
                            "{}{}\n      RIP-relative mismatch (possible thunk)",
                            summary, debug_info
                        );
                    }
                } else {
                    // Other memory indirect
                    integrity.call_type = "indirect-mem".to_string();
                    integrity.integrity_verified = true;
                    integrity.is_valid = true;
                    integrity.error_message = format!(
                        "{}{}\n    ✅ Normal: Indirect call (memory)",
                        summary, debug_info
                    );
                }
            } else if insn.is_jmp {
                // JMP instruction (possible tail call)
                integrity.has_jmp_instruction = true;
                integrity.instruction_str = format!("{} {}", insn.mnemonic, insn.op_str);

                if insn.is_direct && insn.target == Some(next_pc) {
                    integrity.call_target = next_pc;
                    integrity.call_type = "tail-call".to_string();
                    integrity.integrity_verified = true;
                    integrity.is_valid = true;
                    integrity.error_message = format!(
                        "{}{}\n    ✅ VERIFIED: Tail call (JMP to next PC)",
                        summary, debug_info
                    );
                } else if insn.is_direct {
                    integrity.call_type = "jmp-mismatch".to_string();
                    integrity.integrity_verified = true;
                    integrity.is_valid = true;
                    integrity.error_message = format!(
                        "{}{}\n      JMP found but target doesn't match",
                        summary, debug_info
                    );
                } else {
                    integrity.call_type = "indirect-jmp".to_string();
                    integrity.integrity_verified = true;
                    integrity.is_valid = true;
                    integrity.error_message = format!(
                        "{}{}\n      Indirect JMP (cannot verify)",
                        summary, debug_info
                    );
                }
            }
        } else {
            // No CALL/JMP found - check special cases
            if Self::is_system_dll(h_process, next_pc) {
                integrity.call_type = "trampoline".to_string();
                integrity.integrity_verified = true;
                integrity.is_valid = true;
                integrity.error_message = format!(
                    "{}{}\n     Trampoline: NextPC in system DLL",
                    summary, debug_info
                );
            } else if Self::is_executable_memory(h_process, next_pc) {
                integrity.call_type = "external-code".to_string();
                integrity.integrity_verified = true;
                integrity.is_valid = true;
                integrity.error_message = format!(
                    "{}{}\n    ✅ ACCEPTED: Call to executable memory ({:#018X})",
                    summary, debug_info, next_pc
                );
            } else {
                integrity.call_type = "unknown".to_string();
                integrity.integrity_verified = true;
                integrity.is_valid = true;
                integrity.error_message = format!(
                    "{}{}\n      Unknown: No CALL/JMP found (possible manual stack frame?)",
                    summary, debug_info
                );
            }
        }
    }
}

/// Check if symbol name indicates VEH dispatch function
pub fn is_veh_dispatch_symbol(symbol_name: &str) -> bool {
    const VEH_SYMBOLS: [&str; 2] = [
        "RtlpCallVectoredHandlers",
        "RtlpCallVectoredContinueHandlers",
    ];

    VEH_SYMBOLS.iter().any(|s| symbol_name.contains(s))
}

/// Check if symbol name indicates SEH handler function
pub fn is_seh_handler_symbol(symbol_name: &str) -> bool {
    const SEH_SYMBOLS: [&str; 7] = [
        "_except_handler4",
        "__C_specific_handler",
        "__CxxFrameHandler3",
        "__GSHandlerCheck",
        "__ehhandler",
        "_CxxFrameHandler3",
        "__CxxFrameHandler4",
    ];

    SEH_SYMBOLS.iter().any(|s| symbol_name.contains(s))
}
