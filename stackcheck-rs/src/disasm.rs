//! Disassembly functionality using iced-x86 (pure Rust)

use crate::error::{Result, StackCheckError};
use crate::types::StackFrameInfo;
use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind};

/// Disassembler wrapper using iced-x86
pub struct Disassembler {
    bitness: u32,
}

/// Information about a found call/jmp instruction
#[derive(Debug, Clone)]
pub struct FoundInstruction {
    pub is_call: bool,
    pub is_jmp: bool,
    pub address: u64,
    pub size: usize,
    pub mnemonic: String,
    pub op_str: String,
    pub target: Option<u64>,
    pub is_direct: bool,
    pub is_rip_relative: bool,
    pub reg_name: Option<String>,
}

impl Disassembler {
    /// Create a new disassembler for x86-64
    pub fn new() -> Result<Self> {
        Ok(Self { bitness: 64 })
    }

    /// Disassemble code into a vector of instructions
    fn disassemble(&self, code: &[u8], address: u64) -> Vec<Instruction> {
        let mut decoder = Decoder::with_ip(self.bitness, code, address, DecoderOptions::NONE);
        let mut instructions = Vec::new();
        
        while decoder.can_decode() {
            let instruction = decoder.decode();
            instructions.push(instruction);
        }
        
        instructions
    }

    /// Format instruction to string
    fn format_instruction(&self, instruction: &Instruction) -> (String, String) {
        let mut formatter = IntelFormatter::new();
        let mut output = String::new();
        formatter.format(instruction, &mut output);
        
        // Split into mnemonic and operands
        let parts: Vec<&str> = output.splitn(2, ' ').collect();
        let mnemonic = parts.first().unwrap_or(&"").to_string();
        let operands = parts.get(1).unwrap_or(&"").to_string();
        
        (mnemonic, operands)
    }

    /// Check if instructions are valid (not encrypted/garbage)
    pub fn check_instruction_validity(&self, code: &[u8], num_instructions: usize) -> bool {
        if code.len() < 15 {
            return false;
        }

        let instructions = self.disassemble(code, 0);
        
        // Check if we have enough valid instructions
        if instructions.len() < num_instructions {
            return false;
        }
        
        // Check if instructions look valid (not all invalid/undefined)
        let valid_count = instructions.iter()
            .take(num_instructions)
            .filter(|i| i.mnemonic() != Mnemonic::INVALID)
            .count();
        
        valid_count >= num_instructions
    }

    /// Check if instruction is a CALL
    fn is_call_instruction(instruction: &Instruction) -> bool {
        matches!(instruction.mnemonic(), 
            Mnemonic::Call)
    }

    /// Check if instruction is a JMP
    fn is_jmp_instruction(instruction: &Instruction) -> bool {
        matches!(instruction.mnemonic(), 
            Mnemonic::Jmp)
    }

    /// Get call/jmp target if it's a direct call
    fn get_direct_target(instruction: &Instruction) -> Option<u64> {
        if instruction.op_count() > 0 {
            match instruction.op0_kind() {
                OpKind::NearBranch16 => Some(instruction.near_branch16() as u64),
                OpKind::NearBranch32 => Some(instruction.near_branch32() as u64),
                OpKind::NearBranch64 => Some(instruction.near_branch64()),
                OpKind::FarBranch16 => Some(instruction.far_branch16() as u64),
                OpKind::FarBranch32 => Some(instruction.far_branch32() as u64),
                _ => None,
            }
        } else {
            None
        }
    }

    /// Check if operand is a register
    fn is_register_operand(instruction: &Instruction) -> Option<String> {
        if instruction.op_count() > 0 {
            if let OpKind::Register = instruction.op0_kind() {
                let reg = instruction.op0_register();
                return Some(format!("{:?}", reg).to_lowercase());
            }
        }
        None
    }

    /// Check if operand is RIP-relative memory
    fn is_rip_relative(instruction: &Instruction) -> Option<u64> {
        if instruction.op_count() > 0 {
            if let OpKind::Memory = instruction.op0_kind() {
                if instruction.is_ip_rel_memory_operand() {
                    return Some(instruction.ip_rel_memory_address());
                }
            }
        }
        None
    }

    /// Search backward for CALL or JMP instruction before return address
    pub fn find_call_or_jmp_before_return(
        &self,
        code: &[u8],
        search_start: u64,
        return_address: u64,
        debug_info: &mut String,
    ) -> Option<FoundInstruction> {
        if code.len() < 15 {
            *debug_info = "Code too short".to_string();
            return None;
        }

        let instructions = self.disassemble(code, search_start);

        // Build debug information
        let mut debug = format!(
            "\n    Backtrace from {:#018X} (search {} bytes):\n",
            return_address,
            code.len()
        );
        debug.push_str(&format!("    Disassembled {} instructions\n", instructions.len()));

        // Show last 10 instructions
        let start_idx = if instructions.len() > 10 { instructions.len() - 10 } else { 0 };

        for (i, insn) in instructions.iter().enumerate().skip(start_idx) {
            let (mnemonic, operands) = self.format_instruction(insn);
            let marker = if insn.ip() + insn.len() as u64 >= return_address {
                " <--- RET"
            } else {
                ""
            };
            debug.push_str(&format!(
                "    [{}] {:#018X}: {:6} {}{}\n",
                i,
                insn.ip(),
                mnemonic,
                operands,
                marker
            ));
        }

        // Search backward for CALL or JMP
        for insn in instructions.iter().rev() {
            let insn_end = insn.ip() + insn.len() as u64;
            
            let is_call = Self::is_call_instruction(insn);
            let is_jmp = Self::is_jmp_instruction(insn);

            // Check if it's CALL or JMP that ends near return address
            if (is_call || is_jmp) && 
               (insn_end == return_address || 
                insn_end == return_address - 1 ||
                insn_end == return_address - 2) {
                
                let call_offset = (return_address as i64 - insn_end as i64) as i32;
                let (mnemonic, operands) = self.format_instruction(insn);

                debug.push_str(&format!(
                    "    [FOUND] {} at {:#018X}: {} {}\n",
                    if is_call { "CALL" } else { "JMP" },
                    insn.ip(),
                    mnemonic,
                    operands
                ));
                debug.push_str(&format!(
                    "            Offset from return: {} bytes\n",
                    call_offset
                ));

                // Analyze operands
                let mut found = FoundInstruction {
                    is_call,
                    is_jmp,
                    address: insn.ip(),
                    size: insn.len(),
                    mnemonic,
                    op_str: operands,
                    target: None,
                    is_direct: false,
                    is_rip_relative: false,
                    reg_name: None,
                };

                // Check for direct target
                if let Some(target) = Self::get_direct_target(insn) {
                    found.target = Some(target);
                    found.is_direct = true;
                    debug.push_str(&format!(
                        "            Type: DIRECT {}, Target: {:#018X}\n",
                        if is_call { "CALL" } else { "JMP" },
                        target
                    ));
                }
                // Check for register operand
                else if let Some(reg) = Self::is_register_operand(insn) {
                    found.reg_name = Some(reg.clone());
                    debug.push_str(&format!(
                        "            Type: INDIRECT {} (register: {})\n",
                        if is_call { "CALL" } else { "JMP" },
                        reg
                    ));
                }
                // Check for RIP-relative
                else if let Some(target) = Self::is_rip_relative(insn) {
                    found.target = Some(target);
                    found.is_rip_relative = true;
                    debug.push_str(&format!(
                        "            Type: INDIRECT {} (RIP-relative), Target: {:#018X}\n",
                        if is_call { "CALL" } else { "JMP" },
                        target
                    ));
                }
                // Other memory indirect
                else {
                    debug.push_str(&format!(
                        "            Type: INDIRECT {} (memory)\n",
                        if is_call { "CALL" } else { "JMP" }
                    ));
                }

                *debug_info = debug;
                return Some(found);
            }
        }

        debug.push_str("    [RESULT] No CALL or JMP found\n");
        *debug_info = debug;
        None
    }

    /// Disassemble code and format result
    pub fn disassemble_code(
        &self,
        code: &[u8],
        address: u64,
        max_insns: usize,
    ) -> Result<String> {
        let instructions = self.disassemble(code, address);
        
        if instructions.is_empty() {
            return Err(StackCheckError::DisassemblyError("No instructions decoded".to_string()));
        }

        let count = std::cmp::min(max_insns, instructions.len());
        let mut result = format!(
            "\n        Disassembled Code ({} instructions):\n",
            count
        );
        result.push_str("        +============================================================+\n");

        let mut formatter = IntelFormatter::new();
        
        for (i, insn) in instructions.iter().take(count).enumerate() {
            result.push_str(&format!(
                "        | [{:02}] {:#018X}  ",
                i,
                insn.ip()
            ));

            // Print machine code bytes (max 16 bytes)
            let start = (insn.ip() - address) as usize;
            let end = std::cmp::min(start + insn.len(), code.len());
            let bytes = &code[start..end];
            let bytes_to_show = std::cmp::min(16, bytes.len());
            for b in &bytes[..bytes_to_show] {
                result.push_str(&format!("{:02X} ", b));
            }
            if bytes.len() > 16 {
                result.push_str("...");
            }

            // Print instruction
            let mut output = String::new();
            formatter.format(insn, &mut output);
            result.push_str(&format!("  {}\n", output));
        }

        result.push_str("        +============================================================+");
        Ok(result)
    }

    /// Disassemble suspicious code and populate frame info
    pub fn disassemble_suspicious_code(
        &self,
        code: &[u8],
        address: u64,
        frame_info: &mut StackFrameInfo,
    ) -> Result<()> {
        // Save raw bytes (first 64 bytes)
        let bytes_to_save = std::cmp::min(64, code.len());
        frame_info.raw_bytes = code[..bytes_to_save].to_vec();

        // Disassemble
        frame_info.disassembly_result = self.disassemble_code(code, address, 10)?;
        frame_info.disassembly_result = format!(
            "\n        [Direct Read from Target Process]{}",
            frame_info.disassembly_result
        );
        frame_info.has_disassembly = true;

        Ok(())
    }
}

impl Default for Disassembler {
    fn default() -> Self {
        Self::new().expect("Failed to create disassembler")
    }
}
