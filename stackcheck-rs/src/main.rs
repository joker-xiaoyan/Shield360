//! StackCheck - Windows Thread Stack Analysis Tool
//!
//! Command-line interface for stack analysis and suspicious activity detection.

use anyhow::Result;
use clap::Parser;
use serde::Serialize;
use stackcheck::{
    scanner::{find_process_id_by_name, StackCheck},
    StackScanConfig, StackScanResult, SuspiciousLevel, ThreadStackNode,
};

/// StackCheck - Windows Thread Stack Analysis Tool
#[derive(Parser, Debug)]
#[command(name = "stackcheck")]
#[command(author = "StackCheck Contributors")]
#[command(version = "1.0.0")]
#[command(about = "Detects suspicious code execution patterns in Windows processes")]
#[command(long_about = None)]
struct Args {
    /// Show all stack frames (default: only show suspicious frames)
    #[arg(short = 'v', long)]
    verbose: bool,

    /// Output in JSON format
    #[arg(long)]
    json: bool,

    /// Maximum stack depth to capture
    #[arg(long, default_value = "10")]
    depth: i32,

    /// Suspend threads during capture
    #[arg(long, default_value = "true")]
    suspend: bool,

    /// Don't suspend threads during capture
    #[arg(long)]
    no_suspend: bool,

    /// Include system threads (PID < 10)
    #[arg(long)]
    system: bool,

    /// Show integrity check debug info for all frames
    #[arg(long)]
    debug_integrity: bool,

    /// Scan specific process by ID
    #[arg(long)]
    pid: Option<u32>,

    /// Scan specific process by name (e.g., notepad.exe)
    #[arg(long)]
    pname: Option<String>,
}

/// JSON output structure
#[derive(Serialize)]
struct JsonOutput {
    #[serde(rename = "totalThreads")]
    total_threads: u32,
    #[serde(rename = "totalFrames")]
    total_frames: u32,
    threads: Vec<JsonThread>,
}

#[derive(Serialize)]
struct JsonThread {
    #[serde(rename = "threadId")]
    thread_id: u32,
    #[serde(rename = "processId")]
    process_id: u32,
    #[serde(rename = "hasContext")]
    has_context: bool,
    context: Option<JsonContext>,
    #[serde(rename = "frameCount")]
    frame_count: usize,
    #[serde(rename = "stackFrames")]
    stack_frames: Vec<JsonFrame>,
}

#[derive(Serialize)]
struct JsonContext {
    rip: String,
    rsp: String,
}

#[derive(Serialize)]
struct JsonFrame {
    index: usize,
    #[serde(rename = "addrPC")]
    addr_pc: String,
    #[serde(rename = "addrReturn")]
    addr_return: String,
    #[serde(rename = "addrFrame")]
    addr_frame: String,
    #[serde(rename = "addrStack")]
    addr_stack: String,
    module: String,
    symbol: String,
    displacement: u64,
    #[serde(rename = "suspiciousLevel")]
    suspicious_level: u8,
    integrity: JsonIntegrity,
}

#[derive(Serialize)]
struct JsonIntegrity {
    #[serde(rename = "isValid")]
    is_valid: bool,
    #[serde(rename = "hasCallInstruction")]
    has_call_instruction: bool,
    #[serde(rename = "hasJmpInstruction")]
    has_jmp_instruction: bool,
    #[serde(rename = "callTarget")]
    call_target: String,
    #[serde(rename = "callOffset")]
    call_offset: i32,
    #[serde(rename = "callType")]
    call_type: String,
    instruction: String,
    #[serde(rename = "integrityVerified")]
    integrity_verified: bool,
    #[serde(rename = "errorMessage")]
    error_message: String,
}

fn format_addr(addr: u64) -> String {
    format!("{:#018X}", addr)
}

fn print_json_output(result: &StackScanResult) {
    let threads: Vec<JsonThread> = result
        .threads
        .iter()
        .map(|node| {
            let context = if node.has_context {
                Some(JsonContext {
                    rip: format_addr(node.context_rip),
                    rsp: format_addr(node.context_rsp),
                })
            } else {
                None
            };

            let stack_frames: Vec<JsonFrame> = node
                .stack_frames
                .iter()
                .enumerate()
                .map(|(i, frame)| JsonFrame {
                    index: i,
                    addr_pc: format_addr(frame.addr_pc),
                    addr_return: format_addr(frame.addr_return),
                    addr_frame: format_addr(frame.addr_frame),
                    addr_stack: format_addr(frame.addr_stack),
                    module: frame.module_name.clone(),
                    symbol: frame.symbol_name.clone(),
                    displacement: frame.symbol_displacement,
                    suspicious_level: frame.suspicious_level as u8,
                    integrity: JsonIntegrity {
                        is_valid: frame.integrity.is_valid,
                        has_call_instruction: frame.integrity.has_call_instruction,
                        has_jmp_instruction: frame.integrity.has_jmp_instruction,
                        call_target: format_addr(frame.integrity.call_target),
                        call_offset: frame.integrity.call_offset,
                        call_type: frame.integrity.call_type.clone(),
                        instruction: frame.integrity.instruction_str.clone(),
                        integrity_verified: frame.integrity.integrity_verified,
                        error_message: frame.integrity.error_message.clone(),
                    },
                })
                .collect();

            JsonThread {
                thread_id: node.thread_id,
                process_id: node.process_id,
                has_context: node.has_context,
                context,
                frame_count: node.stack_frames.len(),
                stack_frames,
            }
        })
        .collect();

    let output = JsonOutput {
        total_threads: result.total_threads,
        total_frames: result.total_frames,
        threads,
    };

    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}

fn print_text_output(eye: &StackCheck, config: &StackScanConfig) {
    println!("StackCheck - Stack Walker with SleepMask Detection");
    println!("===============================================\n");

    println!("Scan completed!");
    println!("Total Threads: {}", eye.get_total_threads());
    println!("Total Stack Frames: {}\n", eye.get_total_frames());

    if !config.verbose {
        println!("Mode: Suspicious frames only (use -v for verbose)\n");
    }

    println!("Thread Details:");
    println!("===============");

    let mut threads_with_suspicious = 0usize;
    let mut total_suspicious = 0usize;
    let mut shellcode_count = 0usize;
    let mut veh_count = 0usize;
    let mut seh_count = 0usize;
    let mut stripped_count = 0usize;
    let mut stack_spoofing_count = 0usize;

    eye.for_each_thread(|node: &ThreadStackNode| {
        // Count suspicious frames
        let mut thread_suspicious = 0usize;
        let mut thread_shellcode = 0usize;
        let mut thread_veh = 0usize;
        let mut thread_seh = 0usize;
        let mut thread_stripped = 0usize;
        let mut thread_stack_spoofing = 0usize;

        for frame in &node.stack_frames {
            if frame.suspicious_level != SuspiciousLevel::None {
                thread_suspicious += 1;
                match frame.suspicious_level {
                    SuspiciousLevel::Shellcode => thread_shellcode += 1,
                    SuspiciousLevel::Veh => thread_veh += 1,
                    SuspiciousLevel::Seh => thread_seh += 1,
                    SuspiciousLevel::Stripped => thread_stripped += 1,
                    SuspiciousLevel::StackSpoofing => thread_stack_spoofing += 1,
                    _ => {}
                }
            }
        }

        // Skip threads without suspicious frames (unless verbose)
        if !config.verbose && thread_suspicious == 0 {
            return;
        }

        threads_with_suspicious += 1;
        total_suspicious += thread_suspicious;
        shellcode_count += thread_shellcode;
        veh_count += thread_veh;
        seh_count += thread_seh;
        stripped_count += thread_stripped;
        stack_spoofing_count += thread_stack_spoofing;

        println!(
            "\nThread ID: {} (Process ID: {})",
            node.thread_id, node.process_id
        );

        if node.has_context {
            println!(
                "  Context: RIP={:#X}, RSP={:#X}",
                node.context_rip, node.context_rsp
            );
        }

        if thread_suspicious > 0 {
            println!("  [!] SUSPICIOUS: {} suspicious frames detected", thread_suspicious);
            if thread_shellcode > 0 { println!("      - Shellcode: {}", thread_shellcode); }
            if thread_veh > 0 { println!("      - VEH: {}", thread_veh); }
            if thread_seh > 0 { println!("      - SEH: {}", thread_seh); }
            if thread_stripped > 0 { println!("      - Stripped: {}", thread_stripped); }
            if thread_stack_spoofing > 0 { println!("      - Stack Spoofing: {}", thread_stack_spoofing); }
        }

        println!("  Stack Frames ({} total):", node.stack_frames.len());

        for (i, frame) in node.stack_frames.iter().enumerate() {
            let is_suspicious = frame.suspicious_level != SuspiciousLevel::None;
            let should_print = config.verbose || is_suspicious;

            if !should_print {
                continue;
            }

            if is_suspicious {
                let suspicious_type = match frame.suspicious_level {
                    SuspiciousLevel::Shellcode => "[SHELLCODE]",
                    SuspiciousLevel::Veh => "[VEH]",
                    SuspiciousLevel::Seh => "[SEH]",
                    SuspiciousLevel::Stripped => "[STRIPPED]",
                    SuspiciousLevel::StackSpoofing => "[STACK SPOOFING]",
                    _ => "[SUSPICIOUS]",
                };

                println!(
                    "    [{}] {} {:#018X} {}!{}+{:#X}",
                    i,
                    suspicious_type,
                    frame.addr_pc,
                    frame.module_name,
                    frame.symbol_name,
                    frame.symbol_displacement
                );

                // Print hex bytes for shellcode, VEH, and SEH
                if matches!(
                    frame.suspicious_level,
                    SuspiciousLevel::Shellcode | SuspiciousLevel::Veh | SuspiciousLevel::Seh
                ) && !frame.raw_bytes.is_empty()
                {
                    print!("        Hex: ");
                    for b in frame.raw_bytes.iter().take(32) {
                        print!("{:02X}", b);
                    }
                    println!();
                }

                // Print integrity check details for stack spoofing
                if frame.suspicious_level == SuspiciousLevel::StackSpoofing {
                    println!(
                        "        Integrity: {}",
                        if frame.integrity.integrity_verified { "[PASS]" } else { "[FAIL]" }
                    );
                    if !frame.integrity.error_message.is_empty() {
                        for line in frame.integrity.error_message.lines() {
                            println!("        {}", line);
                        }
                    }
                }
            } else {
                println!(
                    "    [{}] {:#018X} {}!{}+{:#X}",
                    i,
                    frame.addr_pc,
                    frame.module_name,
                    frame.symbol_name,
                    frame.symbol_displacement
                );

                // Print integrity info for normal frames
                if !frame.integrity.error_message.is_empty() && !frame.integrity.call_type.is_empty() {
                    print!("        Type: {}", frame.integrity.call_type);
                    if !frame.integrity.instruction_str.is_empty() {
                        print!(" ({})", frame.integrity.instruction_str);
                    }
                    if frame.integrity.call_offset > 0 {
                        print!(" [+{} bytes]", frame.integrity.call_offset);
                    }
                    println!();

                    if frame.integrity.has_call_instruction && frame.integrity.call_target != 0 {
                        print!(
                            "        ReturnAddr: {:#018X} | CallTarget: {:#018X} | NextPC: {:#018X}",
                            frame.addr_return, frame.integrity.call_target, frame.addr_pc
                        );
                        if frame.integrity.integrity_verified {
                            println!(" [MATCH]");
                        } else {
                            println!(" [MISMATCH]");
                        }
                    } else if frame.integrity.has_jmp_instruction {
                        println!(
                            "        ReturnAddr: {:#018X} | JMPTarget: {:#018X} | NextPC: {:#018X} [TAIL CALL]",
                            frame.addr_return, frame.integrity.call_target, frame.addr_pc
                        );
                    }
                }
            }

            // Print detailed integrity debug info if requested
            if config.debug_integrity && !frame.integrity.error_message.is_empty() {
                for line in frame.integrity.error_message.lines() {
                    println!("        {}", line);
                }
            }
        }
    });

    println!();

    if !config.verbose {
        println!("Summary:");
        println!("========");
        println!(
            "Threads with suspicious frames: {}/{}",
            threads_with_suspicious,
            eye.get_total_threads()
        );
        println!("Total suspicious frames: {}", total_suspicious);
        if total_suspicious > 0 {
            println!("  - Shellcode (no module): {}", shellcode_count);
            println!("  - VEH (Vectored Exception Handlers): {}", veh_count);
            println!("  - SEH (Structured Exception Handlers): {}", seh_count);
            println!("  - Stripped (no symbols): {}", stripped_count);
            println!("  - Stack Spoofing (SleepMask): {}", stack_spoofing_count);
        }
    }
}

fn main() -> Result<()> {
    let args = Args::parse();

    // Build config
    let mut config = StackScanConfig {
        max_depth: args.depth,
        suspend_thread: !args.no_suspend && args.suspend,
        include_system_threads: args.system,
        verbose: args.verbose,
        debug_integrity: args.debug_integrity,
        target_process_id: 0,
    };

    // Handle PID or process name
    if let Some(pid) = args.pid {
        config.target_process_id = pid;
    } else if let Some(ref pname) = args.pname {
        match find_process_id_by_name(pname) {
            Ok(pid) => {
                println!("Found process '{}' with PID: {}", pname, pid);
                config.target_process_id = pid;
            }
            Err(e) => {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
    }

    // Create StackCheck and scan
    let eye = match StackCheck::new(&config) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    };

    // Output
    if args.json {
        print_json_output(eye.get_result());
    } else {
        print_text_output(&eye, &config);
    }

    Ok(())
}
