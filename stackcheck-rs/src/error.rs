//! Error types for StackCheck

use thiserror::Error;

/// StackCheck error types
#[derive(Error, Debug)]
pub enum StackCheckError {
    #[error("Failed to create toolhelp snapshot: {0}")]
    SnapshotError(String),

    #[error("Failed to open process {pid}: {message}")]
    ProcessOpenError { pid: u32, message: String },

    #[error("Failed to open thread {tid}: {message}")]
    ThreadOpenError { tid: u32, message: String },

    #[error("Failed to get thread context: {0}")]
    ContextError(String),

    #[error("Failed to read process memory at {address:#x}: {message}")]
    MemoryReadError { address: u64, message: String },

    #[error("Symbol initialization failed: {0}")]
    SymbolInitError(String),

    #[error("Stack walk failed: {0}")]
    StackWalkError(String),

    #[error("Capstone disassembly error: {0}")]
    DisassemblyError(String),

    #[error("Windows API error: {0}")]
    WindowsError(#[from] windows::core::Error),

    #[error("Process not found: {0}")]
    ProcessNotFound(String),

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),
}

pub type Result<T> = std::result::Result<T, StackCheckError>;
