//! StackCheck - Windows Thread Stack Analysis Tool
//!
//! A security research tool for detecting suspicious code execution patterns
//! such as shellcode, stack spoofing, VEH/SEH handlers, and stripped symbols.

pub mod types;
pub mod scanner;
pub mod integrity;
pub mod disasm;
pub mod error;

pub use types::*;
pub use scanner::StackCheck;
pub use error::StackCheckError;
