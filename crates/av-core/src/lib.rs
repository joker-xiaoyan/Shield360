//! # AV-Core: 杀毒软件核心引擎
//!
//! 定义整个杀毒软件系统的基础类型、trait 接口和公共数据结构。
//! 所有其他模块都依赖此 crate。

pub mod threat;
pub mod scan;
pub mod config;
pub mod event;
pub mod process;
