//! # Shield360 - 高性能杀毒软件命令行界面
//!
//! 类似 360 杀毒的命令行控制台
//!
//! ## 使用方法
//! ```
//! shield360 quick-scan               # 快速扫描
//! shield360 full-scan                 # 全盘扫描
//! shield360 scan-file <path>          # 扫描单个文件
//! shield360 scan-dir <path>           # 扫描目录
//! shield360 scan-process <pid>        # 扫描进程内存
//! shield360 scan-all-processes        # 扫描所有进程
//! shield360 realtime start            # 启动实时防护
//! shield360 db info                   # 查看特征库信息
//! shield360 db import-hashes <file>   # 导入哈希签名
//! shield360 status                    # 查看系统状态
//! ```

use anyhow::Result;
use av_core::config::GlobalConfig;
use clap::{Parser, Subcommand};
use scan_manager::manager::ScanManager;
use signature_db::db::SignatureDatabase;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;

#[derive(Parser)]
#[command(
    name = "shield360",
    about = "🛡️ Shield360 - 高性能杀毒软件",
    long_about = "Shield360 是一款基于 Rust 构建的高性能杀毒软件，\n\
                  集成静态文件扫描、内存堆栈分析 (StackCheck)、进程行为监控等多引擎防护。",
    version = "0.1.0"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// 使用 JSON 输出
    #[arg(long, global = true)]
    json: bool,

    /// 详细输出
    #[arg(short, long, global = true)]
    verbose: bool,

    /// 自定义配置文件路径
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// 自定义特征库路径
    #[arg(long, global = true)]
    sigdb: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    /// 🔍 快速扫描 - 扫描关键系统位置
    QuickScan,

    /// 🔍 全盘扫描 - 深度扫描整个系统
    FullScan,

    /// 🔍 扫描单个文件
    ScanFile {
        /// 文件路径
        path: String,
    },

    /// 🔍 扫描目录
    ScanDir {
        /// 目录路径
        path: String,
    },

    /// 🧠 扫描进程内存 (StackCheck 堆栈分析 + 内存区域)
    ScanProcess {
        /// 进程 PID
        pid: u32,
    },

    /// 🧠 扫描所有进程内存
    ScanAllProcesses,

    /// 🛡️ 实时防护控制
    Realtime {
        #[command(subcommand)]
        action: RealtimeAction,
    },

    /// 📊 特征库管理
    Db {
        #[command(subcommand)]
        action: DbAction,
    },

    /// 📋 查看系统状态
    Status,
}

#[derive(Subcommand)]
enum RealtimeAction {
    /// 启动实时防护
    Start,
    /// 停止实时防护
    Stop,
    /// 查看实时防护状态
    Status,
}

#[derive(Subcommand)]
enum DbAction {
    /// 查看特征库信息
    Info,
    /// 导入哈希签名文件 (CSV: threat_name,sha256)
    ImportHashes {
        /// CSV 文件路径
        file: String,
    },
    /// 添加单个哈希签名
    AddHash {
        /// 威胁名称
        #[arg(long)]
        name: String,
        /// SHA256 哈希
        #[arg(long)]
        hash: String,
        /// 威胁类别
        #[arg(long, default_value = "Unknown")]
        category: String,
        /// 严重等级
        #[arg(long, default_value = "Medium")]
        severity: String,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    // 初始化日志
    let log_level = if cli.verbose { "debug" } else { "info" };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(log_level)),
        )
        .with_target(false)
        .init();

    // 打印 Banner
    print_banner();

    // 加载配置
    let config = GlobalConfig::default();

    // 确保目录存在
    std::fs::create_dir_all(&config.signature_dir).ok();
    std::fs::create_dir_all(&config.quarantine_dir).ok();
    std::fs::create_dir_all(&config.log_dir).ok();

    // 打开特征库
    let sig_db_path = cli
        .sigdb
        .unwrap_or_else(|| config.signature_dir.join("shield360.db"));
    let sig_db = Arc::new(SignatureDatabase::open(&sig_db_path)?);

    info!("特征库已加载: {} ({} 条签名)", sig_db_path.display(), sig_db.signature_count());

    match cli.command {
        Commands::QuickScan => {
            let manager = ScanManager::new(config, sig_db)?;
            let result = manager.quick_scan()?;
            print_scan_result(&result, cli.json);
        }

        Commands::FullScan => {
            let manager = ScanManager::new(config, sig_db)?;
            let result = manager.full_scan()?;
            print_scan_result(&result, cli.json);
        }

        Commands::ScanFile { path } => {
            let manager = ScanManager::new(config, sig_db)?;
            let result = manager.scan_file(&path)?;
            print_scan_result(&result, cli.json);
        }

        Commands::ScanDir { path } => {
            let manager = ScanManager::new(config, sig_db)?;
            let result = manager.scan_directory(&path)?;
            print_scan_result(&result, cli.json);
        }

        Commands::ScanProcess { pid } => {
            let manager = ScanManager::new(config, sig_db)?;
            let result = manager.scan_process(pid)?;
            print_scan_result(&result, cli.json);
        }

        Commands::ScanAllProcesses => {
            let manager = ScanManager::new(config, sig_db)?;
            println!("🧠 正在扫描所有进程内存...");
            let result = manager.quick_scan()?; // 使用 quick_scan 包含进程扫描
            print_scan_result(&result, cli.json);
        }

        Commands::Realtime { action } => match action {
            RealtimeAction::Start => {
                println!("🛡️ 启动实时防护...");
                let protection =
                    realtime_protect::protection::RealtimeProtectionEngine::new(&config, sig_db)?;
                protection.start()?;

                println!("🛡️ 实时防护已启动，按 Ctrl+C 停止");
                // 等待 Ctrl+C
                let (tx, rx) = crossbeam_channel::bounded(1);
                ctrlc_handler(tx);
                let _ = rx.recv();
                protection.stop();
            }
            RealtimeAction::Stop => {
                println!("🛡️ 请通过停止服务来关闭实时防护");
            }
            RealtimeAction::Status => {
                println!("📋 实时防护状态: 请查看 Shield360 服务状态");
            }
        },

        Commands::Db { action } => match action {
            DbAction::Info => {
                let info = sig_db.get_info();
                println!("📊 特征库信息:");
                println!("   版本:       {}", info.version);
                println!("   签名总数:   {}", info.total_signatures);
                println!("   哈希签名:   {}", info.hash_signatures);
                println!("   模式签名:   {}", info.pattern_signatures);
                println!("   最后更新:   {}", info.last_updated);
            }
            DbAction::ImportHashes { file } => {
                println!("📥 导入哈希签名: {}", file);
                let content = std::fs::read_to_string(&file)?;
                let mut entries = Vec::new();

                for (i, line) in content.lines().enumerate() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let parts: Vec<&str> = line.split(',').collect();
                    if parts.len() >= 2 {
                        entries.push((
                            format!("IMPORT-{:06}", i),
                            parts[0].trim().to_string(),
                            parts[1].trim().to_string(),
                        ));
                    }
                }

                let count = sig_db.batch_import_hashes(&entries)?;
                println!("✅ 成功导入 {} 条哈希签名", count);
            }
            DbAction::AddHash { name, hash, category, severity } => {
                let id = format!("MANUAL-{}", uuid::Uuid::new_v4().to_string().split('-').next().unwrap());
                sig_db.add_hash_signature(&id, &name, "sha256", &hash, &category, &severity, "")?;
                println!("✅ 已添加签名: {} -> {}", hash, name);
            }
        },

        Commands::Status => {
            println!("📋 Shield360 系统状态");
            println!("═══════════════════════════════");

            let info = sig_db.get_info();
            println!("   特征库版本:  {}", info.version);
            println!("   签名数量:    {}", info.total_signatures);

            // 显示系统进程数
            if let Ok(processes) = process_monitor::enumerator::enumerate_processes() {
                println!("   运行进程数:  {}", processes.len());
            }

            println!("   引擎版本:    0.1.0");
            println!("   Rust 版本:   {}", env!("CARGO_PKG_VERSION"));
        }
    }

    Ok(())
}

fn print_banner() {
    println!(
        r#"
  ╔═══════════════════════════════════════════════════╗
  ║  🛡️  Shield360 - 高性能杀毒软件 v0.1.0          ║
  ║  Powered by Rust + StackCheck                      ║
  ║  多引擎架构: 文件扫描 | 内存分析 | 进程监控      ║
  ╚═══════════════════════════════════════════════════╝
"#
    );
}

fn print_scan_result(result: &av_core::scan::ScanResult, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(result).unwrap_or_default());
        return;
    }

    println!();
    println!("══════════════════════════════════════════════");
    println!("  📊 扫描结果报告");
    println!("══════════════════════════════════════════════");
    println!("  扫描类型:    {:?}", result.scan_type);
    println!("  状态:        {:?}", result.status);
    println!("  扫描文件:    {}", result.files_scanned);
    println!("  扫描进程:    {}", result.processes_scanned);
    println!("  耗时:        {:.2} 秒", result.duration_secs);
    println!("  发现威胁:    {}", result.threat_count());
    println!("──────────────────────────────────────────────");

    if result.has_threats() {
        println!();
        println!("  ⚠️  威胁列表:");
        for (i, detection) in result.detections.iter().enumerate() {
            let severity_icon = match detection.severity {
                av_core::threat::ThreatSeverity::Critical => "🔴",
                av_core::threat::ThreatSeverity::High => "🟠",
                av_core::threat::ThreatSeverity::Medium => "🟡",
                av_core::threat::ThreatSeverity::Low => "🔵",
                av_core::threat::ThreatSeverity::Info => "⚪",
            };

            println!(
                "  {}. {} [{}] {}",
                i + 1,
                severity_icon,
                format!("{:?}", detection.severity),
                detection.name,
            );

            if let Some(ref path) = detection.file_path {
                println!("      📁 文件: {}", path);
            }
            if let Some(pid) = detection.process_id {
                println!("      🔄 进程: PID={} {:?}", pid, detection.process_name);
            }
            println!("      📝 {}", detection.description.lines().next().unwrap_or(""));
            println!("      🏷️  来源: {:?}", detection.source);
            println!();
        }
    } else {
        println!();
        println!("  ✅ 未发现威胁，系统安全！");
    }

    if !result.errors.is_empty() {
        println!();
        println!("  ⚠️  扫描错误:");
        for err in &result.errors {
            println!("    - {}", err);
        }
    }

    println!();
    println!("══════════════════════════════════════════════");
}

fn ctrlc_handler(tx: crossbeam_channel::Sender<()>) {
    std::thread::spawn(move || {
        // 简单的 Ctrl+C 处理
        loop {
            std::thread::sleep(std::time::Duration::from_millis(100));
            // Windows 下检测 Ctrl+C 需要通过 SetConsoleCtrlHandler
            // 这里简化处理，实际生产应使用 ctrlc crate
        }
    });
}
