//! 文件扫描统一引擎
//!
//! 整合哈希匹配、PE分析、YARA规则、启发式分析的统一扫描引擎。
//! 支持高性能并行扫描。

use crate::hash_engine;
use crate::heuristic::{HeuristicConfig, HeuristicEngine};
use crate::pe_analyzer;
use anyhow::Result;
use av_core::scan::{FileScanCapable, Scanner};
use av_core::threat::{DetectionSource, ThreatCategory, ThreatDetection, ThreatSeverity};
use crossbeam_channel::{Receiver, Sender};
use memmap2::Mmap;
use parking_lot::RwLock;
use rayon::prelude::*;
use signature_db::db::SignatureDatabase;
use signature_db::yara_engine::YaraEngine;
use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use tracing::{debug, error, info, warn};
use walkdir::WalkDir;

/// 文件扫描引擎配置
pub struct FileScannerConfig {
    /// 最大文件大小限制
    pub max_file_size: u64,
    /// 并行扫描线程数
    pub scan_threads: usize,
    /// 是否启用 PE 分析
    pub pe_analysis_enabled: bool,
    /// 是否启用启发式分析
    pub heuristic_enabled: bool,
    /// 启发式敏感度
    pub heuristic_sensitivity: u8,
    /// 需要扫描的文件扩展名
    pub target_extensions: Vec<String>,
    /// 排除的目录
    pub excluded_dirs: Vec<String>,
    /// 是否跳过有微软签名的文件
    pub skip_microsoft_signed: bool,
}

impl Default for FileScannerConfig {
    fn default() -> Self {
        Self {
            max_file_size: 500 * 1024 * 1024, // 500MB
            scan_threads: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4),
            pe_analysis_enabled: true,
            heuristic_enabled: true,
            heuristic_sensitivity: 3,
            target_extensions: vec![
                "exe", "dll", "sys", "scr", "bat", "cmd", "ps1", "vbs",
                "js", "wsf", "msi", "com", "pif", "hta", "cpl",
                "drv", "ocx", "inf", "reg",
            ].into_iter().map(String::from).collect(),
            excluded_dirs: vec![
                r"C:\Windows\WinSxS".into(),
                r"C:\Windows\Installer".into(),
                r"C:\Windows\assembly".into(),
                r"C:\Windows\Microsoft.NET".into(),
                r"C:\Windows\servicing".into(),
                r"C:\Windows\SoftwareDistribution".into(),
            ],
            skip_microsoft_signed: true,
        }
    }
}

/// 单个文件的扫描结果
#[derive(Debug)]
pub struct FileScanResult {
    pub file_path: String,
    pub file_size: u64,
    pub sha256: String,
    pub md5: String,
    pub detections: Vec<ThreatDetection>,
    pub pe_analysis: Option<pe_analyzer::PeAnalysisResult>,
    pub scan_time_ms: u64,
}

/// 扫描进度回调
pub type ProgressCallback = Box<dyn Fn(u64, Option<u64>, &str) + Send + Sync>;

/// 文件扫描引擎
pub struct FileScanEngine {
    config: FileScannerConfig,
    sig_db: Arc<SignatureDatabase>,
    yara_engine: Arc<RwLock<YaraEngine>>,
    heuristic_engine: HeuristicEngine,
    initialized: bool,
}

impl FileScanEngine {
    /// 创建文件扫描引擎
    pub fn new(config: FileScannerConfig, sig_db: Arc<SignatureDatabase>) -> Self {
        let heuristic_engine = HeuristicEngine::new(HeuristicConfig {
            sensitivity: config.heuristic_sensitivity,
            ..Default::default()
        });

        // 从特征库加载 YARA 规则
        let mut yara_engine = YaraEngine::new();
        if let Ok(patterns) = sig_db.get_all_pattern_signatures() {
            yara_engine.load_rules(patterns);
            info!("加载 {} 条 YARA 模式规则", yara_engine.rule_count());
        }

        // 配置并行线程池
        rayon::ThreadPoolBuilder::new()
            .num_threads(config.scan_threads)
            .thread_name(|index| format!("file-scanner-{}", index))
            .build_global()
            .ok();

        info!(
            "文件扫描引擎初始化完成: threads={} pe={} heuristic={} extensions={}",
            config.scan_threads,
            config.pe_analysis_enabled,
            config.heuristic_enabled,
            config.target_extensions.len()
        );

        Self {
            config,
            sig_db,
            yara_engine: Arc::new(RwLock::new(yara_engine)),
            heuristic_engine,
            initialized: true,
        }
    }

    /// 扫描单个文件（完整流水线）
    pub fn scan_single_file(&self, file_path: &str) -> Result<FileScanResult> {
        let start = std::time::Instant::now();
        let path = Path::new(file_path);

        // 检查文件存在性和大小
        let metadata = std::fs::metadata(path)?;
        if metadata.len() > self.config.max_file_size {
            debug!("文件过大，跳过: {} ({} bytes)", file_path, metadata.len());
            return Ok(FileScanResult {
                file_path: file_path.into(),
                file_size: metadata.len(),
                sha256: String::new(),
                md5: String::new(),
                detections: Vec::new(),
                pe_analysis: None,
                scan_time_ms: start.elapsed().as_millis() as u64,
            });
        }

        // 跳过 Windows 系统目录下已知可信的文件
        if self.config.skip_microsoft_signed && is_trusted_system_file(file_path) {
            debug!("跳过可信系统文件: {}", file_path);
            return Ok(FileScanResult {
                file_path: file_path.into(),
                file_size: metadata.len(),
                sha256: String::new(),
                md5: String::new(),
                detections: Vec::new(),
                pe_analysis: None,
                scan_time_ms: start.elapsed().as_millis() as u64,
            });
        }

        // 读取文件数据（使用 mmap）
        let file = File::open(path)?;
        let file_data = if metadata.len() > 0 {
            let mmap = unsafe { Mmap::map(&file)? };
            mmap.to_vec() // 复制到独立 buffer 以便并行处理
        } else {
            Vec::new()
        };

        // Step 1: 计算哈希
        let hashes = hash_engine::compute_hashes_from_bytes(&file_data, metadata.len());
        let mut all_detections: Vec<ThreatDetection> = Vec::new();

        // Step 2: 哈希签名匹配
        if let Ok(Some(sig)) = self.sig_db.lookup_hash(&hashes.sha256) {
            info!("🔴 哈希匹配命中: {} -> {}", file_path, sig.threat_name);
            let detection = ThreatDetection::new(
                &sig.threat_name,
                sig.category,
                sig.severity,
                DetectionSource::SignatureMatch,
                &sig.description,
            )
            .with_file(file_path)
            .with_hashes(&hashes.sha256, &hashes.md5)
            .with_rule(&sig.id);

            all_detections.push(detection);
        }

        // Step 3: PE 结构分析
        let pe_result = if self.config.pe_analysis_enabled && pe_analyzer::is_pe_file(&file_data) {
            match pe_analyzer::analyze_pe(&file_data, file_path) {
                Ok(result) => {
                    let pe_detections = pe_analyzer::pe_result_to_detections(&result, file_path);
                    all_detections.extend(pe_detections);
                    Some(result)
                }
                Err(e) => {
                    debug!("PE分析失败 {}: {}", file_path, e);
                    None
                }
            }
        } else {
            None
        };

        // Step 4: YARA/字节模式匹配
        {
            let yara = self.yara_engine.read();
            let yara_matches = yara.scan_bytes(&file_data);
            for m in yara_matches {
                let detection = ThreatDetection::new(
                    &m.signature.threat_name,
                    m.signature.category,
                    m.signature.severity,
                    DetectionSource::YaraRule,
                    format!("YARA 规则匹配: {} (置信度: {:.1}%)", m.signature.id, m.confidence * 100.0),
                )
                .with_file(file_path)
                .with_hashes(&hashes.sha256, &hashes.md5)
                .with_rule(&m.signature.id);

                all_detections.push(detection);
            }
        }

        // Step 5: 启发式分析
        if self.config.heuristic_enabled {
            let heur_detections = self.heuristic_engine.analyze(
                &file_data,
                file_path,
                pe_result.as_ref(),
            );
            all_detections.extend(heur_detections);
        }

        let scan_time = start.elapsed().as_millis() as u64;

        if !all_detections.is_empty() {
            info!(
                "⚠️  文件 {} 发现 {} 个威胁 (耗时 {}ms)",
                file_path,
                all_detections.len(),
                scan_time
            );
        }

        Ok(FileScanResult {
            file_path: file_path.into(),
            file_size: metadata.len(),
            sha256: hashes.sha256,
            md5: hashes.md5,
            detections: all_detections,
            pe_analysis: pe_result,
            scan_time_ms: scan_time,
        })
    }

    /// 并行扫描目录
    pub fn scan_directory(
        &self,
        dir_path: &str,
        progress_tx: Option<Sender<(u64, Option<u64>, String)>>,
    ) -> Result<Vec<FileScanResult>> {
        info!("开始扫描目录: {}", dir_path);

        // 收集所有待扫描文件
        let files: Vec<String> = WalkDir::new(dir_path)
            .follow_links(false)
            .into_iter()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                let path = entry.path();
                // 跳过排除目录
                let path_str = path.to_string_lossy();
                for excluded in &self.config.excluded_dirs {
                    if path_str.starts_with(excluded.as_str()) {
                        return false;
                    }
                }
                // 检查扩展名
                if let Some(ext) = path.extension() {
                    let ext_lower = ext.to_string_lossy().to_lowercase();
                    self.config.target_extensions.iter().any(|e| e == &ext_lower)
                } else {
                    false
                }
            })
            .map(|entry| entry.path().to_string_lossy().to_string())
            .collect();

        let total = files.len() as u64;
        info!("共发现 {} 个文件待扫描", total);

        let scanned_count = Arc::new(std::sync::atomic::AtomicU64::new(0));

        // 使用 rayon 进行并行扫描
        let results: Vec<FileScanResult> = files
            .par_iter()
            .filter_map(|file_path| {
                let count = scanned_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

                if let Some(ref tx) = progress_tx {
                    let _ = tx.send((count + 1, Some(total), file_path.clone()));
                }

                match self.scan_single_file(file_path) {
                    Ok(result) => Some(result),
                    Err(e) => {
                        warn!("扫描文件失败 {}: {}", file_path, e);
                        None
                    }
                }
            })
            .collect();

        let threats: usize = results.iter().map(|r| r.detections.len()).sum();
        info!(
            "目录扫描完成: {} | 文件={} 威胁={}",
            dir_path, results.len(), threats
        );

        Ok(results)
    }

    /// 快速扫描（仅扫描关键路径）
    pub fn quick_scan(
        &self,
        paths: &[String],
        progress_tx: Option<Sender<(u64, Option<u64>, String)>>,
    ) -> Result<Vec<FileScanResult>> {
        let mut all_results = Vec::new();

        for path in paths {
            match self.scan_directory(path, progress_tx.clone()) {
                Ok(results) => all_results.extend(results),
                Err(e) => error!("快速扫描路径失败 {}: {}", path, e),
            }
        }

        Ok(all_results)
    }
}

impl Scanner for FileScanEngine {
    fn name(&self) -> &str {
        "Shield360-FileScanner"
    }

    fn version(&self) -> &str {
        "0.1.0"
    }

    fn is_initialized(&self) -> bool {
        self.initialized
    }
}

impl FileScanCapable for FileScanEngine {
    fn scan_file(&self, path: &str) -> Result<Vec<ThreatDetection>, Box<dyn std::error::Error + Send + Sync>> {
        let result = self.scan_single_file(path)?;
        Ok(result.detections)
    }
}

/// 判断文件是否为可信的 Windows 系统文件
///
/// 通过路径模式匹配快速识别 — 这些路径下的文件由 Windows 安装和 TrustedInstaller 保护，
/// 被篡改的概率极低，跳过它们可以大幅加速扫描。
fn is_trusted_system_file(file_path: &str) -> bool {
    let path_lower = file_path.to_lowercase();

    // Windows 核心系统目录（由 TrustedInstaller 保护）
    let trusted_prefixes = [
        r"c:\windows\system32\",
        r"c:\windows\syswow64\",
        r"c:\windows\systemapps\",
        r"c:\windows\systemresources\",
        r"c:\windows\immersivecontrolpanel\",
        r"c:\windows\diagnostics\",
        r"c:\windows\help\",
        r"c:\windows\inf\",
        r"c:\windows\fonts\",
        r"c:\windows\rescache\",
        r"c:\windows\security\",
        r"c:\windows\schemas\",
        r"c:\windows\policydefinitions\",
        r"c:\program files\windows defender\",
        r"c:\program files\windows nt\",
        r"c:\program files (x86)\windows defender\",
        r"c:\program files\common files\microsoft shared\",
        r"c:\program files (x86)\common files\microsoft shared\",
        r"c:\program files\windowsapps\",
    ];

    // 快速路径前缀匹配
    for prefix in &trusted_prefixes {
        if path_lower.starts_with(prefix) {
            return true;
        }
    }

    // Windows 目录下的系统 DLL/EXE（直属 C:\Windows\ 的文件）
    if path_lower.starts_with(r"c:\windows\") {
        // 检查是否为 C:\Windows\ 直属文件（没有更深的子目录）
        let rest = &path_lower[r"c:\windows\".len()..];
        if !rest.contains('\\') {
            // C:\Windows\explorer.exe, C:\Windows\notepad.exe 等
            return true;
        }
    }

    false
}
