//! 启发式分析引擎
//!
//! 基于行为特征和统计方法，检测未知威胁。
//! 不依赖签名库，通过分析文件的多维特征来判断恶意性。

use av_core::threat::{DetectionSource, ThreatCategory, ThreatDetection, ThreatSeverity};
use crate::pe_analyzer::{PeAnalysisResult, calculate_entropy};
use tracing::debug;

/// 启发式分析配置
pub struct HeuristicConfig {
    /// 敏感度等级 (1-5)
    pub sensitivity: u8,
    /// 风险分数阈值（超过则判定为可疑）
    pub risk_threshold: u32,
}

impl Default for HeuristicConfig {
    fn default() -> Self {
        Self {
            sensitivity: 3,
            risk_threshold: 70,
        }
    }
}

/// 启发式分析引擎
pub struct HeuristicEngine {
    config: HeuristicConfig,
}

impl HeuristicEngine {
    pub fn new(config: HeuristicConfig) -> Self {
        Self { config }
    }

    /// 对文件进行启发式分析
    pub fn analyze(
        &self,
        file_data: &[u8],
        file_path: &str,
        pe_result: Option<&PeAnalysisResult>,
    ) -> Vec<ThreatDetection> {
        let mut detections = Vec::new();
        let mut total_score: u32 = 0;
        let mut indicators: Vec<(String, u32)> = Vec::new();

        // 1. 整体文件熵值分析（提高阈值，正常压缩资源熵值也可达 7.2+）
        let file_entropy = calculate_entropy(file_data);
        if file_entropy > 7.5 {
            let score = ((file_entropy - 7.0) * 15.0) as u32;
            total_score += score;
            indicators.push((
                format!("文件整体熵值异常: {:.2} (可能加壳/加密)", file_entropy),
                score,
            ));
        }

        // 2. PE 结构分析（如果提供）
        if let Some(pe) = pe_result {
            // 可写+可执行节区（仅多个时才大幅加分，单个在某些合法程序中也存在）
            let rwx_count = pe.sections.iter().filter(|s| s.is_writable_executable).count();
            if rwx_count > 1 {
                let score = 15 * rwx_count as u32;
                total_score += score;
                indicators.push((
                    format!("{} 个节区同时可写和可执行", rwx_count),
                    score,
                ));
            } else if rwx_count == 1 {
                // 单个 RWX 节区仅轻微加分
                total_score += 8;
                indicators.push((
                    "1 个节区同时可写和可执行".to_string(),
                    8,
                ));
            }

            // 节区名称异常检测 — 仅在名称完全为空时加分（长名称可能是某些编译器合法行为）
            for sec in &pe.sections {
                if sec.name.is_empty() {
                    total_score += 5;
                    indicators.push((
                        format!("空节区名: '{}'", sec.name),
                        5,
                    ));
                }
            }

            // 加壳检测: 很少导入+极高熵值 = 典型加壳特征（提高门槛）
            let import_count: usize = pe.imports.iter().map(|i| i.functions.len()).sum();
            if import_count < 5 && file_entropy > 7.0 {
                let score = 25;
                total_score += score;
                indicators.push((
                    format!("疑似加壳: 仅 {} 个导入函数且熵值 {:.2}", import_count, file_entropy),
                    score,
                ));
            }

            // 累加 PE 分析的风险分数（降低权重，从 /2 改为 /3）
            total_score += pe.risk_score / 3;
        }

        // 3. 可疑字符串检测
        let suspicious_string_score = self.check_suspicious_strings(file_data);
        total_score += suspicious_string_score;
        if suspicious_string_score > 0 {
            indicators.push((
                format!("检测到可疑字符串模式 (score: {})", suspicious_string_score),
                suspicious_string_score,
            ));
        }

        // 4. Shellcode 模式检测
        let shellcode_score = self.check_shellcode_patterns(file_data);
        total_score += shellcode_score;
        if shellcode_score > 0 {
            indicators.push((
                format!("检测到 Shellcode 特征模式 (score: {})", shellcode_score),
                shellcode_score,
            ));
        }

        // 根据敏感度调整阈值
        let adjusted_threshold = match self.config.sensitivity {
            1 => self.config.risk_threshold + 20,
            2 => self.config.risk_threshold + 10,
            3 => self.config.risk_threshold,
            4 => self.config.risk_threshold.saturating_sub(10),
            5 => self.config.risk_threshold.saturating_sub(20),
            _ => self.config.risk_threshold,
        };

        // 判断是否超过阈值
        if total_score >= adjusted_threshold {
            let severity = match total_score {
                0..=49 => ThreatSeverity::Low,
                50..=74 => ThreatSeverity::Medium,
                75..=99 => ThreatSeverity::High,
                _ => ThreatSeverity::Critical,
            };

            let description = indicators.iter()
                .map(|(desc, score)| format!("- {} [+{}]", desc, score))
                .collect::<Vec<_>>()
                .join("\n");

            let mut detection = ThreatDetection::new(
                format!("Heuristic.Suspicious.Score{}", total_score),
                ThreatCategory::Suspicious,
                severity,
                DetectionSource::HeuristicAnalysis,
                format!("启发式分析评分: {}\n{}", total_score, description),
            ).with_file(file_path);

            detection.add_metadata("heuristic_score", total_score.to_string());
            detection.add_metadata("threshold", adjusted_threshold.to_string());

            detections.push(detection);
        }

        debug!(
            "启发式分析: {} | score={}/{} indicators={}",
            file_path, total_score, adjusted_threshold, indicators.len()
        );

        detections
    }

    /// 检测可疑字符串模式
    ///
    /// 注意：很多正常程序（浏览器、终端、开发工具、系统组件）都包含网络/注册表/Shell 相关字符串。
    /// 因此只检测明确具有恶意用途的组合模式，单独出现的常见 API 名/字符串不计分。
    fn check_suspicious_strings(&self, data: &[u8]) -> u32 {
        let text = String::from_utf8_lossy(data);
        let mut score = 0u32;

        // ---- 高置信度恶意字符串：单独出现即加分 ----
        let high_confidence_patterns = [
            ("mimikatz", 25u32),
            ("sekurlsa", 20),
            ("Invoke-Expression", 15),
            ("IEX(", 15),
            ("-EncodedCommand", 12),
            ("Invoke-Mimikatz", 25),
            ("Invoke-Shellcode", 20),
            ("Invoke-ReflectivePEInjection", 20),
            ("AmsiScanBuffer", 15),  // AMSI bypass
            ("amsi.dll", 10),
        ];

        for (pattern, weight) in high_confidence_patterns {
            if text.contains(pattern) {
                score += weight;
            }
        }

        // ---- 组合模式：同一文件中同时出现 2+ 个才加分 ----
        // 下载执行组合
        let download_execute: &[&str] = &[
            "DownloadString", "DownloadFile", "DownloadData",
            "URLDownloadToFile", "FromBase64String",
            "Start-Process", "Invoke-Item",
        ];
        let dl_hits = download_execute.iter().filter(|p| text.contains(*p)).count();
        if dl_hits >= 2 {
            score += 15;
        }

        // powershell 混淆/编码组合（powershell 本身不计分，需加上编码/隐藏参数）
        let ps_obfuscation: &[&str] = &[
            "-enc ", "-w hidden", "-windowstyle hidden",
            "-nop", "-noprofile", "-ep bypass",
            "-ExecutionPolicy Bypass",
        ];
        let ps_hits = ps_obfuscation.iter().filter(|p| text.contains(*p)).count();
        if ps_hits >= 2 {
            score += 15;
        }

        score.min(50) // 封顶
    }

    /// 检测 Shellcode 特征模式
    fn check_shellcode_patterns(&self, data: &[u8]) -> u32 {
        let mut score = 0u32;

        if data.len() < 16 {
            return 0;
        }

        // NOP sled 检测
        let mut nop_count = 0;
        for window in data.windows(1) {
            if window[0] == 0x90 {
                nop_count += 1;
            }
        }
        if nop_count > 100 {
            score += 15;
        }

        // 常见 shellcode 前缀模式
        let shellcode_patterns: &[&[u8]] = &[
            &[0xFC, 0x48, 0x83, 0xE4],           // CLD; SUB RSP (x64 meterpreter)
            &[0x48, 0x31, 0xC9, 0x48, 0x81],     // XOR RCX,RCX (x64 shellcode)
            &[0xEB, 0xFE],                         // JMP short $-2 (infinite loop)
            &[0x31, 0xC0, 0x50, 0x68],            // XOR EAX,EAX; PUSH (x86 shellcode)
            &[0x55, 0x8B, 0xEC, 0x83],            // PUSH EBP; MOV EBP,ESP (stack frame)
        ];

        for pattern in shellcode_patterns {
            if data.windows(pattern.len()).any(|w| w == *pattern) {
                score += 20;
                break; // 一次就够
            }
        }

        score.min(30)
    }
}

impl Default for HeuristicEngine {
    fn default() -> Self {
        Self::new(HeuristicConfig::default())
    }
}
