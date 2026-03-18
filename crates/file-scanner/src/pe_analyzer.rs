//! PE 文件分析引擎
//!
//! 深度分析 Windows PE 可执行文件结构，检测可疑特征：
//! - 异常的节区属性（可写+可执行）
//! - 高熵值节区（加壳/加密）
//! - 可疑的导入函数组合
//! - TLS 回调检测
//! - 资源段异常

use anyhow::Result;
use av_core::threat::{DetectionSource, ThreatCategory, ThreatDetection, ThreatSeverity};
use goblin::pe::PE;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

/// PE 分析结果
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeAnalysisResult {
    /// 是否为有效的 PE 文件
    pub is_valid_pe: bool,
    /// 是否为 64 位
    pub is_64bit: bool,
    /// 是否为 DLL
    pub is_dll: bool,
    /// 入口点
    pub entry_point: u64,
    /// 镜像基地址
    pub image_base: u64,
    /// 节区信息
    pub sections: Vec<SectionInfo>,
    /// 导入的 DLL 和函数
    pub imports: Vec<ImportInfo>,
    /// 导出函数
    pub exports: Vec<String>,
    /// 可疑特征列表
    pub suspicious_indicators: Vec<SuspiciousIndicator>,
    /// 整体风险评分 (0-100)
    pub risk_score: u32,
    /// 是否有 TLS 回调
    pub has_tls_callbacks: bool,
    /// 编译时间戳
    pub timestamp: u32,
    /// 子系统类型
    pub subsystem: u16,
}

/// 节区信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub raw_size: u64,
    pub characteristics: u32,
    pub entropy: f64,
    /// 是否可执行
    pub is_executable: bool,
    /// 是否可写
    pub is_writable: bool,
    /// 是否可写且可执行（非常可疑）
    pub is_writable_executable: bool,
}

/// 导入信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportInfo {
    pub dll_name: String,
    pub functions: Vec<String>,
}

/// 可疑指标
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspiciousIndicator {
    pub indicator_type: IndicatorType,
    pub description: String,
    pub severity: ThreatSeverity,
    pub score: u32,
}

/// 可疑指标类型
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum IndicatorType {
    /// 节区属性异常
    SuspiciousSection,
    /// 高熵值
    HighEntropy,
    /// 可疑导入
    SuspiciousImport,
    /// TLS 回调
    TlsCallback,
    /// 入口点异常
    AbnormalEntryPoint,
    /// 加壳特征
    PackerDetected,
    /// 时间戳异常
    AbnormalTimestamp,
    /// 调试器对抗
    AntiDebug,
    /// 虚拟机对抗
    AntiVM,
    /// 进程注入
    ProcessInjection,
    /// 权限提升
    PrivilegeEscalation,
    /// 持久化
    Persistence,
    /// 信息窃取
    InfoStealing,
    /// 网络通信
    NetworkCommunication,
}

/// 可疑 API 调用组合定义
/// (组名, API列表, 指标类型, 基础分数, 最低命中数)
const SUSPICIOUS_IMPORT_GROUPS: &[(&str, &[&str], IndicatorType, u32, usize)] = &[
    // 进程注入相关（至少命中2个）
    ("进程注入API组合", &[
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
        "NtCreateThreadEx", "RtlCreateUserThread",
    ], IndicatorType::ProcessInjection, 25, 2),

    // 调试器对抗（至少命中2个）
    ("反调试API", &[
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess",
    ], IndicatorType::AntiDebug, 15, 2),

    // 虚拟机检测（至少命中2个）
    ("虚拟机检测API", &[
        "GetSystemFirmwareTable", "EnumSystemFirmwareEntries",
    ], IndicatorType::AntiVM, 10, 2),

    // 权限提升（至少命中3个，因为 OpenProcessToken 等在正常程序中也很常见）
    ("权限提升API", &[
        "AdjustTokenPrivileges", "OpenProcessToken",
        "LookupPrivilegeValue", "ImpersonateLoggedOnUser",
    ], IndicatorType::PrivilegeEscalation, 15, 3),

    // 信息窃取（只保留高置信API，移除常见注册表操作）
    ("信息窃取API", &[
        "CryptUnprotectData", "CredEnumerate",
    ], IndicatorType::InfoStealing, 20, 2),

    // 持久化（至少命中2个）
    ("持久化API", &[
        "CreateService", "StartService",
        "SetWindowsHookEx",
    ], IndicatorType::Persistence, 15, 2),

    // 网络通信（至少命中3个才触发，因为很多正常联网程序都用这些API）
    ("网络通信API", &[
        "InternetOpen", "InternetConnect", "HttpOpenRequest",
        "URLDownloadToFile", "WinHttpOpen",
    ], IndicatorType::NetworkCommunication, 10, 3),
];

/// 分析 PE 文件
pub fn analyze_pe(data: &[u8], file_path: &str) -> Result<PeAnalysisResult> {
    let pe = match PE::parse(data) {
        Ok(pe) => pe,
        Err(e) => {
            debug!("非有效PE文件 {}: {}", file_path, e);
            return Ok(PeAnalysisResult {
                is_valid_pe: false,
                is_64bit: false,
                is_dll: false,
                entry_point: 0,
                image_base: 0,
                sections: Vec::new(),
                imports: Vec::new(),
                exports: Vec::new(),
                suspicious_indicators: Vec::new(),
                risk_score: 0,
                has_tls_callbacks: false,
                timestamp: 0,
                subsystem: 0,
            });
        }
    };

    let is_64bit = pe.is_64;
    let is_dll = pe.is_lib;
    let entry_point = pe.entry as u64;
    let image_base = pe.image_base as u64;
    let timestamp = pe.header.coff_header.time_date_stamp;

    let subsystem = pe.header.optional_header
        .map(|oh| oh.windows_fields.subsystem)
        .unwrap_or(0);

    let mut suspicious_indicators = Vec::new();
    let mut risk_score: u32 = 0;

    // 分析节区
    let sections: Vec<SectionInfo> = pe.sections.iter().map(|sec| {
        let name = String::from_utf8_lossy(&sec.name).trim_end_matches('\0').to_string();
        let entropy = calculate_section_entropy(data, sec);
        let characteristics = sec.characteristics;

        let is_executable = (characteristics & 0x20000000) != 0; // IMAGE_SCN_MEM_EXECUTE
        let is_writable = (characteristics & 0x80000000) != 0; // IMAGE_SCN_MEM_WRITE
        let is_writable_executable = is_executable && is_writable;

        SectionInfo {
            name,
            virtual_address: sec.virtual_address as u64,
            virtual_size: sec.virtual_size as u64,
            raw_size: sec.size_of_raw_data as u64,
            characteristics,
            entropy,
            is_executable,
            is_writable,
            is_writable_executable,
        }
    }).collect();

    // 检查节区异常
    for sec in &sections {
        if sec.is_writable_executable {
            let ind = SuspiciousIndicator {
                indicator_type: IndicatorType::SuspiciousSection,
                description: format!("节区 '{}' 同时具有可写和可执行属性", sec.name),
                severity: ThreatSeverity::High,
                score: 20,
            };
            risk_score += ind.score;
            suspicious_indicators.push(ind);
        }

        if sec.entropy > 7.0 {
            let ind = SuspiciousIndicator {
                indicator_type: IndicatorType::HighEntropy,
                description: format!("节区 '{}' 熵值异常 ({:.2})，可能已加密或加壳", sec.name, sec.entropy),
                severity: ThreatSeverity::Medium,
                score: 15,
            };
            risk_score += ind.score;
            suspicious_indicators.push(ind);
        }
    }

    // 分析导入表
    let mut imports = Vec::new();
    let mut all_import_functions: Vec<String> = Vec::new();

    for import in &pe.imports {
        let dll_name = import.dll.to_string();
        let func_name = import.name.to_string();
        all_import_functions.push(func_name.clone());

        if let Some(dll_info) = imports.iter_mut().find(|i: &&mut ImportInfo| i.dll_name == dll_name) {
            dll_info.functions.push(func_name);
        } else {
            imports.push(ImportInfo {
                dll_name,
                functions: vec![func_name],
            });
        }
    }

    // 检查可疑导入组合
    for (group_name, apis, indicator_type, score, min_hits) in SUSPICIOUS_IMPORT_GROUPS {
        let match_count = apis.iter()
            .filter(|api| all_import_functions.iter().any(|f| f.contains(*api)))
            .count();

        if match_count >= *min_hits {
            let ind = SuspiciousIndicator {
                indicator_type: *indicator_type,
                description: format!("检测到{} (匹配 {}/{} 个API)", group_name, match_count, apis.len()),
                severity: if match_count >= min_hits + 1 { ThreatSeverity::High } else { ThreatSeverity::Medium },
                score: *score,
            };
            risk_score += ind.score;
            suspicious_indicators.push(ind);
        }
    }

    // 检查 TLS 回调（降低分数，很多正常程序也使用 TLS 回调）
    let has_tls_callbacks = pe.tls_data.is_some();
    if has_tls_callbacks {
        let ind = SuspiciousIndicator {
            indicator_type: IndicatorType::TlsCallback,
            description: "检测到 TLS 回调函数，可能用于反调试或早期代码执行".into(),
            severity: ThreatSeverity::Low,
            score: 5,
        };
        risk_score += ind.score;
        suspicious_indicators.push(ind);
    }

    // 检查时间戳异常
    if timestamp == 0 || timestamp > 2000000000 {
        let ind = SuspiciousIndicator {
            indicator_type: IndicatorType::AbnormalTimestamp,
            description: format!("PE 时间戳异常: 0x{:08X}", timestamp),
            severity: ThreatSeverity::Low,
            score: 5,
        };
        risk_score += ind.score;
        suspicious_indicators.push(ind);
    }

    // 导出函数
    let exports: Vec<String> = pe.exports.iter()
        .filter_map(|e| e.name.map(|n| n.to_string()))
        .collect();

    // 封顶 100
    risk_score = risk_score.min(100);

    debug!(
        "PE 分析完成: {} | 64bit={} DLL={} 节区={} 导入={} 风险={}",
        file_path, is_64bit, is_dll, sections.len(), imports.len(), risk_score
    );

    Ok(PeAnalysisResult {
        is_valid_pe: true,
        is_64bit,
        is_dll,
        entry_point,
        image_base,
        sections,
        imports,
        exports,
        suspicious_indicators,
        risk_score,
        has_tls_callbacks,
        timestamp,
        subsystem,
    })
}

/// 计算节区熵值 (Shannon Entropy)
///
/// 熵值 0-8，越高表示越随机/加密
fn calculate_section_entropy(file_data: &[u8], section: &goblin::pe::section_table::SectionTable) -> f64 {
    let offset = section.pointer_to_raw_data as usize;
    let size = section.size_of_raw_data as usize;

    if offset + size > file_data.len() || size == 0 {
        return 0.0;
    }

    let data = &file_data[offset..offset + size];
    calculate_entropy(data)
}

/// 计算数据块的 Shannon 熵
pub fn calculate_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut freq = [0u64; 256];
    for &byte in data {
        freq[byte as usize] += 1;
    }

    let len = data.len() as f64;
    let mut entropy = 0.0f64;

    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }

    entropy
}

/// 快速检查是否为 PE 文件（检查 MZ 头）
pub fn is_pe_file(data: &[u8]) -> bool {
    if data.len() < 64 {
        return false;
    }
    // MZ header
    data[0] == 0x4D && data[1] == 0x5A
}

/// 将 PE 分析结果转换为威胁检测
///
/// 为减少误报，仅在以下条件同时满足时才生成独立 detection：
/// 1. indicator 严重等级 >= High
/// 2. 整体 PE 风险评分 >= 50
pub fn pe_result_to_detections(result: &PeAnalysisResult, file_path: &str) -> Vec<ThreatDetection> {
    let mut detections = Vec::new();

    // 仅在整体风险评分足够高时才输出独立检测
    if result.risk_score < 50 {
        return detections;
    }

    for indicator in &result.suspicious_indicators {
        if indicator.severity >= ThreatSeverity::High {
            let category = match indicator.indicator_type {
                IndicatorType::ProcessInjection => ThreatCategory::DllInjection,
                IndicatorType::AntiDebug | IndicatorType::AntiVM => ThreatCategory::Suspicious,
                IndicatorType::PrivilegeEscalation => ThreatCategory::Exploit,
                IndicatorType::PackerDetected | IndicatorType::HighEntropy => ThreatCategory::Suspicious,
                _ => ThreatCategory::Suspicious,
            };

            let mut detection = ThreatDetection::new(
                format!("Suspicious.PE.{:?}", indicator.indicator_type),
                category,
                indicator.severity,
                DetectionSource::PeAnalysis,
                &indicator.description,
            ).with_file(file_path);

            detection.add_metadata("risk_score", result.risk_score.to_string());
            detection.add_metadata("indicator_type", format!("{:?}", indicator.indicator_type));

            detections.push(detection);
        }
    }

    detections
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entropy() {
        // 全零 -> 熵为 0
        let zeros = vec![0u8; 1024];
        assert!(calculate_entropy(&zeros) < 0.01);

        // 随机数据 -> 熵接近 8
        let random: Vec<u8> = (0..=255).cycle().take(1024).collect();
        let e = calculate_entropy(&random);
        assert!(e > 7.5 && e <= 8.0);
    }

    #[test]
    fn test_is_pe_file() {
        let mz_header = vec![0x4D, 0x5A, 0x90, 0x00];
        let padded: Vec<u8> = mz_header.into_iter().chain(std::iter::repeat(0).take(60)).collect();
        assert!(is_pe_file(&padded));

        assert!(!is_pe_file(&[0x00, 0x00]));
    }
}
