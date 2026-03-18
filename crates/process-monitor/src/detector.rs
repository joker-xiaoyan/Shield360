//! 可疑进程行为检测器
//!
//! 分析进程行为模式，检测可疑活动

use anyhow::Result;
use av_core::threat::{DetectionSource, ThreatCategory, ThreatDetection, ThreatSeverity, ThreatAction};
use av_core::process::ProcessInfo;
use crate::enumerator;
use tracing::{debug, info, warn};

/// 进程行为检测器
pub struct ProcessDetector {
    /// 可疑进程名称模式
    suspicious_names: Vec<(String, ThreatSeverity, String)>,
    /// 可疑的父子进程关系
    suspicious_parent_child: Vec<(String, String, String)>,
}

impl ProcessDetector {
    pub fn new() -> Self {
        Self {
            suspicious_names: vec![
                // (进程名模式, 严重程度, 描述)
                ("mimikatz".into(), ThreatSeverity::Critical, "凭证窃取工具 Mimikatz".into()),
                ("cobaltstrike".into(), ThreatSeverity::Critical, "CobaltStrike Beacon".into()),
                ("beacon".into(), ThreatSeverity::High, "可能是 CobaltStrike Beacon".into()),
                ("meterpreter".into(), ThreatSeverity::Critical, "Metasploit Meterpreter".into()),
                ("psexec".into(), ThreatSeverity::High, "远程执行工具 PsExec".into()),
                ("nc.exe".into(), ThreatSeverity::High, "Netcat 网络工具".into()),
                ("ncat.exe".into(), ThreatSeverity::High, "Ncat 网络工具".into()),
                ("procdump".into(), ThreatSeverity::Medium, "进程内存转储工具".into()),
                ("lazagne".into(), ThreatSeverity::High, "密码恢复工具 LaZagne".into()),
                ("bloodhound".into(), ThreatSeverity::High, "AD 侦察工具 BloodHound".into()),
                ("rubeus".into(), ThreatSeverity::High, "Kerberos 攻击工具 Rubeus".into()),
                ("sharphound".into(), ThreatSeverity::High, "AD 收集器 SharpHound".into()),
            ],
            suspicious_parent_child: vec![
                // (父进程, 子进程, 描述) - 可疑的父子关系
                ("winword.exe".into(), "cmd.exe".into(), "Word 启动命令行".into()),
                ("winword.exe".into(), "powershell.exe".into(), "Word 启动 PowerShell".into()),
                ("excel.exe".into(), "cmd.exe".into(), "Excel 启动命令行".into()),
                ("excel.exe".into(), "powershell.exe".into(), "Excel 启动 PowerShell".into()),
                ("outlook.exe".into(), "cmd.exe".into(), "Outlook 启动命令行".into()),
                ("outlook.exe".into(), "powershell.exe".into(), "Outlook 启动 PowerShell".into()),
                ("svchost.exe".into(), "cmd.exe".into(), "Svchost 启动命令行".into()),
                ("wmiprvse.exe".into(), "powershell.exe".into(), "WMI 启动 PowerShell".into()),
            ],
        }
    }

    /// 检测所有进程的可疑行为
    pub fn scan_all_processes(&self) -> Result<Vec<ThreatDetection>> {
        let processes = enumerator::enumerate_processes()?;
        let mut detections = Vec::new();

        for process in &processes {
            // 1. 检查可疑进程名
            let name_detections = self.check_suspicious_name(process);
            detections.extend(name_detections);

            // 2. 检查可疑的父子进程关系
            let parent_detections = self.check_suspicious_parent_child(process, &processes);
            detections.extend(parent_detections);

            // 3. 检查无签名的可执行文件
            if let Some(ref path) = process.exe_path {
                if self.is_suspicious_location(path) {
                    let mut detection = ThreatDetection::new(
                        format!("Suspicious.Process.Location.{}", process.name),
                        ThreatCategory::Suspicious,
                        ThreatSeverity::Medium,
                        DetectionSource::BehaviorMonitor,
                        format!("进程 '{}' 从可疑位置运行: {}", process.name, path),
                    ).with_process(process.pid, &process.name);

                    detection.add_metadata("exe_path", path.clone());
                    detections.push(detection);
                }
            }
        }

        if !detections.is_empty() {
            info!("进程扫描发现 {} 个可疑行为", detections.len());
        }

        Ok(detections)
    }

    /// 检查可疑进程名
    fn check_suspicious_name(&self, process: &ProcessInfo) -> Vec<ThreatDetection> {
        let mut detections = Vec::new();
        let name_lower = process.name.to_lowercase();

        for (pattern, severity, description) in &self.suspicious_names {
            if name_lower.contains(pattern) {
                let detection = ThreatDetection::new(
                    format!("Suspicious.Tool.{}", pattern),
                    ThreatCategory::Backdoor,
                    *severity,
                    DetectionSource::BehaviorMonitor,
                    format!("{}: PID={} Path={:?}", description, process.pid, process.exe_path),
                )
                .with_process(process.pid, &process.name)
                .with_action(ThreatAction::TerminateProcess);

                detections.push(detection);
            }
        }

        detections
    }

    /// 检查可疑的父子进程关系
    fn check_suspicious_parent_child(
        &self,
        process: &ProcessInfo,
        all_processes: &[ProcessInfo],
    ) -> Vec<ThreatDetection> {
        let mut detections = Vec::new();
        let child_name = process.name.to_lowercase();

        // 查找父进程
        if let Some(parent) = all_processes.iter().find(|p| p.pid == process.parent_pid) {
            let parent_name = parent.name.to_lowercase();

            for (suspicious_parent, suspicious_child, description) in &self.suspicious_parent_child {
                if parent_name.contains(&suspicious_parent.to_lowercase())
                    && child_name.contains(&suspicious_child.to_lowercase())
                {
                    let mut detection = ThreatDetection::new(
                        format!("Suspicious.ParentChild.{}.{}", suspicious_parent, suspicious_child),
                        ThreatCategory::Suspicious,
                        ThreatSeverity::High,
                        DetectionSource::BehaviorMonitor,
                        format!(
                            "{}: {} (PID:{}) -> {} (PID:{})",
                            description, parent.name, parent.pid, process.name, process.pid
                        ),
                    ).with_process(process.pid, &process.name);

                    detection.add_metadata("parent_pid", parent.pid.to_string());
                    detection.add_metadata("parent_name", parent.name.clone());
                    detections.push(detection);
                }
            }
        }

        detections
    }

    /// 检查是否从可疑位置运行
    fn is_suspicious_location(&self, path: &str) -> bool {
        let path_lower = path.to_lowercase();

        let suspicious_locations = [
            r"\temp\",
            r"\tmp\",
            r"\appdata\local\temp\",
            r"\downloads\",
            r"\public\",
            r"\recycle",
            r"\programdata\",
        ];

        // 如果进程路径包含可疑位置且不是已知安全程序
        let known_safe = [
            "setup.exe",
            "installer.exe",
            "update.exe",
            "msiexec.exe",
        ];

        let in_suspicious_location = suspicious_locations.iter().any(|loc| path_lower.contains(loc));
        let is_known_safe = known_safe.iter().any(|safe| path_lower.ends_with(safe));

        in_suspicious_location && !is_known_safe
    }
}

impl Default for ProcessDetector {
    fn default() -> Self {
        Self::new()
    }
}
