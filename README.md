<p align="center">
  <img src="crates/av-gui/icons/icon.png" width="120" alt="Shield360 Logo" />
</p>

<h1 align="center">Shield360</h1>

<p align="center">
  <strong>基于 Rust 构建的高性能 Windows 终端安全防护系统 (EDR)</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/language-Rust-orange?style=flat-square" />
  <img src="https://img.shields.io/badge/platform-Windows-blue?style=flat-square" />
  <img src="https://img.shields.io/badge/GUI-Tauri%202-purple?style=flat-square" />
  <img src="https://img.shields.io/badge/version-0.1.0-green?style=flat-square" />
  <img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" />
</p>

---

## 📖 简介

Shield360 是一款面向 Windows 平台的智能终端安全防护软件，采用纯 Rust 实现，集成多引擎架构：**静态文件扫描**、**内存堆栈分析**、**进程行为监控**和**实时防护**四位一体。

项目提供三种运行模式：
- 🖥️ **桌面 GUI** — 基于 Tauri 2 的现代化界面，类 360 安全卫士风格
- ⌨️ **命令行 CLI** — 适合自动化脚本和高级用户
- 🔧 **Windows 服务** — 后台常驻守护进程，静默防护

---

## ✨ 核心功能

| 功能模块 | 描述 |
|---|---|
| **文件扫描** | PE 文件分析、签名匹配、熵值检测、哈希校验（SHA-256 / MD5） |
| **内存扫描** | 集成 StackCheck 引擎，线程堆栈分析 + 内存区域特征检测，识别注入和篡改 |
| **进程监控** | 实时检测进程创建/终止、DLL 注入行为、可疑父子进程关系 |
| **实时防护** | 文件系统变更监控 + 新进程自动扫描，威胁即时拦截 |
| **定期扫描** | 可配置间隔的后台自动内存扫描，持续巡检无需手动触发 |
| **特征库** | 基于 SQLite 的本地签名数据库 + YARA 规则引擎 |
| **扫描历史** | 完整的扫描记录和防护事件日志 |
| **隔离区** | 威胁文件安全隔离与恢复管理 |

---

## 🏗️ 项目架构

```
Shield360/
├── Cargo.toml                  # Workspace 根配置
├── build_installer.bat         # 一键构建安装程序脚本
│
├── stackcheck-rs/              # StackCheck 引擎（线程堆栈分析工具）
│   └── src/
│       ├── scanner.rs          #   核心扫描器 - 线程栈采集与分析
│       ├── disasm.rs           #   x86/x64 反汇编引擎
│       ├── types.rs            #   数据类型定义
│       ├── error.rs            #   错误类型
│       └── main.rs             #   独立命令行工具入口
│
└── crates/                     # 功能模块（Workspace 成员）
    ├── av-core/                #   🧱 核心层 - 基础类型、配置、威胁模型
    ├── signature-db/           #   📚 特征库 - 签名管理、YARA 规则
    ├── file-scanner/           #   📄 文件扫描引擎 - PE 分析、签名匹配
    ├── memory-scanner/         #   🧠 内存扫描引擎 - StackCheck 集成
    ├── process-monitor/        #   👁️ 进程监控 - 创建/终止/注入检测
    ├── realtime-protect/       #   🛡️ 实时防护 - 文件监控 + 进程防护
    ├── scan-manager/           #   🎯 扫描管理器 - 统一调度中心
    ├── av-cli/                 #   ⌨️ CLI 界面 (shield360)
    ├── av-service/             #   🔧 Windows 服务 (shield360-svc)
    └── av-gui/                 #   🖥️ 桌面 GUI (shield360-gui)
        ├── src/                #     Tauri 后端 (Rust)
        │   ├── main.rs         #       应用入口
        │   ├── state.rs        #       全局状态管理
        │   └── commands.rs     #       前后端命令桥接
        └── frontend/           #     前端界面
            ├── index.html      #       页面结构
            ├── styles.css      #       样式
            └── app.js          #       交互逻辑
```

### 模块依赖关系

```
av-gui / av-cli / av-service          ← 应用层（三种运行模式）
         │
    scan-manager                       ← 调度层（统一扫描管理）
         │
    ┌────┼────────┐
    │    │        │
file-scanner  memory-scanner  realtime-protect   ← 引擎层
    │    │        │                │
    │    │   stackcheck-rs         │
    │    │        │                │
    └────┼────────┘                │
         │                    process-monitor     ← 监控层
         │
    ┌────┴────┐
 av-core  signature-db                            ← 基础层
```

---

## 🚀 快速开始

### 环境要求

- **操作系统**：Windows 10/11（x86_64）
- **Rust**：1.75+ ([安装 Rust](https://rustup.rs/))
- **Node.js**：18+（仅 GUI 构建需要，用于 Tauri CLI）
- **Visual Studio Build Tools**：C++ 构建工具链

### 编译

```bash
# 克隆项目
git clone <repo-url> && cd Shield360

# 编译所有模块（Debug）
cargo build

# 编译 Release 版本
cargo build --release
```

### 运行

#### 桌面 GUI（推荐）

```bash
# 开发模式（热重载）
cd crates/av-gui && npx tauri dev

# 或直接运行编译产物
cargo run --package av-gui
```

#### 命令行 CLI

```bash
# 快速扫描
cargo run --package av-cli -- quick-scan

# 全盘扫描
cargo run --package av-cli -- full-scan

# 扫描指定目录
cargo run --package av-cli -- custom-scan --path "C:\Users"

# 扫描进程内存
cargo run --package av-cli -- memory-scan

# 扫描指定进程
cargo run --package av-cli -- memory-scan --pid 1234
```

#### Windows 服务

```bash
# 运行后台服务守护进程
cargo run --package av-service
```

---

## 📦 编译与构建安装包

### 环境准备

构建安装包前，请确保以下工具已安装：

| 工具 | 要求 | 用途 | 安装方式 |
|---|---|---|---|
| **Rust** | 1.75+ | 编译所有 Rust 代码 | [rustup.rs](https://rustup.rs/) |
| **Node.js** | 18+ | Tauri CLI 运行环境 | [nodejs.org](https://nodejs.org/) |
| **Tauri CLI** | 2.x | 打包 GUI 为安装程序 | `npm install -g @tauri-apps/cli` |
| **VS Build Tools** | 2019+ | C/C++ 链接器 + Windows SDK | [Visual Studio](https://visualstudio.microsoft.com/downloads/) |
| **WebView2** | 已内置 | Win10/11 默认自带 | [下载 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) |

> 💡 Tauri CLI 会在构建时自动检查，如未安装脚本会尝试自动安装。

### 方式一：一键构建（推荐）

项目根目录提供了 `build_installer.bat` 一键构建脚本：

```bash
# 在项目根目录执行
build_installer.bat
```

脚本会自动完成：
1. **环境检查** — 验证 npx、Tauri CLI 是否可用
2. **Release 编译** — 编译全部 Rust 代码（首次约 10-15 分钟）
3. **打包安装程序** — 同时生成 NSIS 和 MSI 两种安装包

构建成功后输出路径：

```
target/release/bundle/
├── nsis/
│   └── Shield360_0.1.0_x64-setup.exe    ← NSIS 安装包（推荐）
└── msi/
    └── Shield360_0.1.0_x64_en-US.msi    ← MSI 安装包
```

### 方式二：手动分步构建

如需更灵活的控制，可手动执行各步骤：

```bash
# Step 1: 编译 Release 版本（所有二进制）
cargo build --release

# Step 2: 进入 GUI crate 目录
cd crates/av-gui

# Step 3: 用 Tauri CLI 构建安装包
npx tauri build
```

#### 仅构建特定安装包格式

```bash
# 仅生成 NSIS 安装包
npx tauri build --bundles nsis

# 仅生成 MSI 安装包
npx tauri build --bundles msi
```

#### 仅编译不打包

如果只需要可执行文件而不需要安装包：

```bash
# 编译所有组件的 Release 版本
cargo build --release

# 产物位于
# target/release/shield360-gui.exe   (桌面 GUI)
# target/release/shield360.exe       (CLI 工具)
# target/release/shield360-svc.exe   (Windows 服务)
# target/release/stackcheck.exe      (堆栈分析工具)
```

### 构建排错

| 问题 | 原因 | 解决方案 |
|---|---|---|
| `npx: command not found` | 未安装 Node.js | 安装 Node.js 18+ |
| `tauri-cli not found` | 未安装 Tauri CLI | `npm install -g @tauri-apps/cli` |
| `link.exe not found` | 缺少 C++ 构建工具 | 安装 VS Build Tools，勾选"C++ 桌面开发" |
| 编译时间过长 | 首次编译需下载依赖 | 正常现象，后续增量编译会很快 |
| NSIS 打包失败 | NSIS 未安装 | Tauri 会自动下载，检查网络连通性 |

---

## 🧪 测试安装包

### 安装测试

构建完成后，建议在干净环境中测试安装包：

#### NSIS 安装包（推荐）

```bash
# 直接双击运行，或命令行启动
target\release\bundle\nsis\Shield360_0.1.0_x64-setup.exe
```

安装流程：
1. 选择安装语言（支持简体中文 / English）
2. 选择安装目录（默认 `C:\Program Files\Shield360`）
3. 点击"安装"，等待完成
4. 安装完成后可选择立即启动

#### MSI 安装包

```bash
# 双击安装
target\release\bundle\msi\Shield360_0.1.0_x64_en-US.msi

# 或使用 msiexec 静默安装（适合自动化部署）
msiexec /i target\release\bundle\msi\Shield360_0.1.0_x64_en-US.msi /quiet
```

### 安装验证清单

安装完成后，逐项验证以下功能是否正常：

| # | 验证项 | 预期结果 |
|---|---|---|
| 1 | 桌面快捷方式 | 出现 Shield360 图标，双击可启动 |
| 2 | 开始菜单 | 出现 Shield360 程序组 |
| 3 | GUI 启动 | 窗口正常显示，安全首页加载正常 |
| 4 | 系统托盘 | 右下角出现 Shield360 托盘图标 |
| 5 | 快速扫描 | 点击"快速扫描"，进度条正常推进，结果正确展示 |
| 6 | 实时防护 | 开关可正常切换，状态同步显示 |
| 7 | 卸载 | 控制面板 → 卸载程序 → 正常卸载并清理 |

### 卸载测试

```bash
# NSIS 安装后的卸载（任选其一）
# 方式 1：控制面板 → 程序和功能 → Shield360 → 卸载
# 方式 2：开始菜单 → Shield360 → Uninstall
# 方式 3：安装目录下运行 uninstall.exe

# MSI 安装后的卸载
msiexec /x target\release\bundle\msi\Shield360_0.1.0_x64_en-US.msi /quiet
```

### 在虚拟机中测试（推荐）

为避免影响开发机，建议在虚拟机中测试安装包：

1. **准备干净的 Windows 10/11 虚拟机**（无 Rust 开发环境）
2. **将安装包复制到虚拟机**中
3. **执行安装** → **验证功能** → **测试卸载**
4. **检查残留**：卸载后确认安装目录已清除、注册表项已移除

> 💡 推荐使用 VMware / VirtualBox / Hyper-V，并在测试前创建快照以便快速回滚。

---

## 🖥️ GUI 界面

Shield360 桌面版提供 6 个功能页面：

| 页面 | 功能 |
|---|---|
| **安全首页** | 系统安全评分、实时状态总览、一键体检 |
| **病毒查杀** | 快速扫描 / 全盘扫描 / 自定义路径扫描 / 进程内存扫描，实时进度显示 |
| **实时防护** | 一键开关实时防护，独立控制文件监控 / 进程监控 / 内存扫描 |
| **工具箱** | 进程管理器、系统信息查看等扩展工具 |
| **扫描记录** | 历史扫描记录查看，含威胁详情 |
| **设置** | 扫描灵敏度、排除路径、定期扫描间隔、自动处置策略等 |

---

## ⌨️ CLI 命令参考

```
shield360 [命令]

命令:
  quick-scan     快速扫描（关键系统目录）
  full-scan      全盘深度扫描
  custom-scan    自定义路径扫描
  memory-scan    进程内存扫描
  status         查看系统防护状态
  help           帮助信息

选项:
  --path <PATH>      指定扫描路径（custom-scan）
  --pid <PID>        指定进程 PID（memory-scan）
  --json             JSON 格式输出
  -v, --verbose      详细输出
```

---

## 🔧 StackCheck 引擎

StackCheck 是内置的 Windows 线程堆栈分析工具，用于检测异常代码执行模式：

- **线程栈遍历** — 采集所有线程的完整调用栈
- **返回地址验证** — 检测 ROP 链和栈劫持
- **SleepMask 检测** — 识别 C2 框架的休眠掩码技术
- **内存区域分析** — 检测可疑的 RWX 内存页
- **x86/x64 反汇编** — 基于 iced-x86 的纯 Rust 反汇编引擎

也可作为独立工具使用：

```bash
cd stackcheck-rs
cargo run -- --pid 1234 -v
```

---

## 📦 技术栈

| 类别 | 技术 |
|---|---|
| 语言 | Rust 2021 Edition |
| GUI 框架 | Tauri 2 (WebView2) |
| 前端 | 原生 HTML/CSS/JS（零框架依赖） |
| Windows API | [windows-rs](https://github.com/microsoft/windows-rs) 0.58 |
| PE 分析 | goblin |
| 反汇编 | iced-x86 |
| 数据库 | SQLite (rusqlite) |
| 哈希 | sha2 + md-5 |
| 并发 | rayon + crossbeam-channel + parking_lot |
| CLI | clap 4 |
| 日志 | tracing + tracing-subscriber |

---

## 📁 产出二进制

| 二进制 | 包名 | 说明 |
|---|---|---|
| `shield360-gui.exe` | av-gui | 桌面图形界面 |
| `shield360.exe` | av-cli | 命令行工具 |
| `shield360-svc.exe` | av-service | Windows 后台服务 |
| `stackcheck.exe` | stackcheck | 独立堆栈分析工具 |

---

## 🛠️ 开发

```bash
# 编译检查（不生成二进制，速度更快）
cargo check

# 编译单个 crate
cargo check --package av-gui
cargo check --package memory-scanner

# 运行测试
cargo test

# 查看编译 warnings
cargo clippy
```

### 项目约定

- Workspace 统一管理依赖版本（见根 `Cargo.toml`）
- Release 构建启用 LTO + strip，最小化体积
- 前端使用原生 JS，通过 `window.__TAURI__` 与 Rust 后端通信
- 日志使用 `tracing`，支持 `RUST_LOG` 环境变量控制级别

---

## 📄 许可证

本项目采用 [MIT License](LICENSE) 开源许可。

---

<p align="center">
  <sub>Shield360 — 用 Rust 守护每一台 Windows 终端 🛡️</sub>
</p>
