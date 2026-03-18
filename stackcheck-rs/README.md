# StackCheck-RS

**StackCheck** 的 Rust 重写版本 - Windows 线程栈分析工具，用于检测异常的代码执行模式和潜在的安全威胁。

## 🎯 核心功能

1. **栈帧枚举与分析**
   - 遍历目标进程中所有线程的栈帧
   - 解析每个栈帧的模块名和符号信息
   - 捕获可疑帧的原始内存字节

2. **可疑活动检测**

   | 类型 | 说明 |
   |------|------|
   | `Shellcode` | 无模块信息（Shellcode / 手动分配内存） |
   | `Veh` | 向量异常处理程序（VEH）劫持 |
   | `Seh` | 结构化异常处理程序（SEH）利用 |
   | `StackSpoofing` | 栈欺骗技术（如 SleepMask） |
   | `Stripped` | 有模块但无符号信息 |

3. **栈完整性验证**
   - 分析返回地址与调用指令的关系
   - 识别 `CALL`/`JMP` 指令类型（直接、间接、尾调用）
   - 检测栈帧伪造和地址不匹配

## 🔧 构建

### 前置条件

- Rust 1.70+ (推荐使用 `rustup`)
- Windows 10/11 x64
- Visual Studio Build Tools (用于链接 Windows SDK)

### 编译

```bash
cd stackcheck-rs

# Debug 版本
cargo build

# Release 版本（推荐）
cargo build --release
```

编译后的可执行文件位于：
- Debug: `target/debug/stackcheck.exe`
- Release: `target/release/stackcheck.exe`

## 📋 命令行用法

```bash
stackcheck.exe [选项]

选项:
  -v, --verbose         显示所有栈帧（默认只显示可疑帧）
      --json            JSON 格式输出
      --depth <N>       最大栈深度（默认: 10）
      --suspend         挂起线程进行捕获（默认: true）
      --no-suspend      不挂起线程
      --system          包含系统进程（PID < 10）
      --debug-integrity 显示完整性检查调试信息
      --pid <N>         按进程 ID 扫描
      --pname <name>    按进程名扫描（如 notepad.exe）
  -h, --help            显示帮助信息
  -V, --version         显示版本信息
```

### 示例

```bash
# 扫描特定进程的所有帧
stackcheck.exe -v --pid 1234

# 只显示可疑帧
stackcheck.exe --pid 1234

# JSON 格式输出，深度 20
stackcheck.exe --json --depth 20

# 按进程名扫描
stackcheck.exe --pname notepad.exe

# 不挂起线程，包含系统进程
stackcheck.exe --no-suspend --system

# 显示完整性检查详情
stackcheck.exe --debug-integrity --pid 1234
```

## 📁 项目结构

```
stackcheck-rs/
├── Cargo.toml          # 项目配置和依赖
├── README.md           # 本文件
└── src/
    ├── lib.rs          # 库入口
    ├── main.rs         # 命令行入口
    ├── types.rs        # 核心数据类型定义
    ├── scanner.rs      # 栈扫描核心功能
    ├── integrity.rs    # 栈完整性验证
    ├── disasm.rs       # 反汇编功能
    └── error.rs        # 错误类型定义
```

## 🛡️ 安全研究用途

- **红队**: 测试代码注入技术的隐蔽性
- **蓝队**: 检测恶意活动和事件响应
- **安全工具开发**: 构建检测框架的参考实现

## 📝 依赖项

- `windows` - Windows API 绑定
- `capstone` - 反汇编引擎
- `clap` - 命令行解析
- `serde` / `serde_json` - JSON 序列化
- `thiserror` / `anyhow` - 错误处理

## ⚠️ 注意事项

1. **管理员权限**: 扫描其他进程需要管理员权限
2. **线程挂起**: 默认会挂起目标线程以获取准确的栈帧
3. **仅限 x64**: 当前实现仅支持 64 位 Windows

## 📄 许可证

MIT License

## 🔗 相关项目

- [原版 C++ StackCheck](../) - 原始 C++ 实现
