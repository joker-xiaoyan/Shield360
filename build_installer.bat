@echo off
chcp 65001 >nul 2>nul
echo ============================================
echo   Shield360 安装程序构建脚本
echo ============================================
echo.

echo [1/3] 检查环境...
where npx >nul 2>nul
if errorlevel 1 (
    echo [ERROR] 未找到 npx，请确保已安装 Node.js
    pause
    exit /b 1
)

echo   - npx: OK

npx tauri --version >nul 2>nul
if errorlevel 1 (
    echo   - tauri-cli: 未安装，正在安装...
    call npm install -g @tauri-apps/cli
    if errorlevel 1 (
        echo [ERROR] 安装 tauri-cli 失败
        pause
        exit /b 1
    )
)
echo   - tauri-cli: OK
echo   - 环境检查通过!
echo.

echo [2/3] 开始构建 Release 版本...
echo   (这可能需要 5-15 分钟，请耐心等待)
echo.

cd /d "%~dp0crates\av-gui"

call npx tauri build

if errorlevel 1 (
    echo.
    echo ============================================
    echo   构建失败! 请检查上方错误信息
    echo ============================================
    pause
    exit /b 1
)

echo.
echo ============================================
echo   构建成功!
echo ============================================
echo.
echo [3/3] 安装程序位置:
echo   NSIS: %~dp0target\release\bundle\nsis\
echo   MSI:  %~dp0target\release\bundle\msi\
echo.
echo 你可以将安装程序分发给用户安装使用了!
echo ============================================
pause
