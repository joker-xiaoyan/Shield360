//! Shield360 GUI 桌面应用
//!
//! 基于 Tauri 框架，提供类似 360 杀毒的现代化安全防护界面

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod state;

use state::AppState;
use std::sync::Arc;
use tauri::Manager;
use tracing::info;

fn main() {
    // 初始化日志
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    info!("🛡️ Shield360 GUI 启动中...");

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            // 初始化应用状态
            let app_state = Arc::new(AppState::new()?);

            // 启动定期内存扫描后台线程
            app_state.start_periodic_scan_thread(app.handle().clone());

            app.manage(app_state);

            info!("✅ Shield360 GUI 初始化完成");
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_system_status,
            commands::get_protection_status,
            commands::start_quick_scan,
            commands::start_full_scan,
            commands::scan_file,
            commands::scan_directory,
            commands::scan_process,
            commands::scan_all_processes,
            commands::toggle_realtime_protection,
            commands::get_scan_history,
            commands::get_threat_stats,
            commands::get_signature_info,
            commands::import_signatures,
            commands::add_hash_signature,
            commands::get_config,
            commands::update_config,
            commands::get_process_list,
            commands::cancel_scan,
            commands::quarantine_threat,
            commands::delete_threat,
            commands::ignore_threat,
            // 隔离区管理
            commands::get_quarantine_list,
            commands::restore_quarantine,
            commands::delete_quarantine,
            commands::clear_quarantine,
            // 白名单管理
            commands::get_whitelist,
            commands::add_whitelist_path,
            commands::add_whitelist_dir,
            commands::add_whitelist_process,
            commands::remove_whitelist_item,
            // 实时防护事件
            commands::get_protection_events,
            // 启动项管理
            commands::get_startup_items,
            // 窗口控制
            commands::window_minimize,
            commands::window_maximize,
            commands::window_close,
        ])
        .run(tauri::generate_context!())
        .expect("Shield360 GUI 启动失败");
}
