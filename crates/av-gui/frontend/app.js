// ================================================================
//  Shield360 GUI - 前端交互逻辑
//  与 Tauri Rust 后端通过 IPC (invoke) 通信
// ================================================================

// 安全获取 Tauri API（兼容 Tauri 2 全局模式）
let invoke, emit, listen;
try {
  const tauriObj = window.__TAURI__;
  if (tauriObj && tauriObj.core) {
    invoke = tauriObj.core.invoke;
  }
  if (tauriObj && tauriObj.event) {
    emit = tauriObj.event.emit;
    listen = tauriObj.event.listen;
  }
} catch (e) {
  console.error('[Shield360] Tauri API 初始化异常:', e);
}

if (!invoke) {
  console.error('[Shield360] 警告: invoke API 不可用，后端通信将无法工作');
  // 提供一个空操作的 fallback，防止脚本崩溃
  invoke = async (cmd, args) => {
    console.warn('[Shield360] invoke 不可用，忽略调用:', cmd, args);
    throw new Error('Tauri invoke API 不可用');
  };
}
if (!emit) emit = async () => {};
if (!listen) listen = async () => { return () => {}; };

// ==================== 全局状态 ====================
let currentPage = 'home';
// 多扫描任务并发管理：key=scanType, value={timer, startTime, label}
let activeScanTasks = new Map();
// 当前在进度界面显示的扫描类型
let currentDisplayScan = null;

// ==================== 初始化 ====================
document.addEventListener('DOMContentLoaded', async () => {
  console.log('[Shield360] DOM 已加载，开始初始化...');
  console.log('[Shield360] __TAURI__ 对象:', window.__TAURI__ ? '存在' : '不存在');
  console.log('[Shield360] invoke 函数:', typeof invoke);

  try {
    await refreshSystemStatus();
  } catch (e) {
    console.error('[Shield360] 初始化获取系统状态失败:', e);
  }

  try {
    await loadSettings();
  } catch (e) {
    console.error('[Shield360] 初始化加载设置失败:', e);
  }

  // 监听后端事件
  try {
    await listen('scan-started', (event) => {
      console.log('Scan started:', event.payload);
    });

    // 实时扫描进度 — 按 scan_type 区分
    await listen('scan-progress', (event) => {
      const { scan_type, scanned, total, current_file } = event.payload;
      const task = activeScanTasks.get(scan_type);
      if (!task) return; // 已取消的任务，忽略进度

      // 只更新当前显示的扫描的 UI
      if (currentDisplayScan === scan_type) {
        const isProcessScan = (scan_type === 'ProcessScan' || scan_type === 'MemoryScan');

        if (isProcessScan) {
          // 进程扫描：更新进程计数
          document.getElementById('pstat-processes').textContent = formatNumber(scanned);
        } else {
          // 文件扫描：更新文件计数
          document.getElementById('pstat-files').textContent = formatNumber(scanned);
        }

        // 更新当前扫描项
        if (current_file) {
          const shortPath = current_file.length > 60
            ? '...' + current_file.slice(-57)
            : current_file;
          document.getElementById('scan-current-item').textContent = shortPath;
        }
        // 更新进度条（如果有总数）
        if (total && total > 0) {
          const percent = Math.min((scanned / total) * 100, 99);
          document.getElementById('progress-fill').style.width = percent + '%';
          document.getElementById('pstat-total').textContent = formatNumber(total);
        }
        // 更新时间
        if (task.startTime > 0) {
          const elapsed = ((Date.now() - task.startTime) / 1000).toFixed(0);
          document.getElementById('pstat-time').textContent = elapsed + 's';
        }
      }
    });

    await listen('scan-completed', (event) => {
      const result = event.payload;
      const scanType = result.scan_type || 'Unknown';
      console.log('Scan completed:', scanType, result);

      const task = activeScanTasks.get(scanType);
      if (task) {
        // 清理该任务
        if (task.timer) clearInterval(task.timer);
        activeScanTasks.delete(scanType);
        updateScanTabs();

        // 如果当前显示的就是这个扫描，展示结果
        if (currentDisplayScan === scanType) {
          showScanResult(result);
        } else {
          // 非当前显示的扫描完成了，用 toast 提示
          const typeNames = { 'QuickScan': '快速扫描', 'FullScan': '全盘扫描', 'ProcessScan': '进程扫描', 'FileScan': '文件扫描', 'MemoryScan': '内存扫描' };
          const name = typeNames[scanType] || scanType;
          const msg = result.threats_found > 0
            ? name + '完成，发现 ' + result.threats_found + ' 个威胁'
            : name + '完成，未发现威胁';
          showToast(msg, result.threats_found > 0 ? 'warning' : 'success');
        }

        // 如果还有其他活跃扫描，切换显示到第一个
        if (activeScanTasks.size > 0 && currentDisplayScan === scanType) {
          const nextType = activeScanTasks.keys().next().value;
          switchDisplayScan(nextType);
        }
      }
    });

    await listen('scan-error', (event) => {
      const payload = event.payload;
      // 兼容新格式 {scan_type, error} 和旧格式 string
      const scanType = (typeof payload === 'object' && payload.scan_type) ? payload.scan_type : null;
      const errorMsg = (typeof payload === 'object' && payload.error) ? payload.error : payload;

      showToast('扫描出错: ' + errorMsg, 'error');

      if (scanType) {
        const task = activeScanTasks.get(scanType);
        if (task && task.timer) clearInterval(task.timer);
        activeScanTasks.delete(scanType);
        updateScanTabs();
      }

      if (activeScanTasks.size === 0) {
        currentDisplayScan = null;
        showScanOptions();
      } else if (scanType === currentDisplayScan) {
        const nextType = activeScanTasks.keys().next().value;
        switchDisplayScan(nextType);
      }
    });
  } catch (e) {
    console.error('[Shield360] 事件监听注册失败:', e);
  }

  // 监听定期（被动）内存扫描事件
  try {
    await listen('periodic-scan-started', (event) => {
      console.log('[Shield360] 定期内存扫描开始');
    });

    await listen('periodic-scan-completed', (event) => {
      const { processes_scanned, threat_count, duration_secs, message } = event.payload;
      console.log('[Shield360] 定期内存扫描完成:', event.payload);

      if (threat_count > 0) {
        showToast(`⚠️ 定期扫描发现 ${threat_count} 个威胁！扫描 ${processes_scanned} 个进程 (${duration_secs.toFixed(1)}s)`, 'warning');
      } else {
        showToast(`✅ 定期内存扫描完成: ${processes_scanned} 个进程，未发现异常 (${duration_secs.toFixed(1)}s)`, 'success');
      }

      // 如果在首页，刷新状态
      if (currentPage === 'home') refreshSystemStatus();
      // 如果在历史页，刷新列表
      if (currentPage === 'history') loadHistory();
    });

    await listen('periodic-scan-error', (event) => {
      console.warn('[Shield360] 定期内存扫描失败:', event.payload.error);
    });
  } catch (e) {
    console.error('[Shield360] 定期扫描事件监听失败:', e);
  }

  // 定时刷新状态
  setInterval(() => {
    refreshSystemStatus().catch(e => console.warn('[Shield360] 定时刷新失败:', e));
  }, 10000);

  console.log('[Shield360] 初始化完成');
});

// ==================== 页面导航 ====================
function showPage(page) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));

  document.getElementById('page-' + page).classList.add('active');
  document.querySelector(`[data-page="${page}"]`).classList.add('active');
  currentPage = page;

  // 页面加载时的额外操作
  if (page === 'home') refreshSystemStatus();
  if (page === 'history') loadHistory();
  if (page === 'settings') loadSettings();
  if (page === 'protection') refreshProtectionStatus();
  // 切换到扫描页时，如果有活跃扫描则保持进度界面，否则显示扫描选项
  if (page === 'scan' && activeScanTasks.size === 0) showScanOptions();
}

// ==================== 系统状态 ====================
async function refreshSystemStatus() {
  try {
    const status = await invoke('get_system_status');

    document.getElementById('stat-signatures').textContent = formatNumber(status.signature_count);
    document.getElementById('stat-protection').textContent = status.protection_active ? '已开启' : '未开启';
    document.getElementById('stat-threats').textContent = status.threats_blocked;
    document.getElementById('stat-processes').textContent = status.running_processes;

    // 更新盾牌状态
    const circle = document.getElementById('shield-circle');
    const score = document.getElementById('shield-score');
    const message = document.getElementById('shield-message');

    if (status.threats_blocked > 0 && !status.protection_active) {
      circle.classList.add('danger');
      circle.classList.remove('safe');
      score.textContent = '有风险';
      message.textContent = '发现安全隐患，请立即开启防护并扫描系统';
    } else {
      circle.classList.remove('danger');
      score.textContent = '安全';
      message.textContent = '您的电脑当前处于安全状态';
    }

    // 上次扫描
    if (status.last_scan_time) {
      document.getElementById('last-scan-info').style.display = 'block';
      document.getElementById('last-scan-time').textContent = status.last_scan_time;
    }
  } catch (e) {
    console.error('获取系统状态失败:', e);
  }
}

// ==================== 扫描功能 ====================
function showScanOptions() {
  document.getElementById('scan-options').style.display = 'grid';
  document.getElementById('custom-scan-panel').style.display = 'none';
  document.getElementById('scan-progress').style.display = 'none';
  document.getElementById('scan-result').style.display = 'none';
}

function openCustomScan() {
  document.getElementById('scan-options').style.display = 'none';
  document.getElementById('custom-scan-panel').style.display = 'block';
}

function closeCustomScan() {
  showScanOptions();
}

function showScanProgress(type, scanTypeKey) {
  document.getElementById('scan-options').style.display = 'none';
  document.getElementById('custom-scan-panel').style.display = 'none';
  document.getElementById('scan-result').style.display = 'none';
  document.getElementById('scan-progress').style.display = 'flex';
  document.getElementById('scan-progress-title').textContent = '正在' + type + '...';

  // 重置进度显示
  document.getElementById('pstat-files').textContent = '0';
  document.getElementById('pstat-total').textContent = '--';
  document.getElementById('pstat-processes').textContent = '0';
  document.getElementById('pstat-threats').textContent = '0';
  document.getElementById('pstat-time').textContent = '0s';
  document.getElementById('progress-fill').style.width = '0%';

  const startTime = Date.now();

  // 注册到活跃扫描任务
  const oldTask = activeScanTasks.get(scanTypeKey);
  if (oldTask && oldTask.timer) clearInterval(oldTask.timer);

  const timer = setInterval(() => {
    const task = activeScanTasks.get(scanTypeKey);
    if (!task) {
      clearInterval(timer);
      return;
    }
    if (currentDisplayScan === scanTypeKey) {
      const elapsed = ((Date.now() - task.startTime) / 1000).toFixed(0);
      document.getElementById('pstat-time').textContent = elapsed + 's';
    }
  }, 1000);

  activeScanTasks.set(scanTypeKey, {
    label: type,
    startTime: startTime,
    timer: timer,
  });

  currentDisplayScan = scanTypeKey;
  updateScanTabs();
}

// 更新扫描任务选项卡（多任务时显示切换按钮）
function updateScanTabs() {
  let tabsEl = document.getElementById('scan-tabs');
  if (!tabsEl) {
    // 动态插入选项卡容器
    const progressEl = document.getElementById('scan-progress');
    const titleEl = document.getElementById('scan-progress-title');
    tabsEl = document.createElement('div');
    tabsEl.id = 'scan-tabs';
    tabsEl.style.cssText = 'display:flex;gap:8px;margin-bottom:8px;flex-wrap:wrap;';
    titleEl.parentNode.insertBefore(tabsEl, titleEl.nextSibling);
  }

  if (activeScanTasks.size <= 1) {
    tabsEl.style.display = 'none';
    return;
  }

  tabsEl.style.display = 'flex';
  tabsEl.innerHTML = '';

  for (const [key, task] of activeScanTasks) {
    const btn = document.createElement('button');
    btn.textContent = task.label;
    btn.className = key === currentDisplayScan ? 'btn-primary btn-small' : 'btn-small';
    btn.style.cssText = 'font-size:12px;padding:4px 12px;border-radius:12px;';
    btn.onclick = () => switchDisplayScan(key);
    tabsEl.appendChild(btn);
  }
}

// 切换当前显示的扫描任务
function switchDisplayScan(scanTypeKey) {
  const task = activeScanTasks.get(scanTypeKey);
  if (!task) return;

  currentDisplayScan = scanTypeKey;
  document.getElementById('scan-progress-title').textContent = '正在' + task.label + '...';

  // 重置进度显示（新任务的精确进度由 scan-progress 事件更新）
  const elapsed = ((Date.now() - task.startTime) / 1000).toFixed(0);
  document.getElementById('pstat-time').textContent = elapsed + 's';

  updateScanTabs();
}

function showScanResult(result) {
  // 当前显示扫描已完成
  currentDisplayScan = null;
  document.getElementById('progress-fill').style.width = '100%';

  setTimeout(() => {
    // 如果还有其他活跃扫描，不隐藏进度面板
    if (activeScanTasks.size > 0) {
      // 切换到还活着的第一个任务
      const nextType = activeScanTasks.keys().next().value;
      switchDisplayScan(nextType);
    } else {
      document.getElementById('scan-progress').style.display = 'none';
    }
    document.getElementById('scan-result').style.display = 'block';

    // 填充结果
    document.getElementById('rstat-files').textContent = formatNumber(result.files_scanned);
    document.getElementById('rstat-processes').textContent = result.processes_scanned;
    document.getElementById('rstat-threats').textContent = result.threats_found;
    document.getElementById('rstat-time').textContent = result.duration_secs.toFixed(1) + 's';

    const icon = document.getElementById('result-icon');
    const title = document.getElementById('result-title');
    const desc = document.getElementById('result-desc');

    if (result.threats_found > 0) {
      icon.className = 'result-icon danger';
      icon.innerHTML = '<svg viewBox="0 0 48 48" width="48" height="48" fill="none" stroke="#f85149" stroke-width="3"><circle cx="24" cy="24" r="20"/><line x1="24" y1="14" x2="24" y2="28"/><circle cx="24" cy="34" r="1.5" fill="#f85149"/></svg>';
      title.textContent = '发现 ' + result.threats_found + ' 个安全威胁';
      desc.textContent = '请立即处理以下威胁以保障系统安全';

      // 显示威胁列表
      document.getElementById('threat-list').style.display = 'block';
      renderThreats(result.detections);
    } else {
      icon.className = 'result-icon safe';
      icon.innerHTML = '<svg viewBox="0 0 48 48" width="48" height="48" fill="none" stroke="#00d4aa" stroke-width="3"><circle cx="24" cy="24" r="20"/><path d="M16 24l5 5 10-12"/></svg>';
      title.textContent = '扫描完成';
      desc.textContent = '未发现安全威胁，您的电脑很安全！';
      document.getElementById('threat-list').style.display = 'none';
    }

    // 显示错误
    if (result.errors && result.errors.length > 0) {
      console.warn('扫描错误:', result.errors);
    }
  }, 800);
}

function renderThreats(detections) {
  const container = document.getElementById('threats-container');
  container.innerHTML = '';

  detections.forEach(d => {
    const severityColors = {
      'Critical': '#f85149',
      'High': '#f0883e',
      'Medium': '#e3b341',
      'Low': '#58a6ff'
    };
    const color = severityColors[d.severity] || '#8b949e';

    const div = document.createElement('div');
    div.className = 'threat-item';
    div.style.borderLeftColor = color;
    div.innerHTML = `
      <div class="threat-name">${escapeHtml(d.name)}</div>
      <div class="threat-meta">
        <span>类别: ${d.category}</span> ·
        <span>等级: ${d.severity}</span> ·
        <span>来源: ${d.source}</span>
        ${d.file_path ? '<br>📁 ' + escapeHtml(d.file_path) : ''}
        ${d.process_id ? '<br>🔄 PID=' + d.process_id + ' ' + escapeHtml(d.process_name || '') : ''}
      </div>
      <div class="threat-actions">
        <button class="btn-danger btn-small" onclick="handleThreat('quarantine', '${d.id}')">隔离</button>
        <button class="btn-small" onclick="handleThreat('delete', '${d.id}')">删除</button>
        <button class="btn-text" onclick="handleThreat('ignore', '${d.id}')">忽略</button>
      </div>
    `;
    container.appendChild(div);
  });
}

async function handleThreat(action, threatId) {
  try {
    if (action === 'quarantine') {
      await invoke('quarantine_threat', { threatId });
      showToast('已隔离威胁', 'success');
    } else if (action === 'delete') {
      await invoke('delete_threat', { threatId });
      showToast('已删除威胁', 'success');
    } else if (action === 'ignore') {
      await invoke('ignore_threat', { threatId });
      showToast('已忽略威胁', 'warning');
    }
  } catch (e) {
    showToast('处理失败: ' + e, 'error');
  }
}

async function startQuickScan() {
  showPage('scan');
  showScanProgress('快速扫描', 'QuickScan');
  document.getElementById('scan-current-item').textContent = '正在准备扫描系统关键位置...';

  try {
    // 异步启动扫描（不会阻塞 UI，结果通过 scan-completed 事件返回）
    await invoke('start_quick_scan');
  } catch (e) {
    const task = activeScanTasks.get('QuickScan');
    if (task && task.timer) clearInterval(task.timer);
    activeScanTasks.delete('QuickScan');
    updateScanTabs();
    showToast('快速扫描失败: ' + e, 'error');
    if (activeScanTasks.size === 0) {
      currentDisplayScan = null;
      showScanOptions();
    }
  }
}

async function startFullScan() {
  showScanProgress('全盘扫描', 'FullScan');
  document.getElementById('scan-current-item').textContent = '正在准备深度扫描所有磁盘...';

  try {
    await invoke('start_full_scan');
  } catch (e) {
    const task = activeScanTasks.get('FullScan');
    if (task && task.timer) clearInterval(task.timer);
    activeScanTasks.delete('FullScan');
    updateScanTabs();
    showToast('全盘扫描失败: ' + e, 'error');
    if (activeScanTasks.size === 0) {
      currentDisplayScan = null;
      showScanOptions();
    }
  }
}

async function scanCustomFile() {
  const path = document.getElementById('custom-file-path').value.trim();
  if (!path) { showToast('请输入文件路径', 'warning'); return; }

  showScanProgress('文件扫描', 'FileScan');
  document.getElementById('scan-current-item').textContent = '正在扫描: ' + path;

  try {
    const result = await invoke('scan_file', { path });
    // 文件扫描是同步的，直接清理并显示结果
    const task = activeScanTasks.get('FileScan');
    if (task && task.timer) clearInterval(task.timer);
    activeScanTasks.delete('FileScan');
    updateScanTabs();
    showScanResult(result);
  } catch (e) {
    const task = activeScanTasks.get('FileScan');
    if (task && task.timer) clearInterval(task.timer);
    activeScanTasks.delete('FileScan');
    updateScanTabs();
    showToast('文件扫描失败: ' + e, 'error');
    if (activeScanTasks.size === 0) {
      currentDisplayScan = null;
      showScanOptions();
    }
  }
}

async function scanCustomDir() {
  const path = document.getElementById('custom-dir-path').value.trim();
  if (!path) { showToast('请输入目录路径', 'warning'); return; }

  showScanProgress('目录扫描', 'DirScan');
  document.getElementById('scan-current-item').textContent = '正在扫描: ' + path;

  try {
    const result = await invoke('scan_directory', { path });
    const task = activeScanTasks.get('DirScan');
    if (task && task.timer) clearInterval(task.timer);
    activeScanTasks.delete('DirScan');
    updateScanTabs();
    showScanResult(result);
  } catch (e) {
    const task = activeScanTasks.get('DirScan');
    if (task && task.timer) clearInterval(task.timer);
    activeScanTasks.delete('DirScan');
    updateScanTabs();
    showToast('目录扫描失败: ' + e, 'error');
    if (activeScanTasks.size === 0) {
      currentDisplayScan = null;
      showScanOptions();
    }
  }
}

async function scanCustomProcess() {
  const pid = parseInt(document.getElementById('custom-pid').value);
  if (isNaN(pid)) { showToast('请输入有效的 PID', 'warning'); return; }

  showScanProgress('进程扫描', 'SingleProcessScan');
  document.getElementById('scan-current-item').textContent = '正在扫描进程 PID=' + pid;

  try {
    const result = await invoke('scan_process', { pid });
    const task = activeScanTasks.get('SingleProcessScan');
    if (task && task.timer) clearInterval(task.timer);
    activeScanTasks.delete('SingleProcessScan');
    updateScanTabs();
    showScanResult(result);
  } catch (e) {
    const task = activeScanTasks.get('SingleProcessScan');
    if (task && task.timer) clearInterval(task.timer);
    activeScanTasks.delete('SingleProcessScan');
    updateScanTabs();
    showToast('进程扫描失败: ' + e, 'error');
    if (activeScanTasks.size === 0) {
      currentDisplayScan = null;
      showScanOptions();
    }
  }
}

async function scanAllProcesses() {
  showScanProgress('全进程扫描', 'ProcessScan');
  document.getElementById('scan-current-item').textContent = '正在扫描所有运行中的进程...';

  try {
    // 异步启动，结果通过 scan-completed 事件返回
    await invoke('scan_all_processes');
  } catch (e) {
    const task = activeScanTasks.get('ProcessScan');
    if (task && task.timer) clearInterval(task.timer);
    activeScanTasks.delete('ProcessScan');
    updateScanTabs();
    showToast('进程扫描失败: ' + e, 'error');
    if (activeScanTasks.size === 0) {
      currentDisplayScan = null;
      showScanOptions();
    }
  }
}

async function cancelScan() {
  try {
    // 取消当前显示的扫描任务
    await invoke('cancel_scan', { scanType: currentDisplayScan || null });

    if (currentDisplayScan) {
      const task = activeScanTasks.get(currentDisplayScan);
      if (task && task.timer) clearInterval(task.timer);
      activeScanTasks.delete(currentDisplayScan);
      showToast('扫描已取消: ' + (task ? task.label : currentDisplayScan), 'warning');
    } else {
      // 取消所有
      for (const [key, task] of activeScanTasks) {
        if (task.timer) clearInterval(task.timer);
      }
      activeScanTasks.clear();
      showToast('所有扫描已取消', 'warning');
    }

    updateScanTabs();

    if (activeScanTasks.size > 0) {
      const nextType = activeScanTasks.keys().next().value;
      switchDisplayScan(nextType);
    } else {
      currentDisplayScan = null;
      showScanOptions();
    }
  } catch (e) {
    console.error('取消扫描失败:', e);
  }
}

async function browseFile() {
  try {
    // Tauri 2 插件的全局 API
    const dialogApi = window.__TAURI_PLUGIN_DIALOG__ || (window.__TAURI__ && window.__TAURI__.dialog);
    if (!dialogApi || !dialogApi.open) {
      showToast('文件对话框 API 不可用', 'error');
      return;
    }
    const selected = await dialogApi.open({ multiple: false, filters: [{ name: '所有文件', extensions: ['*'] }] });
    if (selected) {
      document.getElementById('custom-file-path').value = typeof selected === 'string' ? selected : selected.path;
    }
  } catch (e) {
    console.error('选择文件失败:', e);
    showToast('选择文件失败: ' + e, 'error');
  }
}

async function browseDir() {
  try {
    const dialogApi = window.__TAURI_PLUGIN_DIALOG__ || (window.__TAURI__ && window.__TAURI__.dialog);
    if (!dialogApi || !dialogApi.open) {
      showToast('文件对话框 API 不可用', 'error');
      return;
    }
    const selected = await dialogApi.open({ directory: true });
    if (selected) {
      document.getElementById('custom-dir-path').value = typeof selected === 'string' ? selected : selected.path;
    }
  } catch (e) {
    console.error('选择目录失败:', e);
    showToast('选择目录失败: ' + e, 'error');
  }
}

// ==================== 实时防护 ====================
async function toggleProtection() {
  const toggle = document.getElementById('protection-toggle');
  const enable = toggle.checked;

  try {
    const result = await invoke('toggle_realtime_protection', { enable });
    updateProtectionUI(result);
    showToast(result ? '实时防护已开启' : '实时防护已关闭', result ? 'success' : 'warning');
  } catch (e) {
    toggle.checked = !enable; // 回滚
    showToast('操作失败: ' + e, 'error');
  }
}

function updateProtectionUI(active) {
  const title = document.getElementById('protection-title');
  const desc = document.getElementById('protection-desc');

  if (active) {
    title.textContent = '实时防护已开启';
    title.style.color = '#00d4aa';
    desc.textContent = '您的系统正受到全方位保护';
  } else {
    title.textContent = '实时防护已关闭';
    title.style.color = '#f85149';
    desc.textContent = '开启后将持续监控文件变更和进程活动';
  }
}

async function refreshProtectionStatus() {
  try {
    const status = await invoke('get_protection_status');
    document.getElementById('protection-toggle').checked = status.realtime_active;
    document.getElementById('feature-file').checked = status.file_monitor;
    document.getElementById('feature-process').checked = status.process_monitor;
    document.getElementById('feature-memory').checked = status.memory_scan;
    updateProtectionUI(status.realtime_active);
  } catch (e) {
    console.warn('刷新防护状态失败:', e);
  }
}

// ==================== 扫描历史 ====================
// 保存完整历史数据以便展开详情
let _historyData = [];

async function loadHistory() {
  try {
    const history = await invoke('get_scan_history');
    _historyData = history || [];
    const container = document.getElementById('history-list');

    if (!history || history.length === 0) {
      container.innerHTML = `
        <div class="empty-state">
          <svg viewBox="0 0 24 24" width="48" height="48" fill="none" stroke="#555" stroke-width="1.5"><circle cx="12" cy="12" r="10"/><polyline points="12,6 12,12 16,14"/></svg>
          <p>暂无扫描记录</p>
        </div>`;
      return;
    }

    container.innerHTML = history.map((h, idx) => {
      const typeNames = {
        'QuickScan': '快速扫描',
        'FullScan': '全盘扫描',
        'FileScan': '文件扫描',
        'MemoryScan': '内存扫描',
        'ProcessScan': '进程扫描'
      };
      const typeName = typeNames[h.scan_type] || h.scan_type;
      const badge = h.threats_found > 0
        ? `<span class="history-badge badge-danger">${h.threats_found} 威胁</span>`
        : `<span class="history-badge badge-safe">安全</span>`;
      const expandHint = h.threats_found > 0
        ? '<span class="history-expand-hint">点击查看详情 ▼</span>'
        : '';

      return `
        <div class="history-item ${h.threats_found > 0 ? 'has-threats' : ''}" onclick="toggleHistoryDetail(${idx})">
          <div class="history-info">
            <div class="history-type">${typeName} ${badge}</div>
            <div class="history-time">${h.started_at} · 耗时 ${h.duration_secs.toFixed(1)}s ${expandHint}</div>
          </div>
          <div class="history-meta">
            <div class="hmeta"><span class="hmeta-val">${formatNumber(h.files_scanned)}</span><span class="hmeta-label">文件</span></div>
            <div class="hmeta"><span class="hmeta-val">${h.processes_scanned}</span><span class="hmeta-label">进程</span></div>
          </div>
        </div>
        <div class="history-detail" id="history-detail-${idx}" style="display:none;"></div>`;
    }).join('');
  } catch (e) {
    console.error('加载历史失败:', e);
  }
}

function toggleHistoryDetail(idx) {
  const detailEl = document.getElementById('history-detail-' + idx);
  if (!detailEl) return;

  // 切换显示/隐藏
  if (detailEl.style.display !== 'none') {
    detailEl.style.display = 'none';
    return;
  }

  const entry = _historyData[idx];
  if (!entry) return;

  // 构建详情内容
  let html = '<div class="history-detail-inner">';

  // 错误信息
  if (entry.errors && entry.errors.length > 0) {
    html += '<div class="detail-errors">';
    html += '<h5>⚠️ 扫描错误</h5>';
    entry.errors.forEach(err => {
      html += `<div class="detail-error-item">${escapeHtml(err)}</div>`;
    });
    html += '</div>';
  }

  // 威胁列表
  if (entry.detections && entry.detections.length > 0) {
    html += '<h5>🔍 发现的威胁 (' + entry.detections.length + ' 个)</h5>';
    html += '<div class="detail-threats">';
    entry.detections.forEach(d => {
      const severityColors = {
        'Critical': '#f85149',
        'High': '#f0883e',
        'Medium': '#e3b341',
        'Low': '#58a6ff'
      };
      const color = severityColors[d.severity] || '#8b949e';

      html += `
        <div class="threat-item" style="border-left-color:${color};">
          <div class="threat-name">${escapeHtml(d.name)}</div>
          <div class="threat-meta">
            <span>类别: ${escapeHtml(d.category)}</span> ·
            <span>等级: ${escapeHtml(d.severity)}</span> ·
            <span>来源: ${escapeHtml(d.source)}</span>
            ${d.file_path ? '<br>📁 ' + escapeHtml(d.file_path) : ''}
            ${d.process_id ? '<br>🔄 PID=' + d.process_id + ' ' + escapeHtml(d.process_name || '') : ''}
            ${d.description ? '<br>📋 ' + escapeHtml(d.description) : ''}
          </div>
          <div class="threat-actions">
            <button class="btn-danger btn-small" onclick="event.stopPropagation(); handleThreat('quarantine', '${d.id}')">隔离</button>
            <button class="btn-small" onclick="event.stopPropagation(); handleThreat('delete', '${d.id}')">删除</button>
            <button class="btn-text" onclick="event.stopPropagation(); handleThreat('ignore', '${d.id}')">忽略</button>
          </div>
        </div>`;
    });
    html += '</div>';
  } else {
    html += '<div class="detail-safe"><span style="color:#00d4aa;">✅ 本次扫描未发现任何威胁</span></div>';
  }

  html += '</div>';
  detailEl.innerHTML = html;
  detailEl.style.display = 'block';
}

// ==================== 工具箱 ====================
async function showProcessList() {
  const panel = document.getElementById('process-panel');
  panel.style.display = 'flex';
  document.getElementById('process-list-body').innerHTML = '<p class="loading-text">加载中...</p>';

  try {
    const processes = await invoke('get_process_list');
    const body = document.getElementById('process-list-body');
    body.innerHTML = `
      <div style="margin-bottom:12px;display:flex;justify-content:space-between;align-items:center;">
        <span>共 ${processes.length} 个进程</span>
        <input type="search" id="process-search" placeholder="搜索进程..." oninput="filterProcesses()" style="width:200px;" />
      </div>
      <div id="process-items">
        ${processes.map(p => `
          <div class="process-item" data-name="${escapeHtml(p.name.toLowerCase())}">
            <div class="process-info-col">
              <div class="pname">${escapeHtml(p.name)}</div>
              <div class="ppid">PID: ${p.pid}${p.path ? ' · ' + escapeHtml(p.path) : ''}</div>
            </div>
            <button class="btn-small btn-primary" onclick="scanProcessFromList(${p.pid})">扫描</button>
          </div>
        `).join('')}
      </div>`;
  } catch (e) {
    document.getElementById('process-list-body').innerHTML = '<p class="loading-text">加载失败: ' + escapeHtml(e) + '</p>';
  }
}

function filterProcesses() {
  const search = document.getElementById('process-search').value.toLowerCase();
  document.querySelectorAll('#process-items .process-item').forEach(item => {
    item.style.display = item.dataset.name.includes(search) ? 'flex' : 'none';
  });
}

async function scanProcessFromList(pid) {
  closePanel('process-panel');
  showPage('scan');
  showScanProgress('进程扫描', 'SingleProcessScan');
  document.getElementById('scan-current-item').textContent = '正在扫描进程 PID=' + pid;

  try {
    const result = await invoke('scan_process', { pid });
    const task = activeScanTasks.get('SingleProcessScan');
    if (task && task.timer) clearInterval(task.timer);
    activeScanTasks.delete('SingleProcessScan');
    updateScanTabs();
    showScanResult(result);
  } catch (e) {
    const task = activeScanTasks.get('SingleProcessScan');
    if (task && task.timer) clearInterval(task.timer);
    activeScanTasks.delete('SingleProcessScan');
    updateScanTabs();
    showToast('进程扫描失败: ' + e, 'error');
    if (activeScanTasks.size === 0) {
      currentDisplayScan = null;
      showScanOptions();
    }
  }
}

async function showSigDbPanel() {
  const panel = document.getElementById('sigdb-panel');
  panel.style.display = 'flex';
  document.getElementById('sigdb-body').innerHTML = '<p class="loading-text">加载中...</p>';

  try {
    const info = await invoke('get_signature_info');
    document.getElementById('sigdb-body').innerHTML = `
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;">
        <div class="stat-card" style="flex-direction:column;text-align:center;">
          <span style="font-size:28px;font-weight:700;color:var(--primary);">${formatNumber(info.total_signatures)}</span>
          <span style="font-size:12px;color:var(--text-secondary);">签名总数</span>
        </div>
        <div class="stat-card" style="flex-direction:column;text-align:center;">
          <span style="font-size:28px;font-weight:700;color:var(--blue);">${formatNumber(info.hash_signatures)}</span>
          <span style="font-size:12px;color:var(--text-secondary);">哈希签名</span>
        </div>
        <div class="stat-card" style="flex-direction:column;text-align:center;">
          <span style="font-size:28px;font-weight:700;color:var(--purple);">${formatNumber(info.pattern_signatures)}</span>
          <span style="font-size:12px;color:var(--text-secondary);">模式签名</span>
        </div>
        <div class="stat-card" style="flex-direction:column;text-align:center;">
          <span style="font-size:14px;font-weight:600;">${info.version}</span>
          <span style="font-size:12px;color:var(--text-secondary);">版本</span>
        </div>
      </div>
      <p style="margin-top:16px;font-size:13px;color:var(--text-secondary);">最后更新: ${info.last_updated}</p>
      <div style="margin-top:16px;">
        <label style="font-size:14px;font-weight:500;display:block;margin-bottom:8px;">导入签名文件 (CSV)</label>
        <div class="input-group">
          <input type="text" id="import-file-path" placeholder="选择 CSV 文件..." style="flex:1;" />
          <button class="btn-small" onclick="browseImportFile()">浏览</button>
          <button class="btn-primary btn-small" onclick="importSignatures()">导入</button>
        </div>
      </div>`;
  } catch (e) {
    document.getElementById('sigdb-body').innerHTML = '<p class="loading-text">加载失败: ' + escapeHtml(e) + '</p>';
  }
}

async function browseImportFile() {
  try {
    const dialogApi = window.__TAURI_PLUGIN_DIALOG__ || (window.__TAURI__ && window.__TAURI__.dialog);
    if (!dialogApi || !dialogApi.open) {
      showToast('文件对话框 API 不可用', 'error');
      return;
    }
    const selected = await dialogApi.open({ multiple: false, filters: [{ name: 'CSV 文件', extensions: ['csv', 'txt'] }] });
    if (selected) {
      const path = typeof selected === 'string' ? selected : selected.path;
      document.getElementById('import-file-path').value = path;
    }
  } catch (e) {
    console.error(e);
    showToast('选择文件失败: ' + e, 'error');
  }
}

async function importSignatures() {
  const path = document.getElementById('import-file-path').value.trim();
  if (!path) { showToast('请选择签名文件', 'warning'); return; }

  try {
    const count = await invoke('import_signatures', { filePath: path });
    showToast(`成功导入 ${count} 条签名`, 'success');
    showSigDbPanel(); // 刷新
  } catch (e) {
    showToast('导入失败: ' + e, 'error');
  }
}

function showAddHashPanel() {
  document.getElementById('addhash-panel').style.display = 'flex';
}

async function addHashSignature() {
  const name = document.getElementById('hash-name').value.trim();
  const hash = document.getElementById('hash-value').value.trim();
  const category = document.getElementById('hash-category').value;
  const severity = document.getElementById('hash-severity').value;

  if (!name || !hash) {
    showToast('请填写威胁名称和哈希值', 'warning');
    return;
  }

  try {
    await invoke('add_hash_signature', { name, hash, category, severity });
    showToast('签名已添加: ' + name, 'success');
    document.getElementById('hash-name').value = '';
    document.getElementById('hash-value').value = '';
    closePanel('addhash-panel');
  } catch (e) {
    showToast('添加失败: ' + e, 'error');
  }
}

// ==================== 隔离区管理 ====================
async function showQuarantinePanel() {
  const panel = document.getElementById('quarantine-panel');
  panel.style.display = 'flex';
  document.getElementById('quarantine-body').innerHTML = '<p class="loading-text">加载中...</p>';

  try {
    const items = await invoke('get_quarantine_list');
    const body = document.getElementById('quarantine-body');

    if (!items || items.length === 0) {
      body.innerHTML = `
        <div class="empty-state">
          <svg viewBox="0 0 24 24" width="48" height="48" fill="none" stroke="#555" stroke-width="1.5"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0110 0v4"/></svg>
          <p>隔离区为空，没有被隔离的文件</p>
        </div>`;
      return;
    }

    body.innerHTML = `
      <div style="margin-bottom:12px;font-size:13px;color:var(--text-secondary);">共 ${items.length} 个隔离文件</div>
      <div class="quarantine-list">
        ${items.map(item => {
          const sizeStr = item.file_size > 1024*1024
            ? (item.file_size / (1024*1024)).toFixed(1) + ' MB'
            : (item.file_size / 1024).toFixed(1) + ' KB';
          const sevColors = { 'Critical':'#f85149', 'High':'#f0883e', 'Medium':'#e3b341', 'Low':'#58a6ff' };
          const color = sevColors[item.severity] || '#8b949e';
          return `
            <div class="quarantine-item" style="border-left-color:${color};">
              <div class="qi-info">
                <div class="qi-name">${escapeHtml(item.threat_name)}</div>
                <div class="qi-path">📁 ${escapeHtml(item.original_path)}</div>
                <div class="qi-meta">
                  <span>${escapeHtml(item.category)}</span> ·
                  <span style="color:${color};">${escapeHtml(item.severity)}</span> ·
                  <span>${sizeStr}</span> ·
                  <span>${escapeHtml(item.quarantined_at)}</span>
                </div>
              </div>
              <div class="qi-actions">
                <button class="btn-small" onclick="event.stopPropagation(); restoreQuarantine('${item.id}')">恢复</button>
                <button class="btn-danger btn-small" onclick="event.stopPropagation(); deleteQuarantine('${item.id}')">永久删除</button>
              </div>
            </div>`;
        }).join('')}
      </div>`;
  } catch (e) {
    document.getElementById('quarantine-body').innerHTML = '<p class="loading-text">加载失败: ' + escapeHtml(e) + '</p>';
  }
}

async function restoreQuarantine(itemId) {
  try {
    await invoke('restore_quarantine', { itemId });
    showToast('文件已恢复到原位置', 'success');
    showQuarantinePanel(); // 刷新
  } catch (e) {
    showToast('恢复失败: ' + e, 'error');
  }
}

async function deleteQuarantine(itemId) {
  try {
    await invoke('delete_quarantine', { itemId });
    showToast('文件已永久删除', 'success');
    showQuarantinePanel(); // 刷新
  } catch (e) {
    showToast('删除失败: ' + e, 'error');
  }
}

async function clearAllQuarantine() {
  try {
    const count = await invoke('clear_quarantine');
    showToast(`已清空隔离区 (${count} 个文件)`, 'success');
    showQuarantinePanel(); // 刷新
  } catch (e) {
    showToast('清空失败: ' + e, 'error');
  }
}

// ==================== 白名单/信任区管理 ====================
async function showWhitelistPanel() {
  const panel = document.getElementById('whitelist-panel');
  panel.style.display = 'flex';
  document.getElementById('whitelist-body').innerHTML = '<p class="loading-text">加载中...</p>';

  try {
    const wl = await invoke('get_whitelist');
    const body = document.getElementById('whitelist-body');

    let html = '';

    // 添加按钮区域
    html += `
      <div class="wl-add-section">
        <h5>添加信任项</h5>
        <div class="wl-add-row">
          <select id="wl-add-type" style="width:120px;">
            <option value="file">信任文件</option>
            <option value="dir">信任目录</option>
            <option value="process">信任进程</option>
          </select>
          <input type="text" id="wl-add-value" placeholder="输入路径或进程名..." style="flex:1;" />
          <button class="btn-small" onclick="browseWhitelistItem()">浏览</button>
          <button class="btn-primary btn-small" onclick="addWhitelistItem()">添加</button>
        </div>
      </div>`;

    // 信任文件列表
    html += '<h5>📄 信任文件 (' + wl.file_paths.length + ')</h5>';
    if (wl.file_paths.length > 0) {
      html += '<div class="wl-list">';
      wl.file_paths.forEach(p => {
        html += `<div class="wl-item"><span class="wl-val">${escapeHtml(p)}</span><button class="btn-text btn-small" onclick="removeWhitelist('file','${escapeHtml(p)}')">移除</button></div>`;
      });
      html += '</div>';
    } else {
      html += '<p style="font-size:12px;color:var(--text-secondary);margin:8px 0;">暂无信任文件</p>';
    }

    // 信任目录列表
    html += '<h5>📁 信任目录 (' + wl.excluded_dirs.length + ')</h5>';
    if (wl.excluded_dirs.length > 0) {
      html += '<div class="wl-list">';
      wl.excluded_dirs.forEach(d => {
        html += `<div class="wl-item"><span class="wl-val">${escapeHtml(d)}</span><button class="btn-text btn-small" onclick="removeWhitelist('dir','${escapeHtml(d)}')">移除</button></div>`;
      });
      html += '</div>';
    } else {
      html += '<p style="font-size:12px;color:var(--text-secondary);margin:8px 0;">暂无信任目录</p>';
    }

    // 信任进程列表
    html += '<h5>🔄 信任进程 (' + wl.process_names.length + ')</h5>';
    if (wl.process_names.length > 0) {
      html += '<div class="wl-list">';
      wl.process_names.forEach(n => {
        html += `<div class="wl-item"><span class="wl-val">${escapeHtml(n)}</span><button class="btn-text btn-small" onclick="removeWhitelist('process','${escapeHtml(n)}')">移除</button></div>`;
      });
      html += '</div>';
    } else {
      html += '<p style="font-size:12px;color:var(--text-secondary);margin:8px 0;">暂无信任进程</p>';
    }

    body.innerHTML = html;
  } catch (e) {
    document.getElementById('whitelist-body').innerHTML = '<p class="loading-text">加载失败: ' + escapeHtml(e) + '</p>';
  }
}

async function browseWhitelistItem() {
  const type = document.getElementById('wl-add-type').value;
  try {
    const dialogApi = window.__TAURI_PLUGIN_DIALOG__ || (window.__TAURI__ && window.__TAURI__.dialog);
    if (!dialogApi || !dialogApi.open) { showToast('文件对话框 API 不可用', 'error'); return; }
    const selected = await dialogApi.open({
      multiple: false,
      directory: type === 'dir',
    });
    if (selected) {
      document.getElementById('wl-add-value').value = typeof selected === 'string' ? selected : selected.path;
    }
  } catch (e) {
    showToast('选择失败: ' + e, 'error');
  }
}

async function addWhitelistItem() {
  const type = document.getElementById('wl-add-type').value;
  const value = document.getElementById('wl-add-value').value.trim();
  if (!value) { showToast('请输入路径或进程名', 'warning'); return; }

  try {
    if (type === 'file') await invoke('add_whitelist_path', { path: value });
    else if (type === 'dir') await invoke('add_whitelist_dir', { dir: value });
    else if (type === 'process') await invoke('add_whitelist_process', { name: value });
    showToast('已添加到信任区', 'success');
    document.getElementById('wl-add-value').value = '';
    showWhitelistPanel(); // 刷新
  } catch (e) {
    showToast('添加失败: ' + e, 'error');
  }
}

async function removeWhitelist(type, value) {
  try {
    await invoke('remove_whitelist_item', { itemType: type, value });
    showToast('已从信任区移除', 'success');
    showWhitelistPanel(); // 刷新
  } catch (e) {
    showToast('移除失败: ' + e, 'error');
  }
}

// ==================== 启动项管理 ====================
async function showStartupPanel() {
  const panel = document.getElementById('startup-panel');
  panel.style.display = 'flex';
  document.getElementById('startup-body').innerHTML = '<p class="loading-text">加载中...</p>';

  try {
    const items = await invoke('get_startup_items');
    const body = document.getElementById('startup-body');

    if (!items || items.length === 0) {
      body.innerHTML = `
        <div class="empty-state">
          <p>未检测到启动项</p>
        </div>`;
      return;
    }

    body.innerHTML = `
      <div style="margin-bottom:12px;font-size:13px;color:var(--text-secondary);">共 ${items.length} 个启动项</div>
      <div class="startup-list">
        ${items.map(item => `
          <div class="startup-item">
            <div class="si-info">
              <div class="si-name">${escapeHtml(item.name)}</div>
              <div class="si-path">${escapeHtml(item.path)}</div>
              <div class="si-location">${escapeHtml(item.location)}</div>
            </div>
            <span class="si-status ${item.enabled ? 'enabled' : 'disabled'}">${item.enabled ? '已启用' : '已禁用'}</span>
          </div>
        `).join('')}
      </div>`;
  } catch (e) {
    document.getElementById('startup-body').innerHTML = '<p class="loading-text">加载失败: ' + escapeHtml(e) + '</p>';
  }
}

// ==================== 防护日志 ====================
async function showProtectionLog() {
  const panel = document.getElementById('protlog-panel');
  panel.style.display = 'flex';
  document.getElementById('protlog-body').innerHTML = '<p class="loading-text">加载中...</p>';

  try {
    const events = await invoke('get_protection_events');
    const body = document.getElementById('protlog-body');

    if (!events || events.length === 0) {
      body.innerHTML = `
        <div class="empty-state">
          <svg viewBox="0 0 24 24" width="48" height="48" fill="none" stroke="#555" stroke-width="1.5"><path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><polyline points="14,2 14,8 20,8"/></svg>
          <p>暂无防护事件记录</p>
          <p style="font-size:12px;color:var(--text-secondary);">开启实时防护后，拦截记录将显示在这里</p>
        </div>`;
      return;
    }

    body.innerHTML = `
      <div style="margin-bottom:12px;font-size:13px;color:var(--text-secondary);">共 ${events.length} 条记录</div>
      <div class="protlog-list">
        ${events.map(ev => {
          const typeIcons = {
            'threat_blocked': '🔴',
            'file_scanned': '📁',
            'process_blocked': '🔄',
          };
          const icon = typeIcons[ev.event_type] || '📌';
          return `
            <div class="protlog-item">
              <span class="pl-icon">${icon}</span>
              <div class="pl-info">
                <div class="pl-desc">${escapeHtml(ev.description)}</div>
                ${ev.threat_name ? '<div class="pl-threat">威胁: ' + escapeHtml(ev.threat_name) + '</div>' : ''}
                ${ev.file_path ? '<div class="pl-path">📁 ' + escapeHtml(ev.file_path) + '</div>' : ''}
                <div class="pl-meta">${escapeHtml(ev.action_taken)} · ${escapeHtml(ev.timestamp)}</div>
              </div>
            </div>`;
        }).join('')}
      </div>`;
  } catch (e) {
    document.getElementById('protlog-body').innerHTML = '<p class="loading-text">加载失败: ' + escapeHtml(e) + '</p>';
  }
}

// ==================== 设置 ====================
async function loadSettings() {
  try {
    const config = await invoke('get_config');

    document.getElementById('cfg-max-file-size').value = config.max_file_size_mb;
    document.getElementById('cfg-scan-threads').value = config.scan_threads;
    document.getElementById('cfg-heuristic').checked = config.heuristic_enabled;
    document.getElementById('cfg-sensitivity').value = config.heuristic_sensitivity;
    document.getElementById('cfg-sensitivity-val').textContent = config.heuristic_sensitivity;
    document.getElementById('cfg-memory').checked = config.memory_scan_enabled;
    document.getElementById('cfg-stack-depth').value = config.max_stack_depth;
    document.getElementById('cfg-periodic').value = config.periodic_scan_interval;
    document.getElementById('cfg-auto-action').value = config.auto_action;

    // 更新防护页：从后端获取实际运行状态，而非硬编码
    try {
      const protStatus = await invoke('get_protection_status');
      document.getElementById('protection-toggle').checked = protStatus.realtime_active;
      updateProtectionUI(protStatus.realtime_active);
      document.getElementById('feature-file').checked = config.file_monitor_enabled;
      document.getElementById('feature-process').checked = config.process_monitor_enabled;
      document.getElementById('feature-memory').checked = config.memory_scan_enabled;
    } catch (e2) {
      console.warn('获取防护状态失败:', e2);
      document.getElementById('feature-file').checked = config.file_monitor_enabled;
      document.getElementById('feature-process').checked = config.process_monitor_enabled;
      document.getElementById('feature-memory').checked = config.memory_scan_enabled;
    }

    // 敏感度滑块
    document.getElementById('cfg-sensitivity').addEventListener('input', function () {
      document.getElementById('cfg-sensitivity-val').textContent = this.value;
    });
  } catch (e) {
    console.error('加载设置失败:', e);
  }
}

async function saveSettings() {
  try {
    const req = {
      max_file_size_mb: parseInt(document.getElementById('cfg-max-file-size').value),
      scan_threads: parseInt(document.getElementById('cfg-scan-threads').value),
      heuristic_enabled: document.getElementById('cfg-heuristic').checked,
      heuristic_sensitivity: parseInt(document.getElementById('cfg-sensitivity').value),
      memory_scan_enabled: document.getElementById('cfg-memory').checked,
      max_stack_depth: parseInt(document.getElementById('cfg-stack-depth').value),
      periodic_scan_interval: parseInt(document.getElementById('cfg-periodic').value),
      auto_action: document.getElementById('cfg-auto-action').value,
      file_monitor_enabled: document.getElementById('feature-file').checked,
      process_monitor_enabled: document.getElementById('feature-process').checked,
    };

    await invoke('update_config', { req });
    showToast('设置已保存', 'success');
  } catch (e) {
    showToast('保存失败: ' + e, 'error');
  }
}

// ==================== 面板控制 ====================
function closePanel(id) {
  document.getElementById(id).style.display = 'none';
}

// 点击遮罩关闭
document.addEventListener('click', (e) => {
  if (e.target.classList.contains('panel-overlay')) {
    e.target.style.display = 'none';
  }
});

// ==================== 窗口控制 ====================
async function windowMinimize() {
  await invoke('window_minimize');
}

async function windowMaximize() {
  await invoke('window_maximize');
}

async function windowClose() {
  await invoke('window_close');
}

// ==================== 工具函数 ====================
function formatNumber(num) {
  if (num === undefined || num === null) return '--';
  if (num >= 1000000) return (num / 1000000).toFixed(1) + 'M';
  if (num >= 1000) return (num / 1000).toFixed(1) + 'K';
  return num.toString();
}

function escapeHtml(str) {
  if (!str) return '';
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

function showToast(message, type = 'success') {
  const container = document.getElementById('toast-container');
  const toast = document.createElement('div');
  toast.className = 'toast ' + type;

  const icons = {
    success: '✅',
    error: '❌',
    warning: '⚠️',
  };

  toast.innerHTML = `<span>${icons[type] || ''}</span><span class="toast-message">${escapeHtml(message)}</span>`;
  container.appendChild(toast);

  setTimeout(() => {
    if (toast.parentNode) toast.parentNode.removeChild(toast);
  }, 3500);
}
