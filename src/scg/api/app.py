"""FastAPI web application factory."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from ..core.config import AppConfig, generate_default_config
from ..inference.engine import InferenceEngine
from ..inference.factory import create_engine, init_engine, shutdown_engine
from ..utils.logger import get_logger

logger = get_logger(__name__)

# Global state
_engine: Optional[InferenceEngine] = None
_config: Optional[AppConfig] = None


def get_engine() -> Optional[InferenceEngine]:
    return _engine


def get_app_config() -> AppConfig:
    global _config
    if _config is None:
        # Lazily load config
        _config = _load_config()
    return _config


def _load_config() -> AppConfig:
    """Load config from standard paths."""
    from pathlib import Path
    for p in [Path("config.yaml"), Path("~/.scg/config.yaml").expanduser()]:
        if p.exists():
            return AppConfig.from_file(str(p))
    return AppConfig.defaults()


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(
        title="Monitus API",
        description="AI-powered software supply chain security detection",
        version="0.1.0",
        docs_url="/docs",
        redoc_url="/redoc",
    )

    # CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Register routes
    from .routes import scan, reports, models
    app.include_router(scan.router, prefix="/api/v1", tags=["scans"])
    app.include_router(reports.router, prefix="/api/v1", tags=["reports"])
    app.include_router(models.router, prefix="/api/v1", tags=["models"])

    # Health endpoints
    @app.get("/healthz")
    async def healthz():
        return {"status": "ok", "version": "0.1.0"}

    @app.get("/readyz")
    async def readyz():
        engine_loaded = _engine.get_info().loaded if _engine else False
        return {
            "ready": True,
            "model_loaded": engine_loaded,
        }

    # Dashboard page
    @app.get("/")
    async def dashboard():
        from fastapi.responses import HTMLResponse
        return HTMLResponse(_DASHBOARD_HTML)

    # Startup
    @app.on_event("startup")
    async def startup():
        global _config
        _config = _load_config()
        try:
            _engine = create_engine(_config)
            await init_engine(_engine, _config)
            logger.info("Model engine initialized successfully")
        except Exception as e:
            logger.warning(f"Model engine not available: {e}. Running in rules-only mode.")
            _engine = None

    # Shutdown
    @app.on_event("shutdown")
    async def shutdown():
        if _engine:
            await shutdown_engine(_engine)
            logger.info("Model engine shutdown complete")

    return app


# Interactive dashboard HTML
_DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Monitus — 安全看板</title>
    <style>
        *{margin:0;padding:0;box-sizing:border-box}
        body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0d1117;color:#c9d1d9;min-height:100vh}
        .container{max-width:1400px;margin:0 auto;padding:24px}
        header{display:flex;justify-content:space-between;align-items:center;padding:20px 0;border-bottom:1px solid #30363d;margin-bottom:24px}
        header h1{color:#58a6ff;font-size:1.8em}
        header .meta{color:#8b949e;font-size:.85em;margin-top:4px}
        .badge{background:#238636;color:#fff;padding:4px 12px;border-radius:20px;font-size:.85em}
        .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:24px}
        .stat-card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;text-align:center;transition:border-color .2s}
        .stat-card:hover{border-color:#58a6ff}
        .stat-card .label{font-size:.8em;color:#8b949e;display:block;margin-bottom:8px}
        .stat-card .value{font-size:2em;font-weight:bold;color:#f0f6fc;display:block}
        .stat-card.critical .value{color:#f85149}
        .stat-card.high .value{color:#f0883e}
        .stat-card.medium .value{color:#d29922}
        .stat-card.ok .value{color:#3fb950}

        /* Tabs */
        .tabs{display:flex;gap:4px;margin-bottom:20px;flex-wrap:wrap}
        .tabs button{background:#21262d;border:1px solid #30363d;color:#c9d1d9;padding:8px 20px;border-radius:6px 6px 0 0;cursor:pointer;font-size:.9em;transition:all .15s}
        .tabs button:hover{background:#30363d}
        .tabs button.active{background:#1f6feb;border-color:#1f6feb;color:#fff}

        /* Panel */
        .panel{background:#161b22;border:1px solid #30363d;border-radius:0 8px 8px 8px;padding:24px;min-height:400px}
        .panel h2{color:#f0f6fc;margin-bottom:16px;font-size:1.2em}
        .panel h3{color:#c9d1d9;margin:16px 0 8px}

        /* Scan form */
        .form-row{display:flex;gap:12px;margin-bottom:12px;flex-wrap:wrap;align-items:flex-end}
        .form-group{display:flex;flex-direction:column;gap:4px}
        .form-group label{font-size:.8em;color:#8b949e}
        .form-group input,.form-group select{background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:8px 12px;border-radius:6px;font-size:.9em;min-width:180px}
        .form-group input:focus,.form-group select:focus{outline:0;border-color:#58a6ff}
        .btn{background:#1f6feb;color:#fff;border:none;padding:8px 20px;border-radius:6px;cursor:pointer;font-size:.9em;transition:background .15s;white-space:nowrap}
        .btn:hover{background:#388bfd}
        .btn:disabled{opacity:.5;cursor:not-allowed}
        .btn-danger{background:#da3633}
        .btn-danger:hover{background:#f85149}
        .btn-outline{background:transparent;border:1px solid #30363d;color:#c9d1d9}
        .btn-outline:hover{background:#30363d}
        .btn-sm{padding:4px 12px;font-size:.8em}

        /* Scan list / findings table */
        table{width:100%;border-collapse:collapse;font-size:.9em}
        th{text-align:left;padding:8px 12px;border-bottom:1px solid #30363d;color:#8b949e;font-weight:600}
        td{padding:8px 12px;border-bottom:1px solid #21262d}
        tr:hover td{background:#1c2128}
        .badge-sev{padding:2px 8px;border-radius:12px;font-size:.75em;font-weight:600}
        .badge-critical{background:#da3633;color:#fff}
        .badge-high{background:#f0883e;color:#000}
        .badge-medium{background:#d29922;color:#000}
        .badge-low{background:#3fb950;color:#000}

        /* Progress bar */
        .progress-wrap{background:#21262d;border-radius:6px;height:8px;margin:12px 0;overflow:hidden}
        .progress-fill{background:#1f6feb;height:100%;border-radius:6px;transition:width .5s}

        /* Toast */
        .toast{position:fixed;top:20px;right:20px;padding:12px 24px;border-radius:8px;font-size:.9em;z-index:1000;animation:slideIn .3s;max-width:400px}
        .toast-success{background:#238636;color:#fff}
        .toast-error{background:#da3633;color:#fff}
        .toast-info{background:#1f6feb;color:#fff}
        @keyframes slideIn{from{transform:translateX(100%);opacity:0}to{transform:translateX(0);opacity:1}}

        /* Spinner */
        .spinner{display:inline-block;width:16px;height:16px;border:2px solid #30363d;border-top-color:#58a6ff;border-radius:50%;animation:spin .6s linear infinite;margin-right:8px;vertical-align:middle}
        @keyframes spin{to{transform:rotate(360deg)}}
        .loading-text{color:#8b949e;font-style:italic}

        footer{text-align:center;padding:40px 0 20px;color:#8b949e;font-size:.85em}
        .link{color:#58a6ff;text-decoration:none}
        .link:hover{text-decoration:underline}
        code{background:#0d1117;padding:2px 6px;border-radius:4px;font-size:.9em}
        pre{background:#0d1117;padding:12px;border-radius:6px;overflow-x:auto;font-size:.85em}
    </style>
</head>
<body>
<div class="container">
    <header>
        <div>
            <h1>🔒 Monitus</h1>
            <p class="meta">Software Supply Chain Security Scanner</p>
        </div>
        <span class="badge">v0.1.0</span>
    </header>
    <!-- Stats -->
    <div class="grid" id="stats-row">
        <div class="stat-card"><span class="label">📋 Scans</span><span class="value" id="stat-scans">--</span></div>
        <div class="stat-card"><span class="label">🐛 Findings</span><span class="value" id="stat-findings">--</span></div>
        <div class="stat-card critical"><span class="label">🔴 Critical</span><span class="value" id="stat-critical">--</span></div>
        <div class="stat-card high"><span class="label">🟠 High</span><span class="value" id="stat-high">--</span></div>
    </div>

    <!-- Tabs -->
    <div class="tabs">
        <button id="tab-scan"     class="active" onclick="showTab('scan')">🔍 Scan</button>
        <button id="tab-findings"               onclick="showTab('findings')">📊 Findings</button>
        <button id="tab-api"                    onclick="showTab('api')">🔌 API</button>
    </div>

    <!-- Panel: Scan -->
    <div class="panel" id="panel-scan">
        <h2>🔍 Trigger a Security Scan</h2>
        <div class="form-row">
            <div class="form-group">
                <label>Target Path</label>
                <input id="scan-target" type="text" value="." placeholder="/path/to/project" style="min-width:320px">
            </div>
            <div class="form-group">
                <label>Scanners</label>
                <select id="scan-scanners">
                    <option value="">All</option>
                    <option value="dependency,license">Dependency + License</option>
                    <option value="dependency">Dependency only</option>
                    <option value="license">License only</option>
                    <option value="malware">Malware only</option>
                </select>
            </div>
            <div class="form-group">
                <label>Severity</label>
                <select id="scan-severity">
                    <option value="low">Report all</option>
                    <option value="medium">Medium+</option>
                    <option value="high">High+</option>
                    <option value="critical">Critical only</option>
                </select>
            </div>
            <div class="form-group">
                <label>&nbsp;</label>
                <button class="btn" id="btn-scan" onclick="triggerScan()">🚀 Scan</button>
            </div>
        </div>
        <div id="scan-result" style="margin-top:20px"></div>
    </div>

    <!-- Panel: Findings -->
    <div class="panel" id="panel-findings" style="display:none">
        <h2>📊 Findings</h2>
        <div style="margin-bottom:12px;color:#8b949e;font-size:.85em" id="findings-scan-info"></div>
        <div class="form-row" style="margin-bottom:16px">
            <div class="form-group"><label>Severity</label><select id="findings-severity" onchange="loadLatestFindings()"><option value="">All</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></div>
            <div class="form-group"><label>Category</label><select id="findings-category" onchange="loadLatestFindings()"><option value="">All</option><option value="malware">malware</option><option value="license">license</option><option value="vulnerability">vulnerability</option><option value="posture">posture</option></select></div>
            <div class="form-group"><label>&nbsp;</label><button class="btn btn-outline btn-sm" onclick="loadLatestFindings()">🔄 Refresh</button></div>
        </div>
        <div id="findings-content"><span class="loading-text">Run a scan first</span></div>
    </div>

    <!-- Panel: API -->
    <div class="panel" id="panel-api" style="display:none">
        <h2>🔌 API Reference</h2>
        <p style="color:#8b949e;margin-bottom:16px">Interactive docs: <a class="link" href="/docs" target="_blank">/docs</a> (Swagger) | <a class="link" href="/redoc" target="_blank">/redoc</a> (ReDoc)</p>
        <table id="api-table">
            <thead><tr><th>Method</th><th>Path</th><th>Description</th></tr></thead>
            <tbody>
                <tr><td><span class="badge-sev badge-low">POST</span></td><td><code>/api/v1/scan</code></td><td>Trigger a security scan</td></tr>
                <tr><td><span class="badge-sev badge-low">GET</span></td><td><code>/api/v1/scans</code></td><td>Scan history (paginated)</td></tr>
                <tr><td><span class="badge-sev badge-low">GET</span></td><td><code>/api/v1/scan/{id}</code></td><td>Get scan result</td></tr>
                <tr><td><span class="badge-sev badge-low">GET</span></td><td><code>/api/v1/scan/{id}/progress</code></td><td>Scan progress</td></tr>
                <tr><td><span class="badge-sev badge-low">GET</span></td><td><code>/api/v1/scan/{id}/findings</code></td><td>Get findings (filtered + paginated)</td></tr>
                <tr><td><span class="badge-sev badge-low">GET</span></td><td><code>/api/v1/report/{id}/export?format=html</code></td><td>Export report (json/html/sarif/markdown)</td></tr>
                <tr><td><span class="badge-sev badge-low">GET</span></td><td><code>/api/v1/dashboard/summary</code></td><td>Dashboard statistics</td></tr>
                <tr><td><span class="badge-sev badge-low">GET</span></td><td><code>/api/v1/model/status</code></td><td>Model status</td></tr>
                <tr><td><span class="badge-sev badge-low">GET</span></td><td><code>/healthz</code></td><td>Health check</td></tr>
                <tr><td><span class="badge-sev badge-low">GET</span></td><td><code>/readyz</code></td><td>Readiness check</td></tr>
            </tbody>
        </table>
    </div>

    <footer>
        <p>Monitus v0.1.0 — Software Supply Chain Security Scanner</p>
        <p style="margin-top:4px">AI-assisted analysis — always combine with human review</p>
    </footer>
</div>

<script>
// ====== Globals ======
const API = '';

function api(path, opts) {
    return fetch(API + path, opts).then(r => {
        if (!r.ok) return r.json().then(e => { throw new Error(e.detail || r.statusText) });
        return r.json();
    });
}

// ====== Toast ======
function toast(msg, type) {
    const t = document.createElement('div');
    t.className = 'toast toast-' + (type || 'info');
    t.textContent = msg;
    document.body.appendChild(t);
    setTimeout(() => t.remove(), 3500);
}

// ====== Tabs ======
function showTab(name) {
    ['scan','findings','api'].forEach(t => {
        document.getElementById('panel-'+t).style.display = (t===name) ? '' : 'none';
        document.getElementById('tab-'+t).classList.toggle('active', t===name);
    });
    if (name === 'findings') loadLatestFindings();
}

// ====== Stats ======
async function refreshStats() {
    try {
        const d = await api('/api/v1/dashboard/summary');
        const s = d.data;
        document.getElementById('stat-scans').textContent = s.total_scans;
        document.getElementById('stat-findings').textContent = s.total_findings;
        document.getElementById('stat-critical').textContent = s.open_critical;
        document.getElementById('stat-high').textContent = s.open_high;
    } catch(e) { /* no data yet */ }
}

// ====== Scan ======
async function triggerScan() {
    const btn = document.getElementById('btn-scan');
    const resultDiv = document.getElementById('scan-result');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span>扫描中…';

    const target = document.getElementById('scan-target').value || '.';
    const scannersVal = document.getElementById('scan-scanners').value;
    const scanners = scannersVal ? scannersVal.split(',').map(s => s.trim()) : null;
    const severity = document.getElementById('scan-severity').value;

    try {
        const resp = await api('/api/v1/scan', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({target, scanners, ai_enabled: false, min_severity: severity}),
        });
        const scanId = resp.data.scan_id;
        resultDiv.innerHTML = '<div class="progress-wrap"><div class="progress-fill" style="width:10%"></div></div><p style="margin-top:8px"><span class="spinner"></span>扫描中… scan_id: <code>' + scanId + '</code></p>';

        // Poll until complete
        const progressBar = resultDiv.querySelector('.progress-fill');
        for (let i = 0; i < 60; i++) {
            await new Promise(r => setTimeout(r, 500));
            try {
                const prog = await api('/api/v1/scan/' + scanId + '/progress');
                const pct = prog.data.percent_complete || (i * 2);
                progressBar.style.width = Math.min(pct, 95) + '%';
                if (prog.data.status === 'completed' || prog.data.status === 'failed') {
                    progressBar.style.width = '100%';
                    if (prog.data.status === 'failed') {
                        resultDiv.innerHTML = '<p style="color:#f85149">❌ 扫描失败: ' + (prog.data.error || '未知错误') + '</p>';
                    } else {
                        const r = await api('/api/v1/scan/' + scanId);
                        const d = r.data;
                        let html = '<h3>✅ 扫描完成</h3>';
                        html += '<table style="margin-top:12px;max-width:500px">';
                        html += '<tr><td>项目</td><td><strong>' + d.project_name + '</strong></td></tr>';
                        html += '<tr><td>风险评分</td><td><strong style="color:' + (d.risk_score >= 50 ? '#f85149' : d.risk_score >= 25 ? '#f0883e' : '#3fb950') + '">' + d.risk_score + '/100</strong></td></tr>';
                        html += '<tr><td>总发现</td><td>' + d.total_findings + '</td></tr>';
                        html += '<tr><td>🔴 Critical</td><td style="color:#f85149">' + d.critical_count + '</td></tr>';
                        html += '<tr><td>🟠 High</td><td style="color:#f0883e">' + d.high_count + '</td></tr>';
                        html += '<tr><td>🟡 Medium</td><td style="color:#d29922">' + d.medium_count + '</td></tr>';
                        html += '<tr><td>🟢 Low</td><td>' + d.low_count + '</td></tr>';
                        html += '</table>';
                        html += '<div style="margin-top:16px;display:flex;gap:8px">';
                        html += '<button class="btn btn-sm" onclick="showTab(\'findings\');loadLatestFindings(\'' + scanId + '\')">📊 查看发现</button>';
                        html += '<button class="btn btn-sm btn-outline" onclick="window.open(\'/api/v1/report/' + scanId + '/export?format=html\')">📄 HTML 报告</button>';
                        html += '<button class="btn btn-sm btn-outline" onclick="window.open(\'/api/v1/report/' + scanId + '/export?format=json\')">📄 JSON 报告</button>';
                        html += '</div>';
                        resultDiv.innerHTML = html;
                        toast('扫描完成: ' + d.total_findings + ' 条发现', 'success');
                    }
                    await refreshStats();
                    break;
                }
            } catch(e) { /* continue polling */ }
        }
    } catch(e) {
        resultDiv.innerHTML = '<p style="color:#f85149">❌ 错误: ' + e.message + '</p>';
        toast('扫描失败: ' + e.message, 'error');
    } finally {
        btn.disabled = false;
        btn.textContent = '🚀 开始扫描';
    }
}

// ====== History ======
// (removed — scan history merged into findings panel with full context)
let _findingsScanId = null;

async function loadLatestFindings(scanId) {
    if (scanId) _findingsScanId = scanId;
    const div = document.getElementById('findings-content');
    const infoDiv = document.getElementById('findings-scan-info');

    if (!_findingsScanId) {
        try {
            const resp = await api('/api/v1/scans?per_page=50');
            const items = resp.data && resp.data.items;
            const completed = items && items.find(s => s.status === 'completed');
            if (completed) _findingsScanId = completed.scan_id;
            else {
                div.innerHTML = '<p class="loading-text">没有已完成的扫描。先去执行一次扫描。</p>';
                infoDiv.textContent = '';
                return;
            }
        } catch(e) {
            div.innerHTML = '<p class="loading-text">无法加载扫描记录。</p>';
            infoDiv.textContent = '';
            return;
        }
    }

    const severity = document.getElementById('findings-severity').value;
    const category = document.getElementById('findings-category').value;
    let url = '/api/v1/scan/' + _findingsScanId + '/findings?per_page=200';
    if (severity) url += '&severity=' + severity;
    if (category) url += '&category=' + category;

    // Fetch scan metadata for context
    try {
        const sr = await api('/api/v1/scan/' + _findingsScanId);
        const sd = sr.data;
        infoDiv.textContent = '项目: ' + sd.project_name + ' | 风险评分: ' + sd.risk_score + '/100 | 总发现: ' + sd.total_findings + ' | C:' + sd.critical_count + ' H:' + sd.high_count + ' M:' + sd.medium_count + ' L:' + sd.low_count;
    } catch(e) { infoDiv.textContent = 'Scan: ' + _findingsScanId; }

    try {
        const resp = await api(url);
        const items = resp.data && resp.data.items;
        if (!items || items.length === 0) {
            div.innerHTML = '<p class="loading-text">无匹配发现</p>';
            return;
        }
        let html = '<p style="color:#8b949e;margin-bottom:8px">' + (resp.data.meta ? resp.data.meta.total : items.length) + ' 条发现</p>';
        html += '<table><thead><tr><th>严重程度</th><th>类别</th><th>标题</th><th>文件</th><th>建议</th></tr></thead><tbody>';
        for (const f of items) {
            const sevClass = 'badge-' + f.severity;
            const fileShort = (f.file_path || '').split('/').pop() || '—';
            html += '<tr>';
            html += '<td><span class="badge-sev ' + sevClass + '">' + f.severity.toUpperCase() + '</span></td>';
            html += '<td>' + f.category + '</td>';
            html += '<td>' + f.title.substring(0, 100) + '</td>';
            html += '<td style="font-size:.8em;color:#8b949e">' + fileShort + (f.line_start ? ':'+f.line_start : '') + '</td>';
            html += '<td style="font-size:.8em">' + (f.recommendation || '—').substring(0, 80) + '</td>';
            html += '</tr>';
        }
        html += '</tbody></table>';
        div.innerHTML = html;
    } catch(e) {
        div.innerHTML = '<p style="color:#f85149">加载失败: ' + e.message + '</p>';
    }
}

// ====== Init ======
refreshStats();
setInterval(refreshStats, 15000);
</script>
</body>
</html>"""
