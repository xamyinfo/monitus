# Monitus (scg) 使用指南

## 目录

1. [概述](#概述)
2. [安装](#安装)
3. [配置](#配置)
4. [5 分钟快速体验](#5-分钟快速体验)
5. [命令详解](#命令详解)
   - [scg scan — 安全扫描](#scg-scan--安全扫描)
   - [scg sbom — SBOM 生成](#scg-sbom--sbom-生成)
   - [scg analyze — AI 深度分析](#scg-analyze--ai-深度分析)
   - [scg serve — Web 看板](#scg-serve--web-看板)
   - [scg config — 配置管理](#scg-config--配置管理)
6. [扫描器说明](#扫描器说明)
7. [报告格式](#报告格式)
8. [推理引擎](#推理引擎)
9. [Web API 接口](#web-api-接口)
10. [CI/CD 集成](#cicd-集成)
11. [Docker 部署](#docker-部署)
12. [常见场景](#常见场景)
13. [故障排查](#故障排查)
14. [常见问题 (FAQ)](#常见问题-faq)

---

## 概述

**Monitus**（命令名 `scg`）是一个 AI 驱动的软件供应链安全检测工具。它结合**规则匹配**和**大模型推理**（华为 Ascend NPU + 千问 Qwen 微调模型），对项目进行多维度安全扫描。

**核心能力：**
- 依赖漏洞检测（CVE）
- 许可证合规检查
- 软件物料清单（SBOM）生成
- 恶意代码检测（10 种模式）
- 安全态势评估（6 维度 A-F 评级）

**适用场景：**
- 软件开发中的日常安全检查
- CI/CD 流水线中的自动化安全门禁
- 开源项目引入前的安全评估
- 企业合规审计（许可证、SBOM）

---

## 安装

### 环境要求

| 组件 | 版本要求 | 说明 |
|------|---------|------|
| Python | ≥ 3.10 | |
| pip | 最新版 | |
| Ascend NPU | CANN 8.0+ | 可选，离线可用规则模式 |

### 安装步骤

```bash
cd monitus

# 基础安装（开发测试，使用 mock 引擎）
pip install -e .

# 带开发工具（pytest / ruff / mypy）
pip install -e ".[dev]"

# 完整安装（含 NPU 推理）
pip install -e ".[all]"
```

### 验证安装

```bash
scg --version
scg --help
```

---

## 5 分钟快速体验

无需 NPU 硬件，mock 模式即可完整体验扫描全流程。

### 第 1 步：安装

```bash
cd monitus
pip install -e .
```

### 第 2 步：初始化配置

```bash
# 生成默认配置文件
scg config-init

# 查看当前配置（确认 backend 为 mock）
scg config-show
```

### 第 3 步：运行首次扫描

```bash
# 扫描当前目录（所有扫描器，禁用 AI）
scg scan . --no-ai
```

**预期输出：**

```
🔒 Monitus v0.1.0
目标: .
项目类型: python

📊 扫描结果: monitus
风险评分: XX/100

   安全问题摘要
┏━━━━━━━━━━┳━━━━━━┓
┃ 严重程度 ┃ 数量 ┃
┡━━━━━━━━━━╇━━━━━━┩
│ CRITICAL │ X    │
│ HIGH     │ X    │
│ MEDIUM   │ X    │
│ LOW      │ X    │
│ 总计     │ X    │
└──────────┴──────┘

Top 问题:
  ● ...
```

### 第 4 步：尝试更多命令

```bash
# 生成 JSON 报告
scg scan . --no-ai --format json --output report.json

# 生成 SBOM
scg sbom . --output sbom.json

# 启动 Web 看板（在浏览器打开 http://127.0.0.1:8080）
scg serve

# AI 分析单个文件
scg analyze src/scg/main.py --type malware
```

### 接下来

- 阅读 [命令详解](#命令详解) 了解每个命令的完整选项
- 查看 [报告格式](#报告格式) 了解 JSON/HTML/Markdown/SARIF 输出
- 参考 [CI/CD 集成](#cicd-集成) 将扫描接入流水线

---

## 配置

### 配置加载顺序

Monitus 按以下优先级加载配置（高到低）：

1. `--config` / `-c` 命令行参数指定的路径
2. 当前工作目录下的 `config.yaml`
3. `~/.scg/config.yaml`（用户级全局配置）
4. 内置默认值
5. 环境变量（`SCG_*` 前缀，可覆盖以上任意值）

### 初始化配置文件

```bash
# 在当前目录生成默认配置
scg config-init

# 在指定路径生成
scg config-init /path/to/my-config.yaml
```

### 查看当前生效配置

```bash
scg config-show
```

### 配置文件结构（config.yaml）

```yaml
# 模型配置
model:
  backend: mock              # 推理后端: cann | mindspore | mock
  model_path: /opt/models/qwen-supply-chain
  params:
    max_tokens: 2048
    temperature: 0.1
    top_p: 0.9
    top_k: 40

# 扫描配置
scan:
  scanners:                  # 默认启用的扫描器
    - dependency
    - license
    - sbom
    - malware
    - posture
  min_severity: low          # 最低报告级别
  ai_enabled: true           # 是否启用 AI

# 许可证合规策略
license:
  allowed_licenses:          # 允许列表 — 不产生告警
    - MIT
    - Apache-2.0
    - BSD-2-Clause
    - BSD-3-Clause
  warning_licenses:          # 警告列表 — 报告为 HIGH
    - GPL-2.0
    - GPL-3.0
    - AGPL-3.0
  blocked_licenses:          # 禁止列表 — 报告为 CRITICAL
    - WTFPL
    - Unlicense

# 报告
report:
  format: html               # 默认输出格式
  output_dir: ./scg-reports  # 报告输出目录
```

### 环境变量

```bash
export SCG_MODEL_BACKEND=mock
export SCG_MODEL_PATH=/opt/models/qwen-supply-chain
export SCG_NVD_API_KEY=your-api-key
export SCG_SERVER_PORT=8080
export SCG_LOG_LEVEL=INFO
```

完整环境变量列表见 `.env.example`。

---

## 命令详解

### scg scan — 安全扫描

这是最核心的命令，对项目执行全方位安全扫描。

#### 基本用法

```bash
# 扫描当前目录
scg scan

# 扫描指定项目
scg scan /path/to/project
```

#### 选项

| 选项 | 简写 | 默认值 | 说明 |
|------|------|--------|------|
| `target` | (参数) | `.` | 项目路径 |
| `--scanners` | | 全部 | 启用的扫描器，逗号分隔：`dependency,license,sbom,malware,posture` |
| `--output` | `-o` | 终端输出 | 报告输出文件路径 |
| `--format` | `-f` | `html` | 输出格式：`json`、`html`、`sarif`、`markdown` |
| `--severity` | `-s` | `low` | 最低严重级别：`critical`、`high`、`medium`、`low` |
| `--ai` / `--no-ai` | | `--ai` | 启用/禁用 AI 分析 |
| `--ci` | | 否 | CI 模式（机器可读输出，无进度条和彩色 UI） |

#### 示例

```bash
# 仅扫描依赖漏洞和许可证（不启动 AI）
scg scan --scanners dependency,license --no-ai

# 仅报告 CRITICAL 和 HIGH 级别问题
scg scan --severity high

# 生成 JSON 报告（CI 管道用）
scg scan --ci --format json --output scan-result.json

# 生成 SARIF 报告（导入 GitHub Code Scanning）
scg scan --format sarif --output results.sarif

# 生成 Markdown 报告
scg scan --format markdown --output security-report.md
```

#### 输出示例

```
🔒 Monitus v0.1.0
目标: .
项目类型: python

📊 扫描结果: my-project
风险评分: 72/100

   安全问题摘要
┏━━━━━━━━━━┳━━━━━━┓
┃ 严重程度 ┃ 数量 ┃
┡━━━━━━━━━━╇━━━━━━┩
│ CRITICAL │ 2    │
│ HIGH     │ 5    │
│ MEDIUM   │ 8    │
│ LOW      │ 12   │
│ 总计     │ 27   │
└──────────┴──────┘

Top 问题:
  ● CVE-2020-14343: pyyaml 存在任意代码执行漏洞 (CVSS 9.8)
  ● 可疑代码: eval() 配合动态输入
  ● 许可证冲突: GPL-3.0
```

#### 退出码

| 退出码 | 含义 |
|--------|------|
| 0 | 未发现 CRITICAL 或 HIGH 级别问题 |
| 1 | 发现 CRITICAL 级别问题 |

> 仅 HIGH 级别问题不会导致退出码为 1（警告但不阻断 CI）。

---

### scg sbom — SBOM 生成

生成 CycloneDX 或 SPDX 格式的软件物料清单。

#### 基本用法

```bash
# 生成 CycloneDX 格式 SBOM（输出到终端）
scg sbom .

# 保存到文件
scg sbom . --output sbom.json

# 生成 SPDX 格式
scg sbom . --format spdx --output sbom.spdx.json
```

#### 选项

| 选项 | 简写 | 默认值 | 说明 |
|------|------|--------|------|
| `target` | (参数) | `.` | 项目路径 |
| `--format` | `-f` | `cyclonedx` | SBOM 格式：`cyclonedx`（1.5）或 `spdx`（2.3） |
| `--output` | `-o` | 终端 | 输出文件路径 |
| `--analyze` | | 否 | 使用 AI 分析 SBOM 组件风险 |

#### 示例

```bash
# 生成 SBOM 并 AI 分析组件安全性
scg sbom . --analyze --output sbom-analyzed.json

# 在 CI 中生成 SBOM 作为构建产物
scg sbom . --format cyclonedx --output build/sbom.json
```

#### 输出示例

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {
      "type": "library",
      "name": "fastapi",
      "version": "0.115.0",
      "purl": "pkg:pypi/fastapi@0.115.0"
    }
  ]
}
```

---

### scg analyze — AI 深度分析

对单个文件或代码片段进行 AI 深度安全分析。

#### 基本用法

```bash
# 分析恶意代码
scg analyze suspicious.py --type malware

# 分析安全态势（适合分析认证、加密模块）
scg analyze src/auth.py --type posture

# 分析依赖安全性
scg analyze requirements.txt --type dependency
```

#### 选项

| 选项 | 简写 | 默认值 | 说明 |
|------|------|--------|------|
| `target` | (参数) | 必填 | 目标文件路径 |
| `--type` | `-t` | `malware` | 分析类型：`malware`、`posture`、`dependency` |

#### 分析类型说明

| 类型 | 用途 | 输出 |
|------|------|------|
| `malware` | 检测恶意代码 | `verdict`（malicious/suspicious/benign）、`confidence`、`indicators` |
| `posture` | 安全态势评估 | `overall_score`（0-100）、`overall_grade`（A-F）、`dimensions` |
| `dependency` | 依赖漏洞分析 | `findings[]`（含 CVE、CVSS、修复版本） |

#### 输出示例（malware 分析）

```
🤖 加载模型...
分析中...

分析结果:
{
  "verdict": "malicious",
  "confidence": 0.94,
  "indicators": [
    "eval() with dynamic input",
    "base64 decode followed by exec"
  ],
  "false_positive_risk": 0.03,
  "recommendation": "This code contains a backdoor pattern. Remove immediately."
}
```

---

### scg serve — Web 看板

启动 Web 服务，提供可视化看板和 REST API。

#### 基本用法

```bash
# 默认启动 http://127.0.0.1:8080
scg serve

# 自定义地址和端口
scg serve --host 0.0.0.0 --port 9090

# 开发模式（热重载）
scg serve --reload
```

#### 选项

| 选项 | 简写 | 默认值 | 说明 |
|------|------|--------|------|
| `--host` | `-h` | `127.0.0.1` | 绑定地址 |
| `--port` | `-p` | `8080` | 绑定端口 |
| `--reload` | | 否 | 开发模式自动重载 |

#### 启动后可访问

| 路径 | 说明 |
|------|------|
| `/` | 可视化看板（统计卡片 + API 文档入口） |
| `/docs` | Swagger API 交互文档 |
| `/redoc` | ReDoc API 文档 |
| `/healthz` | 健康检查 |
| `/readyz` | 就绪检查（含模型加载状态） |

---

### scg config — 配置管理

```bash
# 查看当前生效的全部配置
scg config-show

# 在当前目录生成默认配置文件
scg config-init

# 在指定路径生成
scg config-init /etc/scg/production.yaml
```

---

## 扫描器说明

Monitus 包含 5 个内置扫描器，可通过 `--scanners` 参数选择性启用。

### dependency — 依赖漏洞检测

| 属性 | 值 |
|------|------|
| 使用 AI | 是 |
| 数据源 | OSV、NVD（内置 CVE 数据库 + 在线查询） |

**检测内容：**
- 已知 CVE 漏洞及其 CVSS 评分
- 受影响版本范围与修复版本
- AI 辅助的深度漏洞分析

**输出示例：**

```
CRITICAL: CVE-2020-14343 — PyYAML FullLoader 任意代码执行 (CVSS 9.8)
  受影响: <5.4   修复: 5.4
```

### license — 许可证合规检查

| 属性 | 值 |
|------|------|
| 使用 AI | 是 |

**检测内容：**
- 依赖许可证是否在允许/警告/禁止列表中
- 强版权左派许可证（GPL、AGPL）风险
- 缺失许可证声明
- AI 辅助的许可证冲突分析

**三个合规级别：**

| 级别 | 配置字段 | 严重程度 | 说明 |
|------|---------|---------|------|
| 允许 | `allowed_licenses` | — | 不产生告警 |
| 警告 | `warning_licenses` | HIGH | 可能有合规风险，需法务审查 |
| 禁止 | `blocked_licenses` | CRITICAL | 明确违反企业策略 |

### sbom — SBOM 生成

| 属性 | 值 |
|------|------|
| 使用 AI | 是（可选） |
| 支持格式 | CycloneDX 1.5、SPDX 2.3 |

**检测内容：**
- 项目全部组件的物料清单
- 组件版本、PURL、许可证信息
- AI 增强：检测已弃用/未维护的包

### malware — 恶意代码检测

| 属性 | 值 |
|------|------|
| 使用 AI | 是 |
| 检测模式 | 10 种 |

**两阶段检测：**
1. **规则预筛** — 10 种正则模式快速匹配可疑代码
2. **AI 深度分析** — 对命中文件进行语义级分析

**10 种检测模式：**

| 模式 | 危险等级 | 检测内容 |
|------|---------|---------|
| `backdoor_eval` | HIGH | `eval()` 接受动态输入 |
| `backdoor_exec` | **CRITICAL** | `exec()` 接受动态输入（远程代码执行） |
| `shell_exec` | MEDIUM | Shell 命令执行 |
| `data_exfil` | **CRITICAL** | 凭证数据外泄 |
| `crypto_miner` | HIGH | 加密货币挖矿 |
| `reverse_shell` | **CRITICAL** | 反弹 Shell |
| `obfuscated_code` | HIGH | 混淆代码执行 |
| `temp_file_exfil` | HIGH | 临时文件 + 网络外传 |
| `hidden_import` | MEDIUM | 动态隐藏导入 |
| `priv_esc` | **CRITICAL** | 权限提升 |

### posture — 安全态势评估

| 属性 | 值 |
|------|------|
| 使用 AI | 是 |
| 评估维度 | 6 个 |

**6 个评估维度：**

| 维度 | 评估内容 |
|------|---------|
| 依赖健康度（dependency_health） | 依赖是否过时、是否有已知漏洞 |
| 维护者信任（maintainer_trust） | 包维护者信誉和来源可信度 |
| 更新频率（update_frequency） | 依赖更新活跃程度 |
| 代码质量（code_quality） | 代码中的安全反模式 |
| 安全实践（security_practices） | 是否使用安全开发实践 |
| 已知事件（known_incidents） | 历史安全事件关联性 |

**评分标准：**

| 评分 | 等级 | 含义 |
|------|------|------|
| 90-100 | A | 安全态势优秀 |
| 80-89 | B | 良好，少量改进空间 |
| 70-79 | C | 一般，存在若干安全隐患 |
| 60-69 | D | 较差，需要重点关注 |
| <60 | F | 危险，存在严重安全缺陷 |

---

## 报告格式

Monitus 支持 4 种报告输出格式：

### JSON

```bash
scg scan --format json --output report.json
```

- 结构化数据，适合程序化处理
- 包含完整发现列表和 SBOM 数据

### HTML（默认）

```bash
scg scan --format html --output report.html
```

- 深色主题独立页面
- 摘要卡片 + 颜色编码发现列表
- 可直接在浏览器中查看

### Markdown

```bash
scg scan --format markdown --output report.md
```

- 适合嵌入文档或 PR 评论
- 严重性表格 + 前 50 条发现

### SARIF

```bash
scg scan --format sarif --output results.sarif
```

- SARIF 2.1.0 规范
- 可导入 GitHub Code Scanning / GitLab SAST / Azure DevOps

---

## 推理引擎

Monitus 支持三种推理后端，通过 `model.backend` 配置切换。

| 引擎 | 配置值 | 需要硬件 | 说明 |
|------|--------|---------|------|
| CANN | `cann` | Ascend NPU | 华为昇腾 NPU，最高性能，通过 torch_npu 加载 Qwen 模型 |
| MindSpore | `mindspore` | Ascend NPU | 华为 MindSpore 框架，通过 mindnlp 加载模型 |
| Mock | `mock` | 无 | 返回模拟结果，用于开发测试和演示 |

### 切换引擎

```bash
# 方式 1: 配置文件
# 编辑 config.yaml:
#   model:
#     backend: cann

# 方式 2: 环境变量
export SCG_MODEL_BACKEND=cann

# 方式 3: 命令行覆盖
scg scan --config /path/to/cann-config.yaml
```

### 无 NPU 模式

当 `backend: mock` 或 NPU 不可用时，Monitus 自动降级为**纯规则模式**：
- 依赖漏洞检测：使用内置 CVE 数据库
- 恶意代码检测：仅使用 10 种正则模式
- 安全态势：仅使用规则检查（.env 暴露、缺失 CI/CD 等）
- 许可证、SBOM：不受影响（无需 AI）

---

## Web API 接口

### 扫描 API

#### 触发扫描

```bash
curl -X POST http://127.0.0.1:8080/api/v1/scan \
  -H "Content-Type: application/json" \
  -d '{
    "target": "/path/to/project",
    "scanners": ["dependency", "license", "malware", "posture", "sbom"]
  }'
```

#### 获取扫描结果

```bash
curl http://127.0.0.1:8080/api/v1/scans/{scan_id}
```

#### 获取发现列表

```bash
curl "http://127.0.0.1:8080/api/v1/scans/{scan_id}/findings?severity=critical&category=malware"
```

#### 导出报告

```bash
curl "http://127.0.0.1:8080/api/v1/reports/{scan_id}/export?format=html" -o report.html
```

### 分析 API

#### 代码片段分析

```bash
curl -X POST http://127.0.0.1:8080/api/v1/analyze/snippet \
  -H "Content-Type: application/json" \
  -d '{
    "code": "eval(request.args.get(\"cmd\"))",
    "language": "python",
    "task_type": "malware"
  }'
```

### 模型 API

| 方法 | 路径 | 说明 |
|------|------|------|
| `GET` | `/api/v1/model/status` | 模型加载状态（后端、设备、参数） |
| `POST` | `/api/v1/model/test` | 使用自定义提示词测试模型 |
| `POST` | `/api/v1/model/reload` | 重新加载模型 |

### 统计 API

```bash
# 获取仪表盘汇总
curl http://127.0.0.1:8080/api/v1/dashboard/summary

# 获取全局统计
curl http://127.0.0.1:8080/api/v1/stats
```

### 完整端点列表

| 方法 | 路径 | 说明 |
|------|------|------|
| `POST` | `/api/v1/scan` | 触发安全扫描 |
| `GET` | `/api/v1/scans` | 列出所有扫描（分页） |
| `GET` | `/api/v1/scans/{id}` | 获取扫描结果 |
| `GET` | `/api/v1/scans/{id}/progress` | 扫描进度 |
| `GET` | `/api/v1/scans/{id}/findings` | 获取发现（可过滤、分页） |
| `DELETE` | `/api/v1/scans/{id}` | 删除扫描记录 |
| `GET` | `/api/v1/reports/{scan_id}` | 获取报告摘要 |
| `GET` | `/api/v1/reports/{scan_id}/export` | 导出报告（format=json/html/sarif/markdown） |
| `GET` | `/api/v1/stats` | 全局统计 |
| `POST` | `/api/v1/analyze/snippet` | AI 代码片段分析 |
| `GET` | `/api/v1/model/status` | 模型状态 |
| `POST` | `/api/v1/model/test` | 模型测试 |
| `POST` | `/api/v1/model/reload` | 重新加载模型 |
| `GET` | `/api/v1/dashboard/summary` | 仪表盘统计 |
| `GET` | `/healthz` | 健康检查 |
| `GET` | `/readyz` | 就绪检查 |
| `GET` | `/docs` | Swagger API 文档 |
| `GET` | `/redoc` | ReDoc API 文档 |

---

## CI/CD 集成

### GitHub Actions

完整 workflow 模板见 `examples/github-actions.yml`，可直接复制到 `.github/workflows/` 目录使用。

```yaml
name: Supply Chain Security Scan

on: [push, pull_request]

jobs:
  scg-scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.10"
      - name: Install Monitus
        run: pip install -e ".[dev]"
      - name: Run Security Scan
        run: |
          scg scan . --ci --format sarif --severity medium --output results.sarif
      - name: Upload SARIF to GitHub
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
      - name: Check Critical Issues
        run: scg scan . --ci --format json --severity critical --output /dev/null
```

### GitLab CI

完整模板见 `examples/gitlab-ci.yml`。

```yaml
supply-chain-scan:
  image: python:3.10
  stage: test
  before_script:
    - pip install -e ".[dev]"
  script:
    - scg scan . --ci --format sarif --severity medium --output scg-results.sarif
    - scg scan . --ci --format json --severity critical --output /dev/null
  artifacts:
    paths:
      - scg-results.sarif
    reports:
      sast: scg-results.sarif
```

### Jenkins

完整 Pipeline 模板见 `examples/jenkins-pipeline`。

```groovy
pipeline {
    agent any
    stages {
        stage('Security Scan') {
            steps {
                sh 'pip install -e ".[dev]"'
                sh 'scg scan . --ci --format json --severity medium --output scg-report.json'
            }
        }
        stage('Quality Gate') {
            steps {
                sh 'scg scan . --ci --format json --severity critical --output /dev/null'
            }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: 'scg-report.json'
        }
    }
}
```

### Pre-Commit Hook

将安全扫描前置到代码提交环节，示例见 `examples/pre-commit-hook.sh`。

```bash
# 安装为 Git hook
cp examples/pre-commit-hook.sh .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

Hook 会阻止包含 CRITICAL 级别问题的提交，同时警告 HIGH 级别问题。

### 通用 Python 脚本集成

如果不使用特定 CI 平台，可直接在构建脚本中调用：

```bash
#!/bin/bash
# 安装
pip install -e /path/to/monitus

# 扫描 — 发现 CRITICAL 返回 1
scg scan . --ci --format json --output scg-report.json
EXIT_CODE=$?

if [ $EXIT_CODE -eq 1 ]; then
    echo "❌ 发现 CRITICAL 安全问题，构建中止"
    exit 1
elif [ $EXIT_CODE -eq 0 ]; then
    echo "✅ 安全检查通过"
fi
```

---

## Docker 部署

### 使用 Docker 运行 CLI 扫描

```bash
# 构建镜像
docker build -t monitus .

# 扫描宿主机项目
docker run -v $(pwd):/project monitus scg scan /project --no-ai
```

### 使用 Docker Compose 部署 Web 看板

完整配置文件见 `examples/docker-compose.yml`。

```bash
# 启动服务
docker-compose -f examples/docker-compose.yml up -d

# 检查状态
curl http://localhost:8080/healthz

# 打开浏览器
open http://localhost:8080
```

### Docker 部署注意事项

- 挂载项目目录时使用 `:ro` 只读模式可避免误修改
- Web 看板默认使用 mock 引擎，如需 NPU 推理需要挂载 NPU 设备
- 生产环境请设置 `SCG_SERVER_JWT_SECRET` 并启用 `auth_required`

---

## 常见场景

### 场景 1：日常开发安全检查

```bash
# 快速扫描，仅看高风险问题
scg scan . --severity high
```

### 场景 2：引入新依赖前评估

```bash
# 安装新依赖后，扫描依赖漏洞和许可证
scg scan . --scanners dependency,license
```

### 场景 3：开源项目引入前的安全审计

```bash
# 全面扫描 + AI 深度分析 + 保存完整报告
scg scan /path/to/open-source-project \
  --scanners dependency,license,malware,posture,sbom \
  --format html \
  --output audit-report.html
```

### 场景 4：CI/CD 自动化门禁

```bash
scg scan . --ci --format sarif --output results.sarif
```

### 场景 5：生成 SBOM 用于合规审计

```bash
scg sbom . --format cyclonedx --output sbom-$(date +%Y%m%d).json
```

### 场景 6：AI 分析可疑文件

```bash
# 同事提交了一个可疑脚本
scg analyze third_party/install.sh --type malware
```

### 场景 7：安全态势持续监控

```bash
# 每周运行，评估项目整体安全态势
scg serve &  # 启动 Web 看板
scg scan . --format json | jq '.risk_score'
```

### 场景 8：许可证合规审查

```bash
# 只运行许可证检查，输出 Markdown 给法务
scg scan . --scanners license --format markdown --output license-review.md
```

### 场景 9：多项目批量扫描

```bash
#!/bin/bash
for project in /repos/*/; do
  echo "=== Scanning $project ==="
  scg scan "$project" --ci --format json --output "reports/$(basename $project).json"
done
```

### 场景 10：Web API 远程扫描

```bash
# 通过 API 触发远程扫描
curl -X POST http://scg-server:8080/api/v1/scan \
  -H "Content-Type: application/json" \
  -d '{"target": "/var/repos/app", "scanners": ["dependency", "malware"]}'
```

---

## 故障排查

### 模型加载失败

```
⚠ 模型加载失败: ... 使用规则模式继续。
```

**原因：** NPU 驱动未正确初始化，或模型文件不存在。

**解决：**
```bash
# 1. 检查 NPU 设备权限
ls -la /dev/davinci0
npu-smi info

# 2. 检查模型路径
ls /opt/models/qwen-supply-chain/

# 3. 使用 mock 引擎（开发测试）
export SCG_MODEL_BACKEND=mock
```

### NPU 设备权限拒绝

```bash
sudo chgrp HwHiAiUser /dev/davinci0 /dev/davinci_manager /dev/devmm_svm
sudo chmod 0660 /dev/davinci0 /dev/davinci_manager /dev/devmm_svm
```

### 配置文件未找到

```
Error: 配置文件不存在
```

**解决：**
```bash
# 生成默认配置
scg config-init

# 或显式指定
scg scan --config /path/to/config.yaml
```

### 内存不足（NPU 显存耗尽）

```bash
# 查看 NPU 使用情况
npu-smi info

# 减少并发推理
# 编辑 config.yaml:
#   model:
#     batch:
#       max_batch_size: 2
#       max_concurrent_requests: 1
```

### 推理速度慢

首次推理会触发 NPU 算子编译（1-2 分钟），后续推理使用缓存，速度显著提升。如持续缓慢：

```bash
# 1. 减少 max_tokens
# config.yaml: model.params.max_tokens: 512

# 2. 关闭 AI（仅规则模式）
scg scan --no-ai
```

### ImportError: attempted relative import

如果出现导入错误，确保通过 `pip install -e .` 正确安装了项目。

### pip install 失败

**错误：** `ERROR: No matching distribution found` 或编译失败。

**解决：**
```bash
# 1. 确认 Python 版本 ≥ 3.10
python3 --version

# 2. 在虚拟环境中安装
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip setuptools wheel
pip install -e .

# 3. 如果 NPU 依赖安装失败，只安装基础版本
pip install -e .            # 不包含 NPU 依赖
```

### 扫描跳过所有文件

**错误：** 扫描正常完成但没有任何发现，日志显示 `files: 0`。

**解决：**
```bash
# 检查目标路径是否存在
ls /path/to/project

# 确认路径不是空的或全部被 exclude_patterns 排除
# 编辑 config.yaml 检查 scan.exclude_patterns
```

### 报告文件无法打开

**错误：** 生成 HTML 报告后浏览器白屏。

**解决：**
- 确认使用 `--output` 指定了正确的文件路径
- HTML 报告为独立页面，可直接用浏览器打开
- SARIF 报告需要用支持 SARIF 的工具查看（GitHub Code Scanning、VS Code SARIF Viewer 等）

### 文件编码问题

**错误：** 扫描含有非 UTF-8 编码文件的项目时出现 `UnicodeDecodeError`。

**解决：**
```bash
# 当前版本只支持 UTF-8 编码的文件。
# 可以将非 UTF-8 文件添加到 exclude_patterns 排除：
#   scan:
#     exclude_patterns:
#       - "**/legacy-encoding/**"
```

### 权限问题

**错误：** `PermissionError` 或 `Permission denied`。

**解决：**
```bash
# 检查文件和目录读取权限
ls -la /path/to/project

# 检查报告输出目录写入权限
ls -la ./scg-reports/
```

---

## Docker 部署

### 使用 Docker 运行 CLI 扫描

```bash
# 构建镜像
docker build -t monitus .

# 扫描宿主机项目
docker run -v $(pwd):/project monitus scg scan /project --no-ai

# 生成报告到宿主机
docker run -v $(pwd):/project -v $(pwd)/reports:/reports \
    monitus scg scan /project --format html --output /reports/report.html
```

### 使用 Docker Compose 部署 Web 看板

完整配置文件见 `examples/docker-compose.yml`。

```bash
# 启动服务
docker-compose -f examples/docker-compose.yml up -d

# 检查状态
curl http://localhost:8080/healthz

# 打开浏览器
open http://localhost:8080
```

### Docker 部署注意事项

- 挂载项目目录时使用 `:ro` 只读模式可避免误修改
- Web 看板默认使用 mock 引擎，如需 NPU 推理需要挂载 NPU 设备（`/dev/davinci0`）
- 生产环境请通过环境变量 `SCG_SERVER_JWT_SECRET` 设置密钥
- 使用 volume 持久化 `scg.db` 可保留扫描历史

---

## 常见问题 (FAQ)

### 通用

**Q: 没有华为 NPU 能用吗？**

可以。设置 `backend: mock` 即可使用规则模式运行所有功能。恶意代码检测（10 种正则模式）、依赖漏洞检测（内置 CVE 库）、许可证、SBOM 均不依赖 NPU。

**Q: scg 会将代码上传到云端吗？**

不会。所有扫描和分析都在本地进行。NPU 推理在本地硬件上运行。依赖漏洞查询（OSV/NVD）会发起网络请求，但不会上传源代码。

**Q: 扫描一次需要多长时间？**

取决于项目大小。使用 mock 引擎（规则模式）扫描 50 个文件约 0.1 秒。使用 AI 分析时每个文件需要数秒。可通过 `--no-ai` 加速。

**Q: 支持哪些 Python 版本？**

Python 3.10、3.11、3.12。推荐使用 3.10+。

### 配置

**Q: 如何为不同项目使用不同配置？**

```bash
# 方式 1：每个项目目录放一个 config.yaml
cd project-a && scg config-init  # 生成项目专属配置
scg scan .                        # 自动使用当前目录的 config.yaml

# 方式 2：显式指定配置文件
scg scan . --config /path/to/special-config.yaml
```

**Q: 如何只扫描某个子目录？**

直接指定目标路径即可：

```bash
scg scan src/api/
scg scan /path/to/specific-folder
```

**Q: 如何关闭特定检测模式？**

编辑 `config.yaml` 中的 `scan.scanners` 列表，删除不需要的扫描器。或使用 `--scanners` 参数只启用需要的。

### 报告

**Q: 报告文件默认保存在哪里？**

终端输出为默认行为。使用 `--output` 指定文件路径。HTML 报告默认格式。默认输出目录为 `./scg-reports/`（可在 config.yaml 中配置）。

**Q: SARIF 报告怎么查看？**

SARIF 文件可以：
- 上传到 GitHub Code Scanning（自动在 PR 中显示）
- 在 VS Code 中安装 "SARIF Viewer" 扩展后打开
- 上传到 GitLab SAST
- 上传到 Azure DevOps Code Scanning

### CI/CD

**Q: 如何让 scg 扫描不阻断 CI 流水线？**

```bash
# 只报告 CRITICAL 级别（退出码 1 才会阻断）
# HIGH 及以下不会阻断（退出码 0）
scg scan . --ci --severity critical --format json --output report.json
```

**Q: 如何只扫描变更的文件？**

当前版本不支持增量扫描。建议在 CI 中对整个仓库运行扫描，利用缓存加速。

### 离线环境

**Q: 如何在完全离线的环境中使用？**

```yaml
# config.yaml
model:
  backend: mock        # 使用 mock 引擎
dependency:
  offline: true        # 不查询在线漏洞数据库
scan:
  ai_enabled: false    # 关闭 AI 分析
```

离线模式下只能使用内置规则和本地数据库，覆盖范围有限。

### 开发

**Q: 如何添加自定义扫描器？**

1. 继承 `src/scg/scanners/base.py` 中的 `BaseScanner`
2. 实现 `name`、`category`、`uses_ai` 属性和 `scan(ctx)` 方法
3. 在 `src/scg/scanners/registry.py` 中注册

**Q: 如何在 VS Code 中集成？**

创建 `.vscode/tasks.json`：

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "SCG Security Scan",
      "type": "shell",
      "command": "scg scan . --no-ai --severity high",
      "problemMatcher": [],
      "presentation": { "reveal": "always" }
    }
  ]
}
```
