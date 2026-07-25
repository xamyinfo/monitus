# Monitus (scg)

**AI 驱动的软件供应链安全检测工具**

基于华为 Ascend NPU（CANN / MindSpore）运行微调后的千问（Qwen）大模型，提供全方位的软件供应链安全检测能力。

> 🚀 **新用户？** 直接跳到 [快速开始](#快速开始) 部分，5 分钟即可完成首次扫描。无需 NPU 硬件！
>
> 📖 **完整文档：** [docs/usage-guide.md](docs/usage-guide.md) | [示例 (examples)](examples/) | [FAQ](docs/usage-guide.md#常见问题-faq)

## 功能特性

| 功能 | 说明 |
|------|------|
| 🔍 依赖漏洞检测 | 扫描项目依赖，识别已知 CVE 漏洞（OSV / NVD） |
| 📜 许可证合规 | 检测依赖许可证是否违反企业策略（允许/警告/禁止三级） |
| 📦 SBOM 生成 | 生成 CycloneDX / SPDX 格式的软件物料清单 |
| 🛡️ AI 恶意代码检测 | 检测后门、挖矿木马、数据窃取、混淆代码、反弹Shell、提权 |
| 📊 安全态势评估 | AI 多维度综合安全评分（A-F 评级），含依赖健康度/维护者信任/更新频率/代码质量/安全实践/已知事件 |
| 🖥️ CLI + Web 看板 | 终端命令行 + 浏览器可视化双入口，内置仪表盘 |
| 🤖 AI 深度分析 | 利用微调模型进行语义级代码安全分析，支持规则+AI 双引擎 |
| 🌐 多语言支持 | Python / JavaScript / TypeScript / Java / Go / Rust 包管理文件解析 |

---

## 系统架构

```
┌──────────────────────────────────────────────────────────┐
│                    入口层 (main.py)                        │
│   CLI (Typer)           Web API (FastAPI)                 │
│   scg scan/sbom/analyze   /api/v1/scan|reports|models     │
├──────────────────────────────────────────────────────────┤
│                    编排层 (orchestrator)                    │
│   调度扫描器、汇总结果、计算风险评分                          │
├──────────────────────────────────────────────────────────┤
│  解析器 (parsers/)          扫描器 (scanners/)               │
│  python / javascript        dependency / license            │
│  java / go / rust           sbom / malware / posture        │
├──────────────────────────────────────────────────────────┤
│                    推理层 (inference/)                      │
│   CANN (Ascend NPU)    MindSpore    Mock (开发测试)          │
├──────────────────────────────────────────────────────────┤
│                    报告层 (reporters/)                       │
│   JSON    HTML    Markdown    SARIF                         │
└──────────────────────────────────────────────────────────┘
```

---

## 快速开始

### 环境要求

| 组件 | 版本 |
|------|------|
| Python | ≥ 3.10 |
| 华为 Ascend NPU | CANN 8.0+（可选，离线可用规则模式） |
| PyTorch + torch_npu | 2.5+（NPU 推理时需要） |

### 安装

```bash
cd monitus

# 基础安装（开发测试用 mock 引擎）
pip install -e .

# 开发依赖（含 pytest / ruff / mypy）
pip install -e ".[dev]"

# 完整安装（含 NPU 推理）
pip install -e ".[all]"
```

### 初始化配置

```bash
# 生成默认配置文件
scg config-init

# 查看当前配置
scg config-show
```

配置文件位置（优先级从高到低）：
1. `--config` CLI 参数指定的路径
2. 当前目录的 `config.yaml`
3. `~/.scg/config.yaml`
4. 内置默认值

### 环境变量

```bash
cp .env.example .env
# 按需编辑 .env，支持:
#   SCG_MODEL_BACKEND=cann|mindspore|mock
#   SCG_MODEL_PATH=/opt/models/qwen-supply-chain
#   SCG_NVD_API_KEY=xxx
#   SCG_SERVER_PORT=8080
#   SCG_LOG_LEVEL=INFO
```

### 验证安装

```bash
# 确认安装成功
scg --version    # 应输出版本号

# 快速冒烟测试（无需 NPU）
scg scan . --no-ai --ci
```

如果看到扫描结果表格，说明安装正确——可以开始使用了。

---

## 使用指南

### 安全扫描（核心命令）

```bash
# 扫描当前目录（所有扫描器）
scg scan

# 扫描指定项目
scg scan /path/to/project

# 只运行特定扫描器
scg scan --scanners dependency,license,malware

# 指定严重程度阈值
scg scan --severity high

# 生成 JSON 报告并输出到文件
scg scan --format json --output report.json

# 生成 SARIF 报告（GitHub Code Scanning 兼容）
scg scan --format sarif --output results.sarif

# CI 模式（机器可读输出）
scg scan --ci --format json

# 禁用 AI，仅使用规则匹配
scg scan --no-ai
```

**输出示例（终端）：**

```
🔒 Monitus v0.1.0
目标: /path/to/project
项目类型: python, javascript

📊 扫描结果: my-project
风险评分: 72/100

问题摘要
┌──────────┬────┐
│ 严重程度 │ 数量│
├──────────┼────┤
│ CRITICAL │  2 │
│ HIGH     │  5 │
│ MEDIUM   │  8 │
│ LOW      │ 12 │
├──────────┼────┤
│ 总计     │ 27 │
└──────────┴────┘

Top 问题:
  ● eval() with dynamic input — potential code injection
  ● requests 存在 CVE-2023-32681
  ● PyYAML 存在 CVE-2020-14343 (CVSS 9.8)
  ● Suspicious base64 decode + network call
  ● Dependency on GPL-3.0 license
```

### 可选扫描器说明

| 扫描器 | 命令参数 | 说明 | 依赖 AI |
|--------|---------|------|---------|
| `dependency` | `--scanners dependency` | 依赖漏洞检测（OSV/NVD 离线库 + 版本对比） | 是 |
| `license` | `--scanners license` | 许可证合规检查（允许/警告/禁止三级策略） | 否 |
| `sbom` | 自动运行 | 软件物料清单生成（CycloneDX 1.5 / SPDX 2.3） | 否 |
| `malware` | `--scanners malware` | 恶意代码检测（10+ 规则模式 + AI 深度分析） | 是 |
| `posture` | `--scanners posture` | 安全态势评估（6 维度，A-F 评级） | 是 |

### 生成 SBOM

```bash
# 生成 CycloneDX 格式 SBOM
scg sbom /path/to/project

# 生成 SPDX 格式并保存
scg sbom --format spdx --output sbom.json

# AI 分析 SBOM 中的组件风险
scg sbom /path/to/project --analyze
```

### AI 深度分析

```bash
# 恶意代码分析
scg analyze suspicious.py --type malware

# 安全态势评估
scg analyze src/auth.py --type posture

# 依赖安全分析
scg analyze package.json --type dependency
```

### 启动 Web 看板

```bash
# 默认 http://127.0.0.1:8080
scg serve

# 自定义端口 + 热重载
scg serve --host 0.0.0.0 --port 9090 --reload
```

Web 看板提供：
- 📊 扫描统计概览（可随实际扫描动态刷新）
- 📖 Swagger API 文档（`/docs`）
- 📋 ReDoc 文档（`/redoc`）
- 🔌 REST API 完整接口

### API 接口

| 方法 | 路径 | 说明 |
|------|------|------|
| `POST` | `/api/v1/scan` | 触发安全扫描 |
| `GET` | `/api/v1/scans/{scan_id}` | 获取扫描结果 |
| `GET` | `/api/v1/reports/{scan_id}/export?format=html` | 导出报告 |
| `POST` | `/api/v1/analyze/snippet` | AI 代码片段分析 |
| `GET` | `/api/v1/model/status` | 模型加载状态 |
| `GET` | `/healthz` | 健康检查 |
| `GET` | `/readyz` | 就绪检查（含模型状态） |

**扫描请求示例：**

```bash
curl -X POST http://127.0.0.1:8080/api/v1/scan \
  -H "Content-Type: application/json" \
  -d '{
    "target": "/path/to/project",
    "scanners": ["dependency", "license", "malware", "posture", "sbom"]
  }'
```

**AI 代码分析示例：**

```bash
curl -X POST http://127.0.0.1:8080/api/v1/analyze/snippet \
  -H "Content-Type: application/json" \
  -d '{
    "code": "eval(request.args.get(\"cmd\"))",
    "language": "python",
    "task_type": "malware"
  }'
```

---

## 多语言包管理文件支持

| 语言 | 生态系统 | 解析文件 |
|------|---------|---------|
| Python | pypi | `requirements.txt`, `Pipfile`, `Pipfile.lock`, `pyproject.toml`, `setup.py` |
| JavaScript | npm | `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` |
| TypeScript | npm | 同上 |
| Java | maven | `pom.xml`, `build.gradle`, `build.gradle.kts` |
| Go | go | `go.mod`, `go.sum` |
| Rust | cargo | `Cargo.toml`, `Cargo.lock` |

---

## 报告格式

| 格式 | 适用场景 | 命令行参数 |
|------|---------|-----------|
| JSON | 程序化处理、CI 管道 | `--format json` |
| HTML | 人工审阅、浏览器查看 | `--format html`（默认） |
| Markdown | 文档嵌入、PR 评论 | `--format markdown` |
| SARIF | GitHub Code Scanning / GitLab SAST | `--format sarif` |

---

## 推理引擎

| 引擎 | 配置值 | 说明 |
|------|--------|------|
| CANN | `cann` | 华为 Ascend NPU（CANN 工具包），加载 Qwen 微调模型 |
| MindSpore | `mindspore` | 华为 MindSpore 框架，加载 MindNLP 模型 |
| Mock | `mock` | 开发测试用，返回模拟结果，无需 NPU 硬件 |

切换引擎：
```bash
# 方式 1: 配置文件 (config.yaml)
# model:
#   backend: cann

# 方式 2: 环境变量
export SCG_MODEL_BACKEND=cann
```

---

## 许可证策略配置

```yaml
license:
  allowed_licenses:    # 允许的许可证
    - MIT
    - Apache-2.0
    - BSD-2-Clause
    - BSD-3-Clause
    - ISC
    - MPL-2.0
  warning_licenses:    # 需要警告的许可证
    - GPL-2.0
    - GPL-3.0
    - AGPL-3.0
  blocked_licenses:    # 禁止的许可证
    - WTFPL
    - Unlicense
```

---

## 恶意代码检测规则

内置 10+ 种检测模式，覆盖常见供应链攻击手法：

| 模式 | 危险等级 | 检测内容 |
|------|---------|---------|
| `backdoor_eval` | HIGH | `eval()` 接受动态输入 |
| `backdoor_exec` | CRITICAL | `exec()` 接受动态输入（RCE） |
| `shell_exec` | MEDIUM | Shell 命令执行 |
| `data_exfil` | CRITICAL | 凭证外泄（密码/Token/密钥发送到外部） |
| `crypto_miner` | HIGH | 加密货币挖矿引用 |
| `reverse_shell` | CRITICAL | 反弹 Shell 模式 |
| `obfuscated_code` | HIGH | 混淆代码执行 |
| `temp_file_exfil` | HIGH | 临时文件 + 网络上传 |
| `hidden_import` | MEDIUM | 动态隐藏导入 |
| `priv_esc` | CRITICAL | 权限提升尝试 |

---

## 安全态势评估维度

| 维度 | 说明 |
|------|------|
| 依赖健康度 | 依赖是否过时、是否有已知漏洞 |
| 维护者信任 | 包的维护者信誉、来源可信度评估 |
| 更新频率 | 依赖的更新活跃程度 |
| 代码质量 | 潜在的代码坏味道与安全反模式 |
| 安全实践 | 是否使用了安全开发实践（如参数化查询、CSP） |
| 已知事件 | 该包或类似包历史安全事件相关性 |

每个维度独立评分，最终加权得到 A-F 综合评级。

---

## CI/CD 集成

完整的 CI/CD 工作流模板见 [examples/](examples/) 目录。

### GitHub Actions

完整模板：[examples/github-actions.yml](examples/github-actions.yml)

```yaml
- name: Monitus Scan
  run: |
    pip install -e ".[dev]"
    scg scan . --ci --format sarif --severity medium --output results.sarif

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

### GitLab CI

完整模板：[examples/gitlab-ci.yml](examples/gitlab-ci.yml)

```yaml
supply-chain-scan:
  image: python:3.10
  stage: test
  script:
    - pip install -e ".[dev]"
    - scg scan --ci --format json --severity high --output scg-report.json
  artifacts:
    reports:
      sast: scg-report.json
```

### Jenkins

完整模板：[examples/jenkins-pipeline](examples/jenkins-pipeline)

### Pre-Commit Hook

示例：[examples/pre-commit-hook.sh](examples/pre-commit-hook.sh)

### 通用 CI（退出码）

```bash
# 发现 CRITICAL 问题 → 退出码 1（失败）
# 仅有 HIGH 及以下 → 退出码 0（警告但不阻断）
scg scan --ci --format json --output report.json
```

---

## 项目结构

```
monitus/
├── src/scg/
│   ├── __init__.py            # 版本号
│   ├── main.py                # CLI 入口 (Typer)
│   ├── api/                   # Web API
│   │   ├── app.py             # FastAPI 应用工厂 + 看板 HTML
│   │   ├── routes/            # 路由 (scan, reports, models)
│   │   └── schemas.py         # Pydantic 模型
│   ├── parsers/               # 多语言包解析器
│   │   ├── base.py            # 解析器基类
│   │   ├── python.py          # Python (pip/setuptools/poetry)
│   │   ├── javascript.py      # JavaScript/TypeScript (npm/yarn/pnpm)
│   │   ├── java.py            # Java (Maven/Gradle)
│   │   └── go_rust.py         # Go (go.mod) / Rust (Cargo)
│   ├── scanners/              # 安全扫描器
│   │   ├── base.py            # 扫描器基类 + ScanContext
│   │   ├── registry.py        # 扫描器注册与发现
│   │   ├── dependency.py      # 依赖漏洞检测
│   │   ├── license.py         # 许可证合规检查
│   │   ├── sbom.py            # SBOM 生成与导出
│   │   ├── malware.py         # AI 恶意代码检测（10+ 规则）
│   │   └── posture.py         # AI 安全态势评估（6 维度）
│   ├── reporters/             # 报告生成
│   │   ├── base.py            # 报告器基类
│   │   ├── json_reporter.py
│   │   ├── html_reporter.py
│   │   ├── markdown_reporter.py
│   │   └── sarif_reporter.py
│   ├── inference/             # NPU 推理层
│   │   ├── engine.py          # 推理引擎抽象
│   │   ├── factory.py         # 引擎工厂（自动检测可用后端）
│   │   ├── cann.py            # CANN (Ascend NPU) 引擎
│   │   ├── mindspore.py       # MindSpore 引擎
│   │   └── mock.py            # Mock 引擎（开发测试）
│   ├── core/                  # 核心模块
│   │   ├── config.py          # 配置管理
│   │   ├── models.py          # 数据模型
│   │   ├── enums.py           # 枚举定义
│   │   └── orchestrator.py    # 扫描编排器
│   └── utils/                 # 工具函数
│       ├── fs.py              # 文件系统操作
│       └── logger.py          # 日志工具
├── config.yaml                # 默认配置
├── .env.example               # 环境变量模板
├── docs/
│   └── usage-guide.md         # 完整使用指南（含 FAQ）
├── examples/                  # 示例脚本与 CI 模板
│   ├── batch-scan.sh          # 批量扫描脚本
│   ├── api-client.py          # Python API 客户端
│   ├── pre-commit-hook.sh     # Git pre-commit 钩子
│   ├── github-actions.yml     # GitHub Actions 模板
│   ├── gitlab-ci.yml          # GitLab CI 模板
│   ├── jenkins-pipeline       # Jenkins Pipeline
│   └── docker-compose.yml     # Docker Compose 部署
├── pyproject.toml             # Python 项目元数据
└── README.md
```

---

## 开发

```bash
# 安装开发依赖
pip install -e ".[dev]"

# 运行测试
pytest

# 代码格式化与检查
ruff check .
ruff format .
mypy src/

# 使用 mock 引擎开发调试
export SCG_MODEL_BACKEND=mock
scg scan /path/to/test-project
```

---

## 文档索引

| 文档 | 说明 |
|------|------|
| [docs/usage-guide.md](docs/usage-guide.md) | 完整使用指南 — 命令详解、扫描器说明、API 文档、CI/CD 集成、FAQ |
| [examples/](examples/) | 可运行的示例脚本、CI 模板、Docker 配置 |
| `scg --help` | CLI 内置帮助 |
| `http://127.0.0.1:8080/docs` | Swagger API 交互文档（需先启动 `scg serve`） |

## License

MIT
