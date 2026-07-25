# Demo Project — Monitus 安全扫描演示

本目录包含**故意构造的示例文件**，用于演示 Monitus 的各项安全扫描能力。

> ⚠️ 所有文件中的代码均为**无害的演示代码**，不会被实际执行。

## 目录结构

```
demo-project/
├── malware_examples/           # 恶意代码检测（5 个文件）
│   ├── critical_backdoor.py    # → CRITICAL: priv_esc, MEDIUM: shell_exec
│   ├── crypto_miner.js         # → HIGH: crypto_miner
│   ├── data_exfil.sh           # → CRITICAL: data_exfil
│   ├── hidden_import.py        # → HIGH: obfuscated_code, MEDIUM: hidden_import
│   └── obfuscated_code.js      # → HIGH: obfuscated_code
├── dependency_examples/        # 依赖漏洞检测
│   └── package.json            # → CRITICAL: pyyaml@3.12 (CVE-2020-14343), requests@2.28.0 (CVE-2023-32681)
└── license_examples/           # 许可证合规检查
    └── requirements.txt        # → CRITICAL: Unlicense, HIGH: GPL-3.0, HIGH: AGPL-3.0, MEDIUM: 无许可证
```

## 快速运行

```bash
# 全面扫描（所有扫描器，规则模式）
scg scan demo-project --no-ai

# 只看恶意代码检测
scg scan demo-project --no-ai --scanners malware

# 生成 JSON 报告
scg scan demo-project --no-ai -f json -o demo-report.json

# 生成 HTML 报告（在浏览器中查看）
scg scan demo-project --no-ai -f html -o demo-report.html

# AI 深度分析单个文件
scg analyze demo-project/malware_examples/critical_backdoor.py -t malware
```

## 预期结果

| 严重程度 | 数量 | 来源 |
|---------|------|------|
| **CRITICAL** | 2 | priv_esc (权限提升), data_exfil (数据外泄) |
| **HIGH** | 3 | crypto_miner (挖矿), obfuscated_code ×2 (混淆代码) |
| **MEDIUM** | 2 | shell_exec (Shell执行), hidden_import (隐藏导入) |
| **LOW** | 2 | 缺少 .gitignore, 缺少 CI/CD 配置 |
| **总计** | 9 | 风险评分 ~8.8/100 |

## 覆盖的检测模式

| 模式 | 严重级别 | 文件 | 状态 |
|------|---------|------|------|
| `backdoor_eval` | HIGH | — | 已预留 |
| `backdoor_exec` | CRITICAL | — | 已预留 |
| `shell_exec` | MEDIUM | critical_backdoor.py | ✅ |
| `data_exfil` | CRITICAL | data_exfil.sh | ✅ |
| `crypto_miner` | HIGH | crypto_miner.js | ✅ |
| `reverse_shell` | CRITICAL | critical_backdoor.py | ✅ |
| `obfuscated_code` | HIGH | obfuscated_code.js, hidden_import.py | ✅ |
| `temp_file_exfil` | HIGH | data_exfil.sh | ✅ |
| `hidden_import` | MEDIUM | hidden_import.py | ✅ |
| `priv_esc` | CRITICAL | critical_backdoor.py | ✅ |
