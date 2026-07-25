# Monitus (scg)

Monitus is an AI-assisted software supply chain security scanner for Python, JavaScript, Java, Go, and Rust projects. It combines traditional security rules with large-model analysis to detect dependency risks, license issues, malware patterns, and broader security posture problems.

## What it does

- Scans dependencies for known vulnerabilities
- Checks license compliance against policy
- Generates SBOMs in CycloneDX or SPDX format
- Detects suspicious code and malware behaviors
- Produces risk scores and security reports for CLI or web use

## Quick start

```bash
pip install -e .
scg scan . --no-ai --ci
```

## Main innovation

The key innovation is a hybrid security engine that merges rule-based scanning with AI reasoning. Instead of only matching static patterns, the system can analyze repository context and source code semantics, using an optional Huawei Ascend NPU backend with a fine-tuned Qwen model for deeper supply-chain threat detection.
