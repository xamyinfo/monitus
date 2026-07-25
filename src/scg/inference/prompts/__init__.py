"""Prompt template system for the fine-tuned model.

Templates are defined per detection task and rendered with Jinja2.
The fine-tuned model expects Qwen chat format with structured JSON output.
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional


class PromptTemplate:
    """A prompt template for a specific detection task."""

    def __init__(
        self,
        task_type: str,
        system_prompt: str,
        user_template: str,
        output_schema: dict[str, Any] | None = None,
        hallucination_guard: str = "",
    ):
        self.task_type = task_type
        self.system_prompt = system_prompt
        self.user_template = user_template
        self.output_schema = output_schema or {}
        self.hallucination_guard = hallucination_guard

    def render(self, **kwargs: Any) -> tuple[str, str]:
        """Render the prompt into (system_prompt, user_prompt).

        Uses simple Python string formatting with {variables}.
        """
        system = self.system_prompt
        user = self.user_template

        try:
            user = user.format(**kwargs, _schema=json.dumps(self.output_schema, indent=2, ensure_ascii=False))
        except KeyError as e:
            # Missing variable — proceed, the model may still handle it
            user = user + f"\n\n[Note: missing context variable: {e}]"

        # Append hallucination guard
        if self.hallucination_guard:
            user = user + "\n\n---\n" + self.hallucination_guard

        return system, user

    def to_messages(self, **kwargs: Any) -> list[dict[str, str]]:
        """Render as chat messages for Qwen model consumption."""
        system, user = self.render(**kwargs)
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": user})
        return messages


# ---------------------------------------------------------------------------
# Prompt Templates for each detection task
# ---------------------------------------------------------------------------

# --- Base system prompt shared across tasks ---
_BASE_SYSTEM = """You are Monitus, an expert software supply chain security analyst powered by a specialized Qwen model fine-tuned for software supply chain security.

Your capabilities:
- Analyze source code and dependencies for security vulnerabilities
- Detect malicious code patterns, backdoors, and supply chain attacks
- Assess software security posture across multiple dimensions
- Generate and analyze Software Bills of Materials (SBOMs)
- Evaluate license compliance and legal risks

Core principles:
- Be precise and evidence-based. Cite specific code, CVE IDs, and patterns.
- Distinguish between confirmed issues and potential risks.
- Provide actionable remediation steps.
- Never fabricate CVE IDs. If unsure, say so explicitly.
- Output MUST be valid JSON matching the requested schema.
- Wrap JSON output in ```json ... ``` code fence."""


# --- Dependency Vulnerability Detection ---
DEPENDENCY_SYSTEM = _BASE_SYSTEM + """

You are now in dependency vulnerability analysis mode. Your job is to identify known vulnerabilities in software dependencies based on the provided package information and advisory data.

For each dependency:
1. Check if there are known CVEs affecting this version
2. Evaluate the severity using CVSS v3.1 when possible
3. Provide specific remediation advice (upgrade version, apply patch, etc.)
4. Use the provided advisory data as ground truth; supplement with your training knowledge only when you are highly confident"""

DEPENDENCY_TEMPLATE = """## Project Context
- Language: {language}
- Ecosystem: {ecosystem}

## Dependencies
{dependencies}

{advisory_block}

## Task
For each dependency, analyze known vulnerabilities and provide findings.

## Output Schema
{_schema}

IMPORTANT: Only report CVEs you are highly confident exist for this specific package and version.
Do not fabricate CVE IDs. If uncertain, set cve_id to null and confidence < 0.5."""


# --- License Compliance ---
LICENSE_SYSTEM = _BASE_SYSTEM + """

You are now in license compliance analysis mode. Evaluate each dependency's license against the project's license policy.

Key considerations:
- Map license names to SPDX identifiers
- Flag copyleft licenses (GPL, AGPL) in proprietary projects
- Identify license incompatibilities between dependencies
- Flag missing or ambiguous license declarations"""

LICENSE_TEMPLATE = """## Project License Policy
- Allowed licenses: {allowed_licenses}
- Warning licenses: {warning_licenses}
- Blocked licenses: {blocked_licenses}

## Dependencies
{dependencies}

## Task
Evaluate license compliance for each dependency.

## Output Schema
{_schema}"""


# --- Malicious Code Detection ---
MALWARE_SYSTEM = _BASE_SYSTEM + """

You are now in malicious code forensic analysis mode. Examine source code for:
- Backdoors, trojans, and unauthorized remote access
- Data exfiltration and credential theft
- Dependency confusion and typo-squatting indicators
- Obfuscated or hidden malicious logic
- Suspicious network connections, file operations, or process manipulation
- Cryptominers and resource abuse
- Code injection vectors (eval, exec, dynamic imports)

Distinguish between legitimate-but-unusual patterns and genuinely malicious intent.
Legitimate security tools, admin utilities, and IP protection obfuscation should be noted but not flagged as malicious."""

MALWARE_TEMPLATE = """## File Analysis
- Language: {language}
- File: {file_path}
- Package: {package_name} @ {package_version}

## Code
```{language}
{code_snippet}
```

## Heuristic Pre-filter Results
{prefilter_flags}

## Task
Analyze this code for signs of malicious intent or supply chain compromise.

## Output Schema
{_schema}

CRITICAL: Only flag as "malicious" when there is clear evidence in the provided code.
If you see patterns common in malware but without malicious context, classify as "suspicious" with low severity."""


# --- Security Posture Assessment ---
POSTURE_SYSTEM = _BASE_SYSTEM + """

You are now in security posture assessment mode. Evaluate the software project across multiple security dimensions and produce a comprehensive risk scorecard.

Assessment dimensions:
1. Dependency Health — Outdated/vulnerable dependencies
2. Authentication & Secrets — Hardcoded credentials, weak auth
3. Cryptography — Weak ciphers, custom crypto
4. Input Validation — Injection risks, deserialization
5. Access Control — Missing authorization checks
6. Secure Configuration — Debug mode, exposed ports
7. CI/CD Pipeline — Build integrity, pipeline security
8. Supply Chain Integrity — Pinned deps, checksums, provenance
9. Logging & Monitoring — Sensitive data leakage
10. Data Protection — PII handling, encryption"""

POSTURE_TEMPLATE = """## Project Overview
- Name: {project_name}
- Languages: {languages}
- Total files: {total_files}
- Dependencies: {dep_count} direct, {transitive_count} transitive

## Pre-Scan Findings Summary
{pre_findings}

## Key Code Samples
{code_samples}

## Task
Assess the overall security posture and score each dimension.

## Output Schema
{_schema}

Base your assessment on provided code samples and findings. Do not assume vulnerabilities not evidenced."""


# --- SBOM Analysis ---
SBOM_SYSTEM = _BASE_SYSTEM + """

You are now in SBOM analysis and enrichment mode. Analyze Software Bill of Materials components and enrich them with additional metadata from your knowledge.

Enrichment fields:
- Canonical package names
- License detection and SPDX mapping
- Supplier/organization identification
- Deprecation and maintenance status
- Security policy availability"""

SBOM_TEMPLATE = """## SBOM Components
{components}

## Task
Enrich these SBOM components with additional metadata.

## Output Schema
{_schema}

Only enrich fields where you have high confidence. Leave unknown fields as null.
Package names can be ambiguous across ecosystems — verify the namespace."""


# ---------------------------------------------------------------------------
# Template registry
# ---------------------------------------------------------------------------

# Output schemas used by templates
_OUTPUT_SCHEMAS = {
    "dependency": {
        "type": "object",
        "properties": {
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "package_name": {"type": "string"},
                        "package_version": {"type": "string"},
                        "cve_id": {"type": "string"},
                        "severity": {"enum": ["critical", "high", "medium", "low", "info"]},
                        "cvss_score": {"type": "number"},
                        "description": {"type": "string"},
                        "fixed_version": {"type": "string"},
                        "remediation": {"type": "string"},
                        "confidence": {"type": "number"},
                    },
                },
            }
        },
    },
    "license": {
        "type": "object",
        "properties": {
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "package_name": {"type": "string"},
                        "license": {"type": "string"},
                        "risk_level": {"enum": ["critical", "high", "medium", "low"]},
                        "issue_type": {"type": "string"},
                        "description": {"type": "string"},
                        "recommendation": {"type": "string"},
                    },
                },
            },
            "overall_compliance_score": {"type": "number"},
        },
    },
    "malware": {
        "type": "object",
        "properties": {
            "verdict": {"enum": ["malicious", "suspicious", "benign"]},
            "confidence": {"type": "number"},
            "indicators": {"type": "array"},
            "false_positive_risk": {"type": "number"},
            "recommendation": {"type": "string"},
        },
    },
    "posture": {
        "type": "object",
        "properties": {
            "overall_score": {"type": "number"},
            "overall_grade": {"enum": ["A", "B", "C", "D", "F"]},
            "dimensions": {"type": "array"},
            "top_risks": {"type": "array"},
            "action_items": {"type": "array"},
        },
    },
    "sbom": {
        "type": "object",
        "properties": {
            "enriched_components": {"type": "array"},
            "completeness_before": {"type": "number"},
            "completeness_after": {"type": "number"},
        },
    },
}

# Build the template registry
TEMPLATES: dict[str, PromptTemplate] = {
    "dependency": PromptTemplate(
        task_type="dependency",
        system_prompt=DEPENDENCY_SYSTEM,
        user_template=DEPENDENCY_TEMPLATE,
        output_schema=_OUTPUT_SCHEMAS["dependency"],
        hallucination_guard="CRITICAL: Only report CVEs you are highly confident exist. Never fabricate CVE IDs.",
    ),
    "license": PromptTemplate(
        task_type="license",
        system_prompt=LICENSE_SYSTEM,
        user_template=LICENSE_TEMPLATE,
        output_schema=_OUTPUT_SCHEMAS["license"],
    ),
    "malware": PromptTemplate(
        task_type="malware",
        system_prompt=MALWARE_SYSTEM,
        user_template=MALWARE_TEMPLATE,
        output_schema=_OUTPUT_SCHEMAS["malware"],
        hallucination_guard="Only flag as 'malicious' with clear evidence. Legitimate security tools are not malware.",
    ),
    "posture": PromptTemplate(
        task_type="posture",
        system_prompt=POSTURE_SYSTEM,
        user_template=POSTURE_TEMPLATE,
        output_schema=_OUTPUT_SCHEMAS["posture"],
    ),
    "sbom": PromptTemplate(
        task_type="sbom",
        system_prompt=SBOM_SYSTEM,
        user_template=SBOM_TEMPLATE,
        output_schema=_OUTPUT_SCHEMAS["sbom"],
        hallucination_guard="Only provide information you are confident about. Leave unknown fields null, do not guess.",
    ),
}


def get_template(task_type: str) -> PromptTemplate:
    """Get a prompt template by task type."""
    if task_type not in TEMPLATES:
        raise ValueError(f"Unknown task type: {task_type}. Available: {list(TEMPLATES.keys())}")
    return TEMPLATES[task_type]


def parse_ai_response(text: str) -> dict[str, Any]:
    """Extract and parse JSON from model response.

    Handles:
    - ```json ... ``` code fences
    - ``` ... ``` code fences
    - Raw JSON without fences
    - Malformed JSON (attempts recovery)

    Returns:
        Parsed dict, or {"error": "...", "raw_text": "..."} on failure.
    """
    # Try code fence extraction first
    fence_pattern = re.compile(r"```(?:json)?\s*\n?(.*?)\n?```", re.DOTALL)
    matches = fence_pattern.findall(text)

    for block in matches:
        try:
            return json.loads(block.strip())
        except json.JSONDecodeError:
            continue

    # Try to find JSON-like content without fences
    # Look for { ... } or [ ... ] at the top level
    text_stripped = text.strip()
    for start_char, end_char in [("{", "}"), ("[", "]")]:
        start = text_stripped.find(start_char)
        if start >= 0:
            # Find the matching closing bracket
            depth = 0
            for i, ch in enumerate(text_stripped[start:], start):
                if ch == start_char:
                    depth += 1
                elif ch == end_char:
                    depth -= 1
                    if depth == 0:
                        candidate = text_stripped[start:i + 1]
                        try:
                            return json.loads(candidate)
                        except json.JSONDecodeError:
                            break

    # Last resort: return raw text
    return {"error": "failed to parse JSON from model response", "raw_text": text}
