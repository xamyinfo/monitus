"""Markdown report reporter (for PR/MR comments)."""

from __future__ import annotations

from .base import BaseReporter
from ..core.models import ScanResult, Finding
from ..core.enums import Severity


class MarkdownReporter(BaseReporter):
    """Generate Markdown summary reports for PR comments."""

    format = "markdown"
    content_type = "text/markdown"

    def generate(self, result: ScanResult) -> str:
        lines = [
            f"# 🔒 Monitus 扫描报告",
            "",
            f"**项目**: `{result.project_name}` | **风险评分**: {result.risk_score}/100 | **问题数**: {result.total_findings}",
            "",
            "---",
            "",
            "## 📊 摘要",
            "",
            f"| 严重程度 | 数量 |",
            f"|----------|------|",
            f"| 🔴 Critical | {result.critical_count} |",
            f"| 🟠 High     | {result.high_count} |",
            f"| 🟡 Medium   | {result.medium_count} |",
            f"| 🔵 Low      | {result.low_count} |",
            "",
        ]

        # Group by category
        by_cat = result.findings_by_category
        if by_cat:
            lines.append("### 按类别分布")
            lines.append("")
            for cat, count in sorted(by_cat.items()):
                lines.append(f"- **{cat}**: {count}")

        lines.append("")
        lines.append("---")
        lines.append("")
        lines.append(f"## 🔍 问题详情 ({result.total_findings})")
        lines.append("")

        if not result.findings:
            lines.append("✅ **未发现问题 — 项目安全状态良好。**")
        else:
            # Sort by severity
            sorted_findings = sorted(result.findings, key=lambda f: f.severity.weight, reverse=True)
            for i, f in enumerate(sorted_findings[:50], 1):  # Limit to 50
                sev_emoji = self._emoji(f.severity)
                lines.append(f"### {i}. {sev_emoji} {f.title}")
                lines.append("")
                lines.append(f"| 属性 | 值 |")
                lines.append(f"|------|-----|")
                lines.append(f"| 严重程度 | {f.severity.value} |")
                lines.append(f"| 类别 | {f.category} |")
                if f.file_path:
                    lines.append(f"| 文件 | `{f.file_path}`:{f.line_start} |")
                if f.cve_id:
                    lines.append(f"| CVE | {f.cve_id} |")
                if f.cvss_score:
                    lines.append(f"| CVSS | {f.cvss_score} |")
                if f.ai_confidence:
                    lines.append(f"| AI 置信度 | {f.ai_confidence:.0%} |")
                lines.append("")
                lines.append(f"**描述**: {f.description}")
                lines.append("")
                if f.recommendation:
                    lines.append(f"**建议**: {f.recommendation}")
                lines.append("")

            if len(result.findings) > 50:
                lines.append(f"*...还有 {len(result.findings) - 50} 个问题未显示*")
                lines.append("")

        lines.append("---")
        lines.append("")
        lines.append(
            f"*报告由 Monitus v0.1.0 生成于 {result.completed_at.strftime('%Y-%m-%d %H:%M UTC')}* | "
            f"*扫描 ID: `{result.scan_id[:8]}`* | "
            f"*AI 辅助分析, 请结合人工审查*"
        )

        return "\n".join(lines)

    @staticmethod
    def _emoji(severity: Severity) -> str:
        return {
            Severity.CRITICAL: "🔴",
            Severity.HIGH: "🟠",
            Severity.MEDIUM: "🟡",
            Severity.LOW: "🔵",
            Severity.INFO: "⚪",
        }.get(severity, "❓")
