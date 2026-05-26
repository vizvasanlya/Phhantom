import json
import logging
from typing import Any, Dict
from datetime import datetime

from src.agents.base import BaseAgent
from src.commander.planner import Action

logger = logging.getLogger("phantom.agent.reporting")


class ReportingAgent(BaseAgent):
    def __init__(self, *args, **kwargs):
        super().__init__("reporting", *args, **kwargs)

    def _get_system_context(self) -> str:
        return """
You are a penetration testing report specialist. You generate comprehensive, professional reports.
Your reports include:
1. Executive Summary (non-technical)
2. Technical Findings (detailed, with evidence)
3. Risk Ratings (CVSS-based)
4. Remediation Recommendations (actionable)
5. Methodology and Tools Used
6. Appendices (raw data, commands run)

Be thorough, clear, and actionable.
"""

    async def run(self, action: Action) -> Dict[str, Any]:
        logger.info(f"ReportingAgent executing: {action.action_type} on {action.target}")
        target = action.target
        params = action.params

        if action.action_type == "generate_report":
            return await self._generate_report(target, params)
        elif action.action_type == "generate_finding":
            return await self._generate_finding(target, params)
        else:
            return await self._generic_reporting(target, action.action_type, params)

    async def _generate_report(self, target: str, params: dict) -> dict:
        findings = self.state.get("findings", [])
        completed_actions = self.state.get("completed_actions", [])
        failed_actions = self.state.get("failed_actions", [])
        credentials = self.state.get("current_credentials", [])
        kg_summary = self.kg.summary()
        session_summary = self.state.summary()

        report_format = params.get("format", "executive")
        findings_by_severity = {"critical": [], "high": [], "medium": [], "low": [], "info": []}
        for f in findings:
            sev = f.get("severity", "info").lower()
            if sev in findings_by_severity:
                findings_by_severity[sev].append(f)

        prompt = f"""Generate a comprehensive penetration test report for {target}.

Target: {target}
Session: {session_summary}
Knowledge Graph: {kg_summary}

Findings:
{json.dumps(findings_by_severity, indent=2)}

Completed Actions: {len(completed_actions)}
Failed Actions: {len(failed_actions)}
Credentials Found: {len(credentials)}

Format: {report_format}

Generate a professional report covering:
1. Executive Summary
2. Scope and Methodology
3. Key Findings (by severity)
4. Detailed Technical Findings
5. Attack Chain / Kill Chain Analysis
6. Remediation Recommendations
7. Appendices"""

        content, _ = await self.think(prompt, role="reporting")

        report = {
            "target": target,
            "timestamp": datetime.utcnow().isoformat(),
            "format": report_format,
            "executive_summary": content[:2000] + "..." if len(content) > 2000 else content,
            "full_report": content,
            "findings_summary": {sev: len(fs) for sev, fs in findings_by_severity.items()},
            "total_findings": len(findings),
            "total_credentials": len(credentials),
        }

        self.state.set("final_report", report)

        self.record(action="generate_report", input_data={"target": target, "params": params},
                    output_data=report, success=True, target=target)
        return report

    async def _generate_finding(self, target: str, params: dict) -> dict:
        finding_data = params.get("finding", {})
        prompt = f"""Generate a detailed security finding entry for:
Target: {target}
Type: {finding_data.get('type', 'unknown')}
Severity: {finding_data.get('severity', 'medium')}
Description: {finding_data.get('description', '')}

Include: technical detail, proof of concept, CVSS score, and remediation."""

        content, _ = await self.think(prompt, role="reporting")
        return {"target": target, "finding_detail": content}

    async def _export_report(self, report_format: str = "html") -> str:
        report = self.state.get("final_report", {})
        if not report:
            return "No report generated yet"

        if report_format == "html":
            html = f"""<!DOCTYPE html>
<html>
<head><title>PHANTOM Security Report</title>
<style>
body {{ font-family: monospace; margin: 40px; background: #0a0a0a; color: #e0e0e0; }}
h1 {{ color: #ff4444; border-bottom: 2px solid #ff4444; }}
h2 {{ color: #ff8844; }}
.critical {{ color: #ff0000; font-weight: bold; }}
.high {{ color: #ff6600; }}
.medium {{ color: #ffaa00; }}
.low {{ color: #88ff88; }}
pre {{ background: #1a1a1a; padding: 10px; border-radius: 4px; }}
</style></head>
<body>
<h1>PHANTOM Penetration Test Report</h1>
<h2>Target: {report.get('target', 'N/A')}</h2>
<p>Date: {report.get('timestamp', 'N/A')}</p>
<hr>
<pre>{report.get('full_report', 'No content')}</pre>
</body></html>"""

            report_path = f"/tmp/phantom_report_{target}.html"
            with open(report_path, "w") as f:
                f.write(html)
            return report_path

        return json.dumps(report, indent=2)

    async def _generic_reporting(self, target: str, action_type: str, params: dict) -> dict:
        prompt = f"Perform {action_type} reporting for {target}. Parameters: {json.dumps(params)}"
        content, _ = await self.think(prompt, role="reporting")
        return {"target": target, "action_type": action_type, "result": content}
