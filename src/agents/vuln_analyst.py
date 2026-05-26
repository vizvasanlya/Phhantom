import json
import logging
from typing import Any, Dict

from src.agents.base import BaseAgent
from src.commander.planner import Action

logger = logging.getLogger("phantom.agent.vuln_analyst")


class VulnAnalystAgent(BaseAgent):
    def __init__(self, *args, **kwargs):
        super().__init__("vuln_analyst", *args, **kwargs)

    def _get_system_context(self) -> str:
        return """
You are a vulnerability analysis specialist. You:
1. Run vulnerability scanners against discovered services
2. Analyze scan results to filter false positives
3. Correlate findings across different services and hosts
4. Prioritize vulnerabilities based on exploitability and impact
5. Map findings to CVE, CWE, and CVSS scoring
Always verify findings before reporting them as confirmed.
"""

    async def run(self, action: Action) -> Dict[str, Any]:
        logger.info(f"VulnAnalystAgent executing: {action.action_type} on {action.target}")
        target = action.target
        params = action.params

        if action.action_type == "vulnerability_scan":
            return await self._vulnerability_scan(target, params)
        else:
            return await self._analyze(target, action.action_type, params)

    async def _vulnerability_scan(self, target: str, params: dict) -> dict:
        results = {"target": target, "vulnerabilities": [], "scanners_used": []}

        open_ports = []
        host_node = self.kg.get_node(f"host:{target}")
        if host_node:
            ports = self.kg.get_neighbors(f"host:{target}", "has_port")
            open_ports = [p.properties.get("port") for p in ports if p.properties.get("port")]

        if "nuclei" in params.get("scanner", "nuclei") and self.tools.get("nuclei_scan"):
            try:
                result = await self.tools.execute("nuclei_scan", target=target, ports=open_ports)
                raw_findings = result.get("findings", [])
                analyzed = await self._analyze_findings(target, raw_findings)
                results["vulnerabilities"].extend(analyzed)
                results["scanners_used"].append("nuclei")
            except Exception as e:
                logger.warning(f"Nuclei scan failed: {e}")

        for vuln in results["vulnerabilities"]:
            severity = vuln.get("severity", "medium").lower()
            self.kg.add_node(f"vuln:{target}:{vuln.get('name', vuln.get('id', 'unknown'))}",
                             "vulnerability", **vuln)
            self.kg.add_edge(f"host:{target}", f"vuln:{target}:{vuln.get('name', 'unknown')}", "has_vulnerability")
            self.state.add_finding(
                finding_type=vuln.get("name", "unknown_vulnerability"),
                severity=severity.upper(),
                target=target,
                detail=vuln,
            )

        prompt = f"""Vulnerability scan complete for {target}.
Open ports: {open_ports}
Findings: {json.dumps(results['vulnerabilities'], indent=2)}
Provide a concise assessment of the vulnerability landscape."""

        analysis, _ = await self.think(prompt, role="reasoning")
        results["analysis"] = analysis

        self.record(action="vulnerability_scan", input_data={"target": target, "params": params},
                    output_data=results, success=bool(results["vulnerabilities"]), target=target)
        return results

    async def _analyze_findings(self, target: str, raw_findings: list) -> list:
        if not raw_findings:
            return []

        prompt = f"""Analyze these vulnerability scan findings for {target} and filter out false positives.
Return ONLY confirmed valid findings as a JSON array.
Each finding should have: name, severity (critical/high/medium/low/info), description, cve (if applicable), and confidence (0-1).

Raw findings:
{json.dumps(raw_findings, indent=2)}"""

        content, _ = await self.think(prompt, role="reasoning")
        try:
            cleaned = json.loads(content)
            if isinstance(cleaned, list):
                return cleaned
        except json.JSONDecodeError:
            pass
        return raw_findings

    async def _analyze(self, target: str, action_type: str, params: dict) -> dict:
        prompt = f"Perform {action_type} vulnerability analysis on {target}. Parameters: {json.dumps(params)}"
        content, _ = await self.think(prompt, role="reasoning")
        return {"target": target, "action_type": action_type, "result": content}
