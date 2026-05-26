import asyncio
import json
import logging
from typing import Optional

from src.core.tool_registry import tool

logger = logging.getLogger("phantom.tools.nuclei")


@tool(
    name="nuclei_scan",
    description="Run Nuclei vulnerability scanner against a target",
    parameters={
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Target IP or hostname"},
            "ports": {
                "type": "array",
                "items": {"type": "integer"},
                "description": "List of open ports to scan",
            },
            "severity": {
                "type": "string",
                "enum": ["critical", "high", "medium", "low", "info"],
                "description": "Minimum severity level",
            },
            "templates": {"type": "string", "description": "Specific template categories (e.g., cves, exposures)"},
        },
        "required": ["target"],
    },
    category="scanning",
)
async def nuclei_scan(target: str, ports: list = None, severity: str = "medium",
                      templates: str = "") -> dict:
    url = target
    if ports:
        for port in ports:
            if port in [80, 443, 8080, 8443, 3000, 5000, 9000]:
                proto = "https" if port in [443, 8443] else "http"
                url = f"{proto}://{target}:{port}"
                break

    cmd = ["nuclei", "-u", url, "-json", "-silent"]
    if templates:
        cmd.extend(["-t", templates])
    if severity:
        cmd.extend(["-severity", severity])

    logger.info(f"Running Nuclei scan: {' '.join(cmd)}")
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=300)
    except asyncio.TimeoutError:
        proc.kill()
        return {"target": target, "error": "Nuclei scan timed out", "findings": []}

    findings = []
    for line in stdout.decode(errors="ignore").splitlines():
        line = line.strip()
        if line:
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                pass

    return {"target": target, "findings": findings, "total": len(findings)}


@tool(
    name="nuclei_list_scan",
    description="Run Nuclei against multiple targets from a list",
    parameters={
        "type": "object",
        "properties": {
            "targets": {
                "type": "array",
                "items": {"type": "string"},
                "description": "List of target IPs/hostnames",
            },
            "severity": {"type": "string", "description": "Minimum severity"},
        },
        "required": ["targets"],
    },
    category="scanning",
)
async def nuclei_list_scan(targets: list, severity: str = "medium") -> dict:
    results = {}
    for target in targets:
        results[target] = await nuclei_scan(target, severity=severity)
    return {"results": results, "total_targets": len(targets)}
