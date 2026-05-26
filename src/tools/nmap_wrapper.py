import asyncio
import json
import re
import logging
from typing import Optional

from src.core.tool_registry import tool

logger = logging.getLogger("phantom.tools.nmap")


@tool(
    name="nmap_scan",
    description="Run Nmap port and service scan against a target",
    parameters={
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Target IP or hostname"},
            "scan_type": {
                "type": "string",
                "enum": ["quick", "full", "stealth", "udp", "vuln"],
                "description": "Type of scan to run",
            },
            "ports": {"type": "string", "description": "Port specification (e.g., top1000, 22,80, or 1-65535)"},
            "flags": {"type": "string", "description": "Additional Nmap flags"},
        },
        "required": ["target"],
    },
    category="scanning",
)
async def nmap_scan(target: str, scan_type: str = "quick", ports: str = "top1000",
                    flags: str = "-T4") -> dict:
    scan_configs = {
        "quick": {"args": f"-sS -sV -O --top-ports 1000 -T4 {target}", "timeout": 300},
        "full": {"args": f"-sS -sV -sC -O -p- -T4 {target}", "timeout": 1800},
        "stealth": {"args": f"-sS -sV -T2 --top-ports 1000 {target}", "timeout": 600},
        "udp": {"args": f"-sU --top-ports 100 {target}", "timeout": 600},
        "vuln": {"args": f"-sV --script vuln -T4 {target}", "timeout": 600},
    }

    config = scan_configs.get(scan_type, scan_configs["quick"])
    if ports and ports != "top1000":
        config["args"] = config["args"].replace("--top-ports 1000", f"-p {ports}")
    if flags:
        config["args"] = f"{flags} {target}"

    logger.info(f"Running Nmap scan: {config['args']}")
    proc = await asyncio.create_subprocess_shell(
        f"nmap {config['args']} -oX -",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=config["timeout"])
    except asyncio.TimeoutError:
        proc.kill()
        return {"target": target, "error": "Nmap scan timed out", "open_ports": [], "services": []}

    if proc.returncode != 0:
        return {"target": target, "error": stderr.decode(errors="ignore"), "open_ports": [], "services": []}

    output = stdout.decode(errors="ignore")
    return _parse_nmap_xml(output, target)


def _parse_nmap_xml(xml_output: str, target: str) -> dict:
    import xml.etree.ElementTree as ET

    result = {"target": target, "open_ports": [], "services": [], "os": ""}
    try:
        root = ET.fromstring(xml_output)
        for host in root.findall(".//host"):
            os_elem = host.find(".//osmatch")
            if os_elem is not None:
                result["os"] = os_elem.get("name", "")

            for port in host.findall(".//port"):
                state = port.find("state")
                if state is not None and state.get("state") == "open":
                    port_id = int(port.get("portid", 0))
                    service = port.find("service")
                    service_name = service.get("name", "unknown") if service is not None else "unknown"
                    service_product = service.get("product", "") if service is not None else ""
                    service_version = service.get("version", "") if service is not None else ""

                    result["open_ports"].append(port_id)
                    result["services"].append({
                        "port": port_id,
                        "protocol": port.get("protocol", "tcp"),
                        "name": service_name,
                        "product": service_product,
                        "version": service_version,
                    })
    except ET.ParseError as e:
        logger.error(f"Failed to parse Nmap XML output: {e}")

    return result
