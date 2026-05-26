import asyncio
import json
import logging
from typing import Optional

from src.core.tool_registry import tool

logger = logging.getLogger("phantom.tools.metasploit")


@tool(
    name="metasploit_check",
    description="Check if a target is vulnerable using Metasploit auxiliary modules",
    parameters={
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Target IP"},
            "vuln": {"type": "string", "description": "Vulnerability name to check"},
            "port": {"type": "integer", "description": "Target port"},
        },
        "required": ["target", "vuln"],
    },
    category="exploitation",
)
async def metasploit_check(target: str, vuln: str, port: int = None) -> dict:
    module_map = {
        "ms17-010": "auxiliary/scanner/smb/smb_ms17_010",
        "eternalblue": "auxiliary/scanner/smb/smb_ms17_010",
        "bluekeep": "auxiliary/scanner/rdp/cve_2019_0708_bluekeep",
        "log4j": "auxiliary/scanner/http/log4j_scanner",
        "smtp_enum": "auxiliary/scanner/smtp/smtp_enum",
        "ssh_version": "auxiliary/scanner/ssh/ssh_version",
    }

    module = module_map.get(vuln.lower().replace(" ", "_").replace("-", "_"))
    if not module:
        return {"target": target, "vuln": vuln, "status": "no_module_available", "module": None}

    resource = [
        f"use {module}",
        f"set RHOSTS {target}",
    ]
    if port:
        resource.append(f"set RPORT {port}")
    resource.append("run")
    resource.append("exit")

    resource_content = "\n".join(resource)
    rc_path = f"/tmp/phantom_msf_{target.replace('.', '_')}.rc"
    with open(rc_path, "w") as f:
        f.write(resource_content)

    proc = await asyncio.create_subprocess_exec(
        "msfconsole", "-q", "-r", rc_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        timeout=120,
    )

    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
        output = stdout.decode(errors="ignore")
    except asyncio.TimeoutError:
        proc.kill()
        output = "TIMEOUT"

    vulnerable = "VULNERABLE" in output.upper() or "HOST IS VULNERABLE" in output.upper()
    return {
        "target": target,
        "vuln": vuln,
        "module": module,
        "vulnerable": vulnerable,
        "output": output[-500:] if len(output) > 500 else output,
    }


@tool(
    name="searchsploit_search",
    description="Search Exploit-DB for exploits matching a vulnerability",
    parameters={
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "Search term (CVE, software name, etc.)"},
        },
        "required": ["query"],
    },
    category="exploitation",
)
async def searchsploit_search(query: str) -> dict:
    proc = await asyncio.create_subprocess_shell(
        f"searchsploit {query} 2>/dev/null",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
    except asyncio.TimeoutError:
        proc.kill()
        return {"query": query, "error": "SearchSploit timed out", "results": []}

    output = stdout.decode(errors="ignore")
    results = []
    for line in output.split("\n"):
        line = line.strip()
        if line and "Exploit Title" not in line and line.startswith("|"):
            parts = [p.strip() for p in line.split("|") if p.strip()]
            if len(parts) >= 3:
                results.append({
                    "path": parts[0],
                    "title": parts[1],
                    "type": parts[2] if len(parts) > 2 else "",
                })

    return {"query": query, "results": results, "total": len(results)}


@tool(
    name="metasploit_execute",
    description="Execute a Metasploit module against a target",
    parameters={
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Target IP"},
            "module": {"type": "string", "description": "Full module path"},
            "payload": {"type": "string", "description": "Payload to use"},
            "port": {"type": "integer", "description": "Target port"},
        },
        "required": ["target", "module"],
    },
    category="exploitation",
)
async def metasploit_execute(target: str, module: str, payload: str = "", port: int = None) -> dict:
    resource = [
        f"use {module}",
        f"set RHOSTS {target}",
    ]
    if port:
        resource.append(f"set RPORT {port}")
    if payload:
        resource.append(f"set PAYLOAD {payload}")
    resource.append("run -j")
    resource.append("exit")

    resource_content = "\n".join(resource)
    rc_path = f"/tmp/phantom_msf_exec_{target.replace('.', '_')}.rc"
    with open(rc_path, "w") as f:
        f.write(resource_content)

    proc = await asyncio.create_subprocess_exec(
        "msfconsole", "-q", "-r", rc_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=180)
        output = stdout.decode(errors="ignore")
    except asyncio.TimeoutError:
        proc.kill()
        output = "TIMEOUT"

    session_started = "SESSION" in output.upper() and "OPENED" in output.upper()
    return {
        "target": target,
        "module": module,
        "session_obtained": session_started,
        "output": output[-500:],
    }
