import asyncio
import json
import logging
from typing import Optional

from src.core.tool_registry import tool

logger = logging.getLogger("phantom.tools.hydra")


@tool(
    name="hydra_brute",
    description="Run Hydra brute-force attack against a service",
    parameters={
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Target IP"},
            "service": {
                "type": "string",
                "enum": ["ssh", "ftp", "http-post", "http-get", "rdp", "smb", "mysql", "postgresql", "telnet"],
                "description": "Service to attack",
            },
            "username": {"type": "string", "description": "Username or user file"},
            "password_list": {"type": "string", "description": "Path to password wordlist"},
            "port": {"type": "integer", "description": "Port number"},
            "threads": {"type": "integer", "description": "Parallel threads", "default": 4},
        },
        "required": ["target", "service"],
    },
    category="bruteforce",
)
async def hydra_brute(target: str, service: str, username: str = "admin",
                      password_list: str = "", port: int = None,
                      threads: int = 4) -> dict:
    if not password_list:
        default_lists = [
            "/usr/share/wordlists/rockyou.txt",
            "/usr/share/wordlists/rockyou.txt.gz",
            "/usr/share/wordlists/fasttrack.txt",
            "/usr/share/wordlists/500-worst-passwords.txt",
        ]
        for wl in default_lists:
            import os
            if os.path.exists(wl):
                password_list = wl
                break
        if not password_list:
            return {"target": target, "service": service, "error": "No wordlist found", "success": False}

    cmd = ["hydra", "-l", username, "-P", password_list, f"-t{threads}"]
    if port:
        cmd.extend(["-s", str(port)])
    cmd.extend([target, service])

    logger.info(f"Running Hydra: {' '.join(cmd)}")
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=600)
    except asyncio.TimeoutError:
        proc.kill()
        return {"target": target, "service": service, "error": "Hydra timed out", "success": False}

    output = stdout.decode(errors="ignore")
    found = []

    for line in output.split("\n"):
        if "[80]" in line or ("password" in line.lower() and "login" in line.lower()):
            found.append(line)
        if "host:" in line.lower() and "login:" in line.lower() and "password:" in line.lower():
            parts = line.strip().split()
            cred = {}
            for part in parts:
                if part.startswith("login:"):
                    cred["username"] = part.split(":", 1)[1]
                elif part.startswith("password:"):
                    cred["password"] = part.split(":", 1)[1]
            if cred:
                found.append(cred)

    return {
        "target": target,
        "service": service,
        "username": username,
        "success": len(found) > 0,
        "credentials_found": found,
        "command": " ".join(cmd),
    }


@tool(
    name="hydra_user_enum",
    description="Enumerate valid usernames using Hydra",
    parameters={
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Target IP"},
            "service": {"type": "string", "description": "Service to enumerate"},
            "user_list": {"type": "string", "description": "Path to username wordlist"},
            "port": {"type": "integer", "description": "Port number"},
        },
        "required": ["target", "service"],
    },
    category="bruteforce",
)
async def hydra_user_enum(target: str, service: str, user_list: str = "",
                          port: int = None) -> dict:
    if not user_list:
        default_lists = [
            "/usr/share/wordlists/common_users.txt",
            "/usr/share/seclists/Usernames/top-usernames-shortlist.txt",
            "/usr/share/wordlists/metasploit/unix_users.txt",
        ]
        import os
        for wl in default_lists:
            if os.path.exists(wl):
                user_list = wl
                break

    if not user_list:
        return {"target": target, "error": "No user wordlist found", "valid_users": []}

    cmd = ["hydra", "-L", user_list, "-p", "password123", f"-t4"]
    if port:
        cmd.extend(["-s", str(port)])
    cmd.extend([target, service])

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=300)
    except asyncio.TimeoutError:
        proc.kill()
        return {"target": target, "error": "Hydra user enum timed out", "valid_users": []}

    output = stdout.decode(errors="ignore")
    valid = []
    for line in output.split("\n"):
        if "login:" in line.lower() and "password" in line.lower():
            valid.append(line.strip())

    return {"target": target, "service": service, "valid_users": valid, "total": len(valid)}
