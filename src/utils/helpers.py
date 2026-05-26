import asyncio
import ipaddress
import os
import re
import socket
from typing import List, Optional, Tuple


def validate_target(target: str) -> Tuple[bool, str]:
    try:
        ipaddress.ip_address(target)
        return True, "ip"
    except ValueError:
        pass
    hostname_re = re.compile(
        r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    )
    if hostname_re.match(target):
        return True, "hostname"
    if re.match(r'^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$', target):
        return True, "cidr"
    return False, "invalid"


def resolve_hostname(hostname: str) -> Optional[str]:
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None


def check_tool_available(tool_name: str) -> bool:
    proc = asyncio.run(asyncio.create_subprocess_exec(
        "which", tool_name,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    ))
    stdout, _ = asyncio.run(asyncio.wait_for(proc.communicate(), timeout=5))
    return proc.returncode == 0


def read_wordlist(path: str) -> List[str]:
    if not os.path.exists(path):
        return []
    with open(path, errors="ignore") as f:
        return [line.strip() for line in f if line.strip()]


def merge_dicts(base: dict, override: dict) -> dict:
    result = base.copy()
    for key, val in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(val, dict):
            result[key] = merge_dicts(result[key], val)
        else:
            result[key] = val
    return result


def sanitize_filename(name: str) -> str:
    safe = re.sub(r'[^\w\-_.]', '_', name)
    safe = safe.replace("..", "_")
    return safe.strip("._")
