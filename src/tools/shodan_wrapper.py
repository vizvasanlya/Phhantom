import asyncio
import json
import logging
from typing import Optional

from src.core.tool_registry import tool

logger = logging.getLogger("phantom.tools.shodan")


@tool(
    name="shodan_host",
    description="Query Shodan for information about a host",
    parameters={
        "type": "object",
        "properties": {
            "ip": {"type": "string", "description": "IP address to query"},
            "api_key": {"type": "string", "description": "Shodan API key"},
        },
        "required": ["ip"],
    },
    category="osint",
)
async def shodan_host(ip: str, api_key: str = "") -> dict:
    try:
        from shodan import Shodan, APIError
    except ImportError:
        return {"ip": ip, "error": "Shodan Python library not installed (pip install shodan)", "data": {}}

    key = api_key or ""
    if not key:
        return {"ip": ip, "error": "No Shodan API key provided", "data": {}}

    try:
        api = Shodan(key)
        host = api.host(ip)
        data = {
            "ip": host.get("ip_str", ""),
            "org": host.get("org", ""),
            "asn": host.get("asn", ""),
            "country": host.get("country_name", ""),
            "city": host.get("city", ""),
            "os": host.get("os", ""),
            "ports": host.get("ports", []),
            "vulns": list(host.get("vulns", {}).keys()),
            "hostnames": host.get("hostnames", []),
            "domains": host.get("domains", []),
        }
        return {"ip": ip, "data": data, "success": True}
    except APIError as e:
        return {"ip": ip, "error": str(e), "data": {}}


@tool(
    name="shodan_search",
    description="Search Shodan for hosts matching a query",
    parameters={
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "Shodan search query"},
            "limit": {"type": "integer", "description": "Max results", "default": 10},
            "api_key": {"type": "string", "description": "Shodan API key"},
        },
        "required": ["query"],
    },
    category="osint",
)
async def shodan_search(query: str, limit: int = 10, api_key: str = "") -> dict:
    try:
        from shodan import Shodan, APIError
    except ImportError:
        return {"query": query, "error": "Shodan library not installed", "results": []}

    key = api_key or ""
    if not key:
        return {"query": query, "error": "No API key", "results": []}

    try:
        api = Shodan(key)
        results = api.search(query, limit=limit)
        matches = []
        for match in results.get("matches", []):
            matches.append({
                "ip": match.get("ip_str", ""),
                "port": match.get("port", 0),
                "org": match.get("org", ""),
                "hostnames": match.get("hostnames", []),
                "product": match.get("product", ""),
            })
        return {"query": query, "results": matches, "total": results.get("total", 0)}
    except APIError as e:
        return {"query": query, "error": str(e), "results": []}
