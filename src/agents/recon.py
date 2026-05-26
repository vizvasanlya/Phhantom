import asyncio
import json
import logging
from typing import Any, Dict

from src.agents.base import BaseAgent
from src.commander.planner import Action

logger = logging.getLogger("phantom.agent.recon")


class ReconAgent(BaseAgent):
    def __init__(self, *args, **kwargs):
        super().__init__("recon", *args, **kwargs)

    def _get_system_context(self) -> str:
        return """
You are a reconnaissance specialist. Your goal is to discover as much information as possible about the target.
You use passive techniques (OSINT, DNS, WHOIS, Shodan) and active techniques (port scanning, service detection, web tech detection).
Always start passive, then go active. Never attack without understanding the target first.
"""

    async def run(self, action: Action) -> Dict[str, Any]:
        logger.info(f"ReconAgent executing: {action.action_type} on {action.target}")
        action_type = action.action_type
        target = action.target
        params = action.params

        if action_type == "passive_recon":
            return await self._passive_recon(target, params)
        elif action_type == "active_recon":
            return await self._active_recon(target, params)
        elif action_type == "web_tech_detect":
            return await self._web_tech_detect(target, params.get("port", 80))
        elif action_type == "dns_enum":
            return await self._dns_enum(target)
        else:
            return await self._generic_recon(target, action_type, params)

    async def _passive_recon(self, target: str, params: dict) -> dict:
        results = {"target": target, "techniques_used": [], "findings": []}

        if "whois" in params.get("techniques", []):
            whois_data = await self._run_whois(target)
            if whois_data:
                results["findings"].append({"type": "whois", "data": whois_data})
                results["techniques_used"].append("whois")
                self.kg.add_node(f"domain:{target}", "domain", name=target)
                if "org" in whois_data:
                    self.kg.add_node(f"org:{whois_data['org']}", "organization", name=whois_data["org"])
                    self.kg.add_edge(f"domain:{target}", f"org:{whois_data['org']}", "owned_by")

        if "dns" in params.get("techniques", []):
            dns_data = await self._run_dns_enum(target)
            if dns_data:
                results["findings"].append({"type": "dns", "data": dns_data})
                results["techniques_used"].append("dns")

        if "shodan" in params.get("techniques", []):
            shodan_data = await self._run_shodan(target)
            if shodan_data:
                results["findings"].append({"type": "shodan", "data": shodan_data})
                results["techniques_used"].append("shodan")

        self.record(action="passive_recon", input_data={"target": target, "params": params},
                    output_data=results, success=bool(results["findings"]), target=target)
        return results

    async def _active_recon(self, target: str, params: dict) -> dict:
        results = {"target": target, "open_ports": [], "services": []}

        if self.tools.get("nmap_scan"):
            try:
                scan_type = params.get("scan_type", "quick")
                ports = params.get("ports", "top1000")
                result = await self.tools.execute("nmap_scan", target=target, scan_type=scan_type, ports=ports)
                results["open_ports"] = result.get("open_ports", [])
                results["services"] = result.get("services", [])
                results["os_detection"] = result.get("os", "")
                self.kg.add_node(f"host:{target}", "host", ip=target, os=result.get("os", ""))
                for port in results["open_ports"]:
                    self.kg.add_node(f"port:{target}:{port}", "port", port=port)
                    self.kg.add_edge(f"host:{target}", f"port:{target}:{port}", "has_port")
            except Exception as e:
                logger.warning(f"Nmap scan failed: {e}")

        self.record(action="active_recon", input_data={"target": target, "params": params},
                    output_data=results, success=bool(results["open_ports"]), target=target)
        return results

    async def _web_tech_detect(self, target: str, port: int) -> dict:
        results = {"target": target, "port": port, "technologies": []}

        url = f"https://{target}:{port}" if port in [443, 8443] else f"http://{target}:{port}"
        import aiohttp
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15)) as session:
                async with session.get(url, ssl=False) as resp:
                    headers = dict(resp.headers)
                    results["status"] = resp.status
                    results["headers"] = headers
                    results["server"] = headers.get("Server", "")
                    results["tech_hints"] = [
                        k for k, v in headers.items()
                        if k.lower() in ("x-powered-by", "x-aspnet-version", "x-generator")
                    ]
                    self.kg.add_node(f"web:{target}:{port}", "web_service",
                                     url=url, status=resp.status, server=headers.get("Server", ""))
                    self.kg.add_edge(f"host:{target}", f"web:{target}:{port}", "runs_web")
        except Exception as e:
            logger.debug(f"Web request failed for {url}: {e}")
            results["error"] = str(e)

        self.record(action="web_tech_detect", input_data={"target": target, "port": port},
                    output_data=results, success="status" in results, target=target)
        return results

    async def _dns_enum(self, target: str) -> dict:
        results = {"target": target, "records": []}
        subdomains = ["www", "mail", "admin", "dev", "api", "vpn", "webmail", "blog", "portal", "intranet"]

        import socket
        for sub in subdomains:
            try:
                addr = socket.gethostbyname(f"{sub}.{target}")
                results["records"].append({"type": "A", "name": f"{sub}.{target}", "value": addr})
                self.kg.add_node(f"subdomain:{sub}.{target}", "subdomain", name=f"{sub}.{target}", ip=addr)
                self.kg.add_edge(f"domain:{target}", f"subdomain:{sub}.{target}", "has_subdomain")
            except socket.gaierror:
                pass

        self.record(action="dns_enum", input_data={"target": target},
                    output_data=results, success=bool(results["records"]), target=target)
        return results

    async def _run_whois(self, target: str) -> dict:
        try:
            import subprocess
            proc = await asyncio.create_subprocess_exec(
                "whois", target,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
            output = stdout.decode(errors="ignore")
            data = {}
            for line in output.split("\n"):
                if ":" in line:
                    key, val = line.split(":", 1)
                    key = key.strip().lower()
                    if key in ("org-name", "organisation", "org"):
                        data["org"] = val.strip()
                    elif key in ("email", "e-mail"):
                        data["email"] = val.strip()
                    elif key in ("country",):
                        data["country"] = val.strip()
                    elif key in ("netrange", "inetnum"):
                        data["netrange"] = val.strip()
            return data
        except Exception as e:
            logger.debug(f"WHOIS lookup failed: {e}")
            return {}

    async def _run_shodan(self, target: str) -> dict:
        try:
            from shodan import Shodan
            api_key = self.config.get("shodan_api_key", "")
            if not api_key:
                return {"error": "No Shodan API key configured"}
            api = Shodan(api_key)
            host = api.host(target)
            data = {
                "ip": host.get("ip_str", ""),
                "org": host.get("org", ""),
                "os": host.get("os", ""),
                "ports": host.get("ports", []),
                "vulns": list(host.get("vulns", {})),
            }
            return data
        except Exception as e:
            logger.debug(f"Shodan lookup failed: {e}")
            return {"error": str(e)}

    async def _generic_recon(self, target: str, action_type: str, params: dict) -> dict:
        prompt = f"Perform {action_type} reconnaissance on {target}. Parameters: {json.dumps(params)}"
        content, _ = await self.think(prompt, role="reasoning")
        return {"target": target, "action_type": action_type, "result": content}
