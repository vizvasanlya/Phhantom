import json
import logging
from typing import Any, Dict

from src.agents.base import BaseAgent
from src.commander.planner import Action

logger = logging.getLogger("phantom.agent.evasion")


class EvasionAgent(BaseAgent):
    def __init__(self, *args, **kwargs):
        super().__init__("evasion", *args, **kwargs)

    def _get_system_context(self) -> str:
        return """
You are an evasion and defense bypass specialist. You:
1. Detect WAF, IPS, IDS, and other defensive measures
2. Recommend proxy rotation and rate limiting strategies
3. Suggest payload mutations to bypass filters
4. Identify monitoring and logging that may detect our activities
5. Recommend timing and stealth strategies

Always prioritize stealth over speed.
"""

    async def run(self, action: Action) -> Dict[str, Any]:
        logger.info(f"EvasionAgent executing: {action.action_type} on {action.target}")
        target = action.target
        params = action.params

        if action.action_type == "detect_defenses":
            return await self._detect_defenses(target)
        elif action.action_type == "bypass_waf":
            return await self._bypass_waf(target, params)
        else:
            return await self._generic_evasion(target, action.action_type, params)

    async def _detect_defenses(self, target: str) -> dict:
        results = {"target": target, "defenses_detected": [], "recommendations": []}

        web_nodes = self.kg.get_neighbors(f"host:{target}", "runs_web")
        for node in web_nodes:
            headers = node.properties.get("headers", {})
            server = node.properties.get("server", "")
            waf_hints = await self._check_waf(target, node.properties.get("url", f"http://{target}"))

            if waf_hints:
                results["defenses_detected"].append({
                    "type": "waf",
                    "service": node.id,
                    "details": waf_hints,
                })

            security_headers = {
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": None,
                "Strict-Transport-Security": None,
            }
            present = []
            for sh, expected in security_headers.items():
                val = headers.get(sh.lower(), headers.get(sh, ""))
                if val:
                    present.append(f"{sh}: {val}")
            if present:
                results["defenses_detected"].append({
                    "type": "security_headers",
                    "headers": present,
                })

        if results["defenses_detected"]:
            prompt = f"""Defenses detected on {target}:
{json.dumps(results['defenses_detected'], indent=2)}

Recommend evasion strategies for this target."""
            content, _ = await self.think(prompt, role="evasion")
            results["recommendations"] = [content]

        self.kg.add_node(f"defenses:{target}", "defenses", **{str(i): d for i, d in enumerate(results["defenses_detected"])})
        self.kg.add_edge(f"host:{target}", f"defenses:{target}", "has_defenses")

        self.record(action="detect_defenses", input_data={"target": target},
                    output_data=results, success=bool(results["defenses_detected"]), target=target)
        return results

    async def _check_waf(self, target: str, url: str) -> dict:
        hints = {}
        import aiohttp
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
                async with session.get(f"{url}/?id=1'", ssl=False) as resp:
                    body = await resp.text()
                    headers = {k.lower(): v for k, v in resp.headers.items()}
                    if "x-sucuri-id" in headers:
                        hints["waf"] = "Sucuri"
                    if "x-powered-by" in headers and "AWS Lambda" in headers.get("x-powered-by", ""):
                        hints["waf"] = "AWS WAF"
                    if "cloudflare" in headers.get("server", "").lower():
                        hints["waf"] = "Cloudflare"
                    if resp.status == 403 or resp.status == 406:
                        hints["blocked"] = True
                        hints["status"] = resp.status
                    if "blocked" in body.lower() or "denied" in body.lower():
                        hints["blocked_by_content"] = True
        except Exception as e:
            logger.debug(f"WAF check failed for {url}: {e}")

        return hints

    async def _bypass_waf(self, target: str, params: dict) -> dict:
        results = {"target": target, "strategies": [], "recommended": ""}

        prompt = f"""Generate WAF bypass strategies for {target}.
Target context: {json.dumps(params)}
Consider: proxy rotation, payload encoding, rate limiting, HTTP verb tampering, parameter pollution."""
        content, _ = await self.think(prompt, role="evasion")
        results["recommended"] = content
        results["strategies"].append({
            "technique": "llm_generated",
            "description": content,
        })

        self.record(action="bypass_waf", input_data={"target": target, "params": params},
                    output_data=results, success=True, target=target)
        return results

    async def _generic_evasion(self, target: str, action_type: str, params: dict) -> dict:
        prompt = f"Perform {action_type} evasion analysis on {target}. Parameters: {json.dumps(params)}"
        content, _ = await self.think(prompt, role="evasion")
        return {"target": target, "action_type": action_type, "result": content}
