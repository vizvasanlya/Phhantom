import json
import logging
from typing import Any, Dict
from urllib.parse import urlparse

from src.agents.base import BaseAgent
from src.commander.planner import Action

logger = logging.getLogger("phantom.agent.crawler")


class CrawlerAgent(BaseAgent):
    def __init__(self, *args, **kwargs):
        super().__init__("crawler", *args, **kwargs)

    def _get_system_context(self) -> str:
        return """
You are a web crawling and endpoint discovery specialist. You:
1. Crawl websites recursively to discover all pages
2. Extract forms, their fields, and submission URLs
3. Find API endpoints, JS files, and hidden paths
4. Classify endpoints by type (admin, login, API, upload, etc.)
5. Detect exposed configuration files (.git, .env, backups)
6. Build a complete attack surface map of the target

Every endpoint, form, and JS file is a potential attack vector.
"""

    async def run(self, action: Action) -> Dict[str, Any]:
        logger.info(f"CrawlerAgent executing: {action.action_type} on {action.target}")
        target = action.target
        params = action.params

        if action.action_type == "web_crawl":
            return await self._crawl(target, params)
        elif action.action_type == "crawl_auth":
            return await self._crawl_authenticated(target, params)
        elif action.action_type == "analyze_forms":
            return await self._analyze_forms(target, params)
        else:
            return {"target": target, "action_type": action.action_type, "error": f"Unknown action: {action.action_type}"}

    async def _crawl(self, target: str, params: dict) -> dict:
        url = self._build_url(target, params.get("port", 443))
        max_depth = params.get("max_depth") or self.config.get("scope", {}).get("crawl_max_depth", 3)
        max_pages = params.get("max_pages") or self.config.get("scope", {}).get("crawl_max_pages", 100)
        allow_subdomains = params.get("allow_subdomains", False)

        logger.info(f"[crawler] Starting crawl of {url} (depth={max_depth}, max_pages={max_pages})")

        if self.tools.get("web_crawl"):
            try:
                result = await self.tools.execute("web_crawl",
                                                   url=url, max_depth=max_depth,
                                                   max_pages=max_pages, allow_subdomains=allow_subdomains)
            except Exception as e:
                return {"target": target, "error": f"Crawl failed: {e}", "endpoints": [], "forms": []}
        else:
            return {"target": target, "error": "web_crawl tool not available", "endpoints": [], "forms": []}

        self._ingest_results(target, result)

        endpoint_count = len(result.get("endpoints", []))
        form_count = len(result.get("forms", []))
        logger.info(f"[crawler] Crawl complete: {result.get('pages_crawled', 0)} pages, "
                    f"{endpoint_count} endpoints, {form_count} forms")

        self.record(action="web_crawl", input_data={"target": target, "params": params},
                    output_data=result, success=endpoint_count > 0, target=target)
        return result

    async def _crawl_authenticated(self, target: str, params: dict) -> dict:
        url = self._build_url(target, params.get("port", 443))
        max_depth = params.get("max_depth") or self.config.get("scope", {}).get("crawl_max_depth", 3)
        max_pages = params.get("max_pages") or self.config.get("scope", {}).get("crawl_max_pages", 100)

        headers = {}
        cookies = {}
        auth = getattr(self, "auth_manager", None)
        if auth:
            headers = auth.get_headers(target)
            cookies = auth.get_cookies(target)

        if not headers and not cookies:
            logger.warning(f"[crawler] No auth context for {target}, running unauthenticated crawl")
            return await self._crawl(target, params)

        logger.info(f"[crawler] Starting authenticated crawl of {url}")
        logger.info(f"[crawler] Auth headers: {list(headers.keys())}")

        if self.tools.get("crawl_authenticated"):
            try:
                result = await self.tools.execute("crawl_authenticated",
                                                   url=url, headers=headers, cookies=cookies,
                                                   max_depth=max_depth, max_pages=max_pages)
            except Exception as e:
                return {"target": target, "error": f"Auth crawl failed: {e}", "endpoints": [], "forms": []}
        else:
            return await self._crawl(target, params)

        self._ingest_results(target, result)

        logger.info(f"[crawler] Auth crawl complete: {len(result.get('endpoints', []))} endpoints, "
                    f"{len(result.get('forms', []))} forms")

        self.record(action="crawl_auth", input_data={"target": target, "params": params},
                    output_data=result, success=True, target=target)
        return result

    async def _analyze_forms(self, target: str, params: dict) -> dict:
        url = self._build_url(target, params.get("port", 443))
        max_depth = params.get("max_depth", 2)
        max_pages = params.get("max_pages", 50)

        crawl_result = await self._crawl(target, {"port": params.get("port", 443), "max_depth": max_depth, "max_pages": max_pages})
        forms = crawl_result.get("forms", [])

        prompt = f"""Analyze the following forms discovered on {target} and identify which are:
1. Login forms (username/password fields)
2. Registration forms
3. Search/query forms (potential for injection)
4. File upload forms
5. Password change forms
6. API forms (AJAX/JSON submissions)

For each form, rate the attack potential (HIGH/MEDIUM/LOW).

Forms found:
{json.dumps(forms, indent=2)}

Return analysis as JSON array with: action, method, inputs, attack_potential, attack_types."""
        analysis, _ = await self.think(prompt, role="reasoning")

        self.record(action="analyze_forms", input_data={"target": target},
                    output_data={"forms": forms, "analysis": analysis}, success=bool(forms), target=target)
        return {"target": target, "forms": forms, "analysis": analysis, "total_forms": len(forms)}

    def _build_url(self, target: str, port: int = None) -> str:
        if target.startswith("http"):
            return target
        if ":" in target:
            host, p = target.split(":", 1)
            port = int(p) if p.isdigit() else port
            proto = "https" if port in (443, 8443) else "http"
            return f"{proto}://{host}:{port}"
        proto = "https" if port == 443 else "http"
        port_str = f":{port}" if port and port not in (80, 443) else ""
        return f"{proto}://{target}{port_str}"

    def _ingest_results(self, target: str, result: dict):
        endpoints = result.get("endpoints", [])
        forms = result.get("forms", [])
        js_files = result.get("js_files", [])
        ext_domains = result.get("external_domains", [])

        kg = self.kg

        for ep in endpoints:
            ep_url = ep.get("url", "")
            ep_type = ep.get("type", "page")
            ep_status = ep.get("status", 0)
            node_id = f"endpoint:{ep_url}"
            kg.add_node(node_id, "endpoint",
                        url=ep_url, type=ep_type, status=ep_status)
            kg.add_edge(f"host:{target}", node_id, "has_endpoint")

            if ep_type in ("admin", "cms_admin"):
                kg.add_node(f"finding:admin_panel:{target}", "finding",
                            type="admin_panel_exposed", url=ep_url, severity="HIGH")
                kg.add_edge(f"host:{target}", f"finding:admin_panel:{target}", "has_finding")
                self.state.add_finding("admin_panel_exposed", "HIGH", target, {"url": ep_url})

            elif ep_type in ("git_exposure", "env_exposure", "backup"):
                kg.add_node(f"finding:exposure:{target}", "finding",
                            type="sensitive_exposure", url=ep_url, severity="CRITICAL")
                kg.add_edge(f"host:{target}", f"finding:exposure:{target}", "has_finding")
                self.state.add_finding("sensitive_exposure", "CRITICAL", target, {"url": ep_url, "type": ep_type})

        for form in forms:
            form_action = form.get("action", "")
            form_method = form.get("method", "GET")
            has_password = form.get("has_password", False)
            has_upload = form.get("has_file_upload", False)
            inputs = form.get("inputs", [])

            if has_password:
                kg.add_node(f"form:login:{form_action}", "login_form",
                            action=form_action, method=form_method, inputs=inputs)
                kg.add_edge(f"host:{target}", f"form:login:{form_action}", "has_login_form")

        for js in js_files:
            kg.add_node(f"js:{js}", "js_file", url=js)
            kg.add_edge(f"host:{target}", f"js:{js}", "has_js_file")

        for ext in ext_domains:
            kg.add_node(f"external:{ext}", "external_domain", domain=ext)
            kg.add_edge(f"host:{target}", f"external:{ext}", "references")
