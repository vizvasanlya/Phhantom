import asyncio
import logging
import re
from collections import deque
from typing import List, Set, Tuple
from urllib.parse import urljoin, urlparse

from src.core.tool_registry import tool

logger = logging.getLogger("phantom.tools.crawler")


@tool(
    name="web_crawl",
    description="Recursively crawl a website to discover all pages, forms, and endpoints",
    parameters={
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "Starting URL to crawl"},
            "max_depth": {"type": "integer", "description": "Maximum crawl depth", "default": 3},
            "max_pages": {"type": "integer", "description": "Maximum pages to crawl", "default": 100},
            "allow_subdomains": {"type": "boolean", "description": "Follow links to subdomains", "default": False},
        },
        "required": ["url"],
    },
    category="crawling",
)
async def web_crawl(url: str, max_depth: int = 3, max_pages: int = 100,
                    allow_subdomains: bool = False) -> dict:
    import aiohttp
    parsed = urlparse(url)
    base_domain = parsed.netloc.lower()
    base_domain_parts = base_domain.split(".")

    visited: Set[str] = set()
    forms: List[dict] = []
    endpoints: List[dict] = []
    js_files: List[str] = []
    external_links: Set[str] = set()

    queue = deque()
    queue.append((url, 0))

    connector = aiohttp.TCPConnector(ssl=False, limit=5, limit_per_host=2)
    timeout = aiohttp.ClientTimeout(total=15)

    from bs4 import BeautifulSoup

    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        while queue and len(visited) < max_pages:
            current_url, depth = queue.popleft()
            if current_url in visited or depth > max_depth:
                continue

            visited.add(current_url)
            logger.debug(f"[crawl] {depth}/{max_depth} {current_url}")

            try:
                async with session.get(current_url, ssl=False, allow_redirects=True) as resp:
                    if resp.status not in (200, 201, 202, 204):
                        continue
                    content_type = resp.headers.get("Content-Type", "")
                    if "text/html" not in content_type and "application/json" not in content_type:
                        continue

                    body = await resp.text()

                    endpoints.append({
                        "url": current_url,
                        "status": resp.status,
                        "content_type": content_type,
                        "depth": depth,
                    })

                    soup = BeautifulSoup(body, "html.parser")

                    for form in soup.find_all("form"):
                        form_data = _parse_form(form, current_url)
                        if form_data:
                            forms.append(form_data)

                    for script in soup.find_all("script"):
                        src = script.get("src", "")
                        if src and (src.endswith(".js") or ".js?" in src):
                            js_url = urljoin(current_url, src)
                            if js_url not in js_files:
                                js_files.append(js_url)

                    for link in soup.find_all("a", href=True):
                        href = link["href"]
                        full_url = urljoin(current_url, href)
                        parsed_link = urlparse(full_url)
                        link_domain = parsed_link.netloc.lower()

                        if not full_url.startswith("http"):
                            continue

                        link_domain_parts = link_domain.split(".")
                        is_same_domain = link_domain == base_domain
                        is_subdomain = allow_subdomains and link_domain.endswith("." + ".".join(base_domain_parts[1:]))

                        if is_same_domain or is_subdomain:
                            normalized = full_url.rstrip("/").split("#")[0].split("?")[0]
                            if normalized not in visited and depth < max_depth:
                                queue.append((full_url, depth + 1))
                        else:
                            external_links.add(link_domain)

            except Exception as e:
                logger.debug(f"[crawl] Error on {current_url}: {e}")
                continue

    _classify_endpoints(endpoints)

    return {
        "start_url": url,
        "domain": base_domain,
        "pages_crawled": len(visited),
        "max_depth_reached": min(depth + 1, max_depth),
        "endpoints": endpoints,
        "forms": forms,
        "js_files": js_files,
        "external_domains": list(external_links),
        "total_endpoints": len(endpoints),
        "total_forms": len(forms),
    }


def _parse_form(form_tag, base_url: str) -> dict:
    action = form_tag.get("action", "")
    method = form_tag.get("method", "GET").upper()
    action_url = urljoin(base_url, action) if action else base_url

    inputs = []
    for inp in form_tag.find_all(["input", "textarea", "select"]):
        input_type = inp.get("type", "text")
        input_name = inp.get("name", "")
        if input_name:
            inputs.append({
                "name": input_name,
                "type": input_type,
                "required": inp.get("required") is not None,
                "maxlength": inp.get("maxlength", ""),
            })

    return {
        "action": action_url,
        "method": method,
        "inputs": inputs,
        "total_inputs": len(inputs),
        "has_file_upload": any(inp["type"] == "file" for inp in inputs),
        "has_password": any(inp["type"] == "password" for inp in inputs),
    }


def _classify_endpoints(endpoints: list):
    for ep in endpoints:
        path = urlparse(ep["url"]).path.lower()
        if path in ("/login", "/signin", "/auth"):
            ep["type"] = "login"
        elif path in ("/admin", "/dashboard", "/manage"):
            ep["type"] = "admin"
        elif path in ("/api",) or "/api/" in path:
            ep["type"] = "api"
        elif path in ("/logout", "/signout"):
            ep["type"] = "logout"
        elif path in ("/register", "/signup"):
            ep["type"] = "registration"
        elif path in ("/wp-admin", "/administrator", "/backend"):
            ep["type"] = "cms_admin"
        elif path in ("/health", "/healthz", "/status", "/ping"):
            ep["type"] = "health"
        elif path in ("/robots.txt",):
            ep["type"] = "robots"
        elif path in ("/sitemap.xml",):
            ep["type"] = "sitemap"
        elif path.endswith(".git/config") or path.endswith(".git/"):
            ep["type"] = "git_exposure"
        elif path.endswith(".env") or path.endswith(".env.example"):
            ep["type"] = "env_exposure"
        elif "/backup" in path or path.endswith(".sql") or path.endswith(".bak"):
            ep["type"] = "backup"
        elif "/upload" in path:
            ep["type"] = "upload"
        elif "/search" in path:
            ep["type"] = "search"
        else:
            ep["type"] = "page"


@tool(
    name="crawl_authenticated",
    description="Crawl a website with authentication cookies/headers",
    parameters={
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "Starting URL"},
            "headers": {"type": "object", "description": "HTTP headers (auth)", "default": {}},
            "cookies": {"type": "object", "description": "Cookies for auth session", "default": {}},
            "max_depth": {"type": "integer", "default": 3},
            "max_pages": {"type": "integer", "default": 100},
        },
        "required": ["url"],
    },
    category="crawling",
)
async def crawl_authenticated(url: str, headers: dict = None, cookies: dict = None,
                              max_depth: int = 3, max_pages: int = 100) -> dict:
    import aiohttp
    parsed = urlparse(url)
    base_domain = parsed.netloc.lower()

    visited: Set[str] = set()
    forms: List[dict] = []
    endpoints: List[dict] = []
    queue = deque([(url, 0)])

    connector = aiohttp.TCPConnector(ssl=False, limit=5)
    timeout = aiohttp.ClientTimeout(total=15)

    from bs4 import BeautifulSoup

    async with aiohttp.ClientSession(connector=connector, timeout=timeout,
                                     headers=headers or {}, cookies=cookies or {}) as session:
        while queue and len(visited) < max_pages:
            current_url, depth = queue.popleft()
            if current_url in visited or depth > max_depth:
                continue
            visited.add(current_url)

            try:
                async with session.get(current_url, ssl=False, allow_redirects=True) as resp:
                    if resp.status not in (200, 201, 202, 204, 301, 302):
                        if resp.status in (401, 403):
                            endpoints.append({"url": current_url, "status": resp.status, "type": "unauthorized", "depth": depth})
                        continue
                    body = await resp.text()
                    if "text/html" not in resp.headers.get("Content-Type", ""):
                        continue

                    endpoints.append({"url": current_url, "status": resp.status, "depth": depth})
                    soup = BeautifulSoup(body, "html.parser")

                    for form in soup.find_all("form"):
                        form_data = _parse_form(form, current_url)
                        if form_data:
                            forms.append(form_data)

                    for link in soup.find_all("a", href=True):
                        full_url = urljoin(current_url, link["href"])
                        parsed_link = urlparse(full_url)
                        if parsed_link.netloc.lower() == base_domain and full_url.startswith("http"):
                            normalized = full_url.rstrip("/").split("#")[0]
                            if normalized not in visited and depth < max_depth:
                                queue.append((full_url, depth + 1))
            except Exception as e:
                logger.debug(f"[crawl-auth] Error on {current_url}: {e}")
                continue

    _classify_endpoints(endpoints)
    return {
        "start_url": url,
        "domain": base_domain,
        "pages_crawled": len(visited),
        "endpoints": endpoints,
        "forms": forms,
        "total_endpoints": len(endpoints),
        "total_forms": len(forms),
    }
