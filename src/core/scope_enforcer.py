import ipaddress
import re
import logging
from typing import List, Optional, Tuple
from urllib.parse import urlparse

logger = logging.getLogger("phantom.scope")


class ScopeEnforcer:
    def __init__(self, config: dict = None):
        self.config = config or {}
        scope = self.config.get("scope", {})
        self.allowed_domains = set(scope.get("allowed_domains", []))
        self.allowed_cidrs = [ipaddress.ip_network(c) for c in scope.get("allowed_cidrs", [])]
        self.excluded_domains = set(scope.get("excluded_domains", []))
        self.excluded_ips = set(scope.get("excluded_ips", []))
        self.allowed_ports = set(scope.get("allowed_ports", [])) or set(
            [21, 22, 23, 25, 53, 80, 443, 445, 139, 389, 1433, 3306,
             3389, 5432, 6379, 8080, 8443, 9000, 9090, 27017]
        )
        self.crawl_max_depth = scope.get("crawl_max_depth", 3)
        self.crawl_max_pages = scope.get("crawl_max_pages", 100)
        self.strict_mode = scope.get("strict_mode", False)
        self.logged_blocks = set()

    def is_in_scope(self, target: str, target_type: str = "auto") -> Tuple[bool, str]:
        if target_type == "auto":
            target_type = self._detect_type(target)

        if self._is_explicitly_excluded(target, target_type):
            return False, f"Target {target} is in exclusion list"

        if self.strict_mode:
            return self._check_strict(target, target_type)

        return True, ""

    def _detect_type(self, target: str) -> str:
        try:
            ipaddress.ip_address(target)
            return "ip"
        except ValueError:
            pass
        try:
            ipaddress.ip_network(target, strict=False)
            return "cidr"
        except ValueError:
            pass
        if re.match(r'^[a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', target):
            return "hostname"
        if target.startswith("http"):
            return "url"
        return "unknown"

    def _is_explicitly_excluded(self, target: str, target_type: str) -> bool:
        if target_type == "hostname":
            domain = target.lower()
            for excl in self.excluded_domains:
                excl_lower = excl.lower()
                if domain == excl_lower or domain.endswith("." + excl_lower):
                    return True
            if self.allowed_domains:
                return not any(
                    domain == ad.lower() or domain.endswith("." + ad.lower())
                    for ad in self.allowed_domains
                )
        if target_type == "ip":
            if target in self.excluded_ips:
                return True
            if self.allowed_cidrs:
                try:
                    ip = ipaddress.ip_address(target)
                    return not any(ip in cidr for cidr in self.allowed_cidrs)
                except ValueError:
                    pass
        return False

    def _check_strict(self, target: str, target_type: str) -> Tuple[bool, str]:
        if target_type == "hostname":
            domain = target.lower()
            if self.allowed_domains:
                for ad in self.allowed_domains:
                    ad = ad.lower()
                    if domain == ad or domain.endswith("." + ad):
                        return True, ""
                return False, f"Domain {domain} not in allowed_domains"
        if target_type == "ip":
            if self.allowed_cidrs:
                try:
                    ip = ipaddress.ip_address(target)
                    for cidr in self.allowed_cidrs:
                        if ip in cidr:
                            return True, ""
                    return False, f"IP {target} not in any allowed_cidrs"
                except ValueError:
                    pass
        return True, ""

    def filter_targets(self, targets: List[str]) -> List[str]:
        in_scope = []
        for t in targets:
            ok, _ = self.is_in_scope(t)
            if ok:
                in_scope.append(t)
            elif t not in self.logged_blocks:
                logger.info(f"[scope] Excluded out-of-scope target: {t}")
                self.logged_blocks.add(t)
        return in_scope

    def filter_actions(self, actions: list) -> list:
        filtered = []
        for action in actions:
            ok, reason = self.is_in_scope(action.target)
            if ok:
                filtered.append(action)
            elif action.id not in self.logged_blocks:
                logger.info(f"[scope] Blocked action {action.id} -> {action.target}: {reason}")
                self.logged_blocks.add(action.id)
        return filtered

    def filter_findings(self, findings: list) -> list:
        filtered = []
        for finding in findings:
            target = finding.get("target", "")
            ok, _ = self.is_in_scope(target)
            if ok:
                filtered.append(finding)
        return filtered

    def is_port_allowed(self, port: int) -> bool:
        if not self.allowed_ports:
            return True
        return port in self.allowed_ports

    def normalize_url(self, url: str) -> str:
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}" if parsed.path else url

    def get_crawl_config(self) -> dict:
        return {
            "max_depth": self.crawl_max_depth,
            "max_pages": self.crawl_max_pages,
        }

    def summarize(self) -> str:
        parts = ["Scope Enforcer:"]
        if self.allowed_domains:
            parts.append(f"  Allowed domains: {', '.join(self.allowed_domains)}")
        if self.allowed_cidrs:
            parts.append(f"  Allowed CIDRs: {', '.join(str(c) for c in self.allowed_cidrs)}")
        if self.excluded_domains:
            parts.append(f"  Excluded domains: {', '.join(self.excluded_domains)}")
        if self.excluded_ips:
            parts.append(f"  Excluded IPs: {', '.join(self.excluded_ips)}")
        parts.append(f"  Strict mode: {self.strict_mode}")
        parts.append(f"  Crawl max depth: {self.crawl_max_depth}, max pages: {self.crawl_max_pages}")
        return "\n".join(parts)
