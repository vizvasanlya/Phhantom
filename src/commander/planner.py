import json
import logging
from typing import List, Dict, Optional
from dataclasses import dataclass, field

from src.core.llm_router import LLMRouter
from src.core.knowledge_graph import KnowledgeGraph

logger = logging.getLogger("phantom.planner")


@dataclass
class Action:
    id: str
    agent: str
    action_type: str
    target: str
    params: dict = field(default_factory=dict)
    dependencies: list = field(default_factory=list)
    priority: int = 5
    status: str = "pending"  # pending, running, completed, failed, blocked

    def to_dict(self):
        return {
            "id": self.id,
            "agent": self.agent,
            "action_type": self.action_type,
            "target": self.target,
            "params": self.params,
            "dependencies": self.dependencies,
            "priority": self.priority,
            "status": self.status,
        }


class Planner:
    def __init__(self, llm_router: LLMRouter, knowledge_graph: KnowledgeGraph, config: dict = None):
        self.llm = llm_router
        self.kg = knowledge_graph
        self.config = config or {}
        self.plan: List[Action] = []
        self.max_parallel = self.config.get("max_parallel_actions", 3)
        self._pivoted_targets: set = set()
        self._action_counter = 0

    def _next_id(self, prefix: str = "act") -> str:
        self._action_counter += 1
        return f"{prefix}_{self._action_counter}"

    def generate_initial_plan(self, target: str, scope: dict = None) -> List[Action]:
        passive = Action(id=self._next_id("recon_passive"), agent="recon", action_type="passive_recon",
                         target=target, params={"techniques": ["whois", "dns", "shodan", "ct_logs"]}, priority=1)
        active = Action(id=self._next_id("recon_active"), agent="recon", action_type="active_recon",
                        target=target, params={"scan_type": "quick", "ports": "top1000"}, priority=2,
                        dependencies=[passive.id])
        evasion = Action(id=self._next_id("evasion_check"), agent="evasion", action_type="detect_defenses",
                         target=target, params={}, priority=2, dependencies=[active.id])
        crawl = Action(id=self._next_id("web_crawl"), agent="crawler", action_type="web_crawl",
                       target=target, params={"max_depth": 3, "max_pages": 100}, priority=2,
                       dependencies=[active.id])
        vuln = Action(id=self._next_id("vuln_scan"), agent="vuln_analyst", action_type="vulnerability_scan",
                      target=target, params={"scanner": "nuclei", "severity": "critical,high,medium"}, priority=3,
                      dependencies=[active.id])
        exploit = Action(id=self._next_id("exploit"), agent="exploit", action_type="exploit",
                         target=target, params={"auto_exploit": False}, priority=4,
                         dependencies=[vuln.id])
        report = Action(id=self._next_id("report"), agent="reporting", action_type="generate_report",
                        target=target, params={"format": "html"}, priority=10,
                        dependencies=[vuln.id, exploit.id])

        actions = [passive, active, evasion, crawl, vuln, exploit, report]

        if scope and scope.get("include_bruteforce", False):
            actions.append(
                Action(id=self._next_id("bruteforce"), agent="cred_spray", action_type="brute_force",
                       target=target, params={"services": ["ssh", "ftp", "http-basic"]}, priority=5,
                       dependencies=[active.id])
            )

        self.plan = actions
        return actions

    def dynamic_replan(self, completed_action: Action, results: dict) -> List[Action]:
        new_actions = []
        target = completed_action.target
        base_target = target.split(":")[0]  # strip port suffix if present

        # --- Auto-pivot: discovered subdomains → new host targets ---
        if completed_action.action_type in ("passive_recon", "dns_enum") and results.get("records"):
            for record in results.get("records", []):
                if record.get("type") == "A":
                    subdomain = record.get("name", "")
                    ip = record.get("value", "")
                    if subdomain and subdomain not in self._pivoted_targets and ip:
                        self._pivoted_targets.add(subdomain)
                        new_actions.append(Action(
                            id=self._next_id("pivot_recon"),
                            agent="recon", action_type="active_recon",
                            target=subdomain,
                            params={"scan_type": "quick", "ports": "top1000", "pivoted_from": target},
                            priority=2,
                            dependencies=[completed_action.id],
                        ))
                        logger.info(f"[planner] Auto-pivot: discovered subdomain {subdomain} ({ip})")

        # --- Auto-pivot: CT log subdomains → host targets ---
        if completed_action.action_type == "passive_recon" and results.get("ct_logs"):
            for ct_sub in results.get("ct_logs", []):
                if ct_sub not in self._pivoted_targets:
                    self._pivoted_targets.add(ct_sub)
                    new_actions.append(Action(
                        id=self._next_id("pivot_ct"),
                        agent="recon", action_type="active_recon",
                        target=ct_sub,
                        params={"scan_type": "quick", "ports": "top1000", "source": "ct_logs"},
                        priority=2,
                        dependencies=[completed_action.id],
                    ))
                    logger.info(f"[planner] Auto-pivot: CT log subdomain {ct_sub}")

        # --- Active recon results: port-based actions ---
        if completed_action.action_type == "active_recon" and results.get("open_ports"):
            open_ports = results["open_ports"]
            web_ports = [p for p in open_ports if p in [80, 443, 8080, 8443, 3000, 5000, 9000, 9090]]
            for port in web_ports:
                new_actions.append(Action(
                    id=self._next_id("web_recon"),
                    agent="recon", action_type="web_tech_detect",
                    target=f"{base_target}:{port}",
                    params={"port": port},
                    priority=2,
                    dependencies=[completed_action.id],
                ))
                new_actions.append(Action(
                    id=self._next_id("crawl_port"),
                    agent="crawler", action_type="web_crawl",
                    target=f"{base_target}:{port}",
                    params={"port": port, "max_depth": 2, "max_pages": 50},
                    priority=2,
                    dependencies=[completed_action.id],
                ))

            db_ports = [p for p in open_ports if p in [1433, 3306, 5432, 6379, 27017]]
            if db_ports:
                new_actions.append(Action(
                    id=self._next_id("db_enum"), agent="recon",
                    action_type="database_enum", target=base_target,
                    params={"ports": db_ports}, priority=3,
                    dependencies=[completed_action.id],
                ))

        # --- Web crawl results: new endpoints + form analysis ---
        if completed_action.action_type == "web_crawl" and results.get("endpoints"):
            endpoints = results.get("endpoints", [])
            forms = results.get("forms", [])
            sensitive = [ep for ep in endpoints if ep.get("type") in ("login", "admin", "cms_admin", "upload", "api")]
            login_forms = [f for f in forms if f.get("has_password", False)]

            if login_forms and not any(a.action_type == "crawl_auth" for a in self.plan if a.status == "pending"):
                new_actions.append(Action(
                    id=self._next_id("crawl_auth"),
                    agent="crawler", action_type="crawl_auth",
                    target=base_target,
                    params={"port": results.get("start_url", "").split(":")[-1] if ":" in results.get("start_url", "") else 443},
                    priority=3,
                    dependencies=[completed_action.id],
                ))
                logger.info(f"[planner] Login forms found, scheduling authenticated crawl")

            if sensitive:
                for ep in sensitive[:5]:
                    new_actions.append(Action(
                        id=self._next_id("analyze_ep"),
                        agent="crawler", action_type="analyze_forms",
                        target=base_target,
                        params={"endpoint_url": ep.get("url", "")},
                        priority=3,
                        dependencies=[completed_action.id],
                    ))

        # --- Vulnerability scan results: critical-focused exploitation ---
        if completed_action.action_type == "vulnerability_scan" and results.get("vulnerabilities"):
            crit = [v for v in results["vulnerabilities"] if v.get("severity") == "critical"]
            if crit:
                new_actions.append(Action(
                    id=self._next_id("exploit_critical"),
                    agent="exploit", action_type="exploit",
                    target=base_target,
                    params={"vulnerabilities": crit, "auto_exploit": False},
                    priority=4,
                    dependencies=[completed_action.id],
                ))

        self.plan.extend(new_actions)
        return new_actions

    def get_ready_actions(self) -> List[Action]:
        completed_ids = {a.id for a in self.plan if a.status == "completed"}
        failed_ids = {a.id for a in self.plan if a.status == "failed"}
        resolved = completed_ids | failed_ids

        ready = []
        for action in self.plan:
            if action.status != "pending":
                continue
            deps_resolved = all(d in resolved for d in action.dependencies)
            if deps_resolved:
                ready.append(action)

        ready.sort(key=lambda a: a.priority)
        return ready[:self.max_parallel]

    def to_json(self) -> str:
        return json.dumps([a.to_dict() for a in self.plan], indent=2)

    def summarize(self) -> str:
        lines = ["Attack Plan:"]
        for a in sorted(self.plan, key=lambda x: (x.priority, x.id)):
            dep_str = f" [after: {', '.join(a.dependencies)}]" if a.dependencies else ""
            lines.append(f"  [{a.status}] {a.agent}: {a.action_type} -> {a.target}{dep_str}")
        return "\n".join(lines)
