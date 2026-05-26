import json
from typing import List, Dict
from dataclasses import dataclass, field

from src.core.llm_router import LLMRouter
from src.core.knowledge_graph import KnowledgeGraph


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

    def generate_initial_plan(self, target: str, scope: dict = None) -> List[Action]:
        actions = [
            Action(id="recon_passive_1", agent="recon", action_type="passive_recon",
                   target=target, params={"techniques": ["whois", "dns", "shodan"]}, priority=1),
            Action(id="recon_active_1", agent="recon", action_type="active_recon",
                   target=target, params={"scan_type": "quick", "ports": "top1000"}, priority=2,
                   dependencies=["recon_passive_1"]),
            Action(id="vuln_scan_1", agent="vuln_analyst", action_type="vulnerability_scan",
                   target=target, params={"scanner": "nuclei", "severity": "critical,high,medium"}, priority=3,
                   dependencies=["recon_active_1"]),
            Action(id="exploit_1", agent="exploit", action_type="exploit",
                   target=target, params={"auto_exploit": False}, priority=4,
                   dependencies=["vuln_scan_1"]),
            Action(id="evasion_check_1", agent="evasion", action_type="detect_defenses",
                   target=target, params={}, priority=2,
                   dependencies=["recon_active_1"]),
            Action(id="report_1", agent="reporting", action_type="generate_report",
                   target=target, params={"format": "html"}, priority=10,
                   dependencies=["vuln_scan_1", "exploit_1"]),
        ]

        if scope and scope.get("include_bruteforce", False):
            actions.append(
                Action(id="bruteforce_1", agent="cred_spray", action_type="brute_force",
                       target=target, params={"services": ["ssh", "ftp", "http-basic"]}, priority=5,
                       dependencies=["recon_active_1"])
            )

        self.plan = actions
        return actions

    def dynamic_replan(self, completed_action: Action, results: dict) -> List[Action]:
        new_actions = []

        if completed_action.action_type == "active_recon" and results.get("open_ports"):
            open_ports = results["open_ports"]
            web_ports = [p for p in open_ports if p in [80, 443, 8080, 8443, 3000, 5000, 9000]]
            if web_ports:
                for port in web_ports:
                    new_actions.append(Action(
                        id=f"web_recon_{port}",
                        agent="recon",
                        action_type="web_tech_detect",
                        target=f"{completed_action.target}:{port}",
                        params={"port": port},
                        priority=2,
                        dependencies=[completed_action.id],
                    ))

            db_ports = [p for p in open_ports if p in [1433, 3306, 5432, 6379, 27017]]
            if db_ports:
                new_actions.append(Action(
                    id="db_enum",
                    agent="recon",
                    action_type="database_enum",
                    target=completed_action.target,
                    params={"ports": db_ports},
                    priority=3,
                    dependencies=[completed_action.id],
                ))

        if completed_action.action_type == "vulnerability_scan" and results.get("vulnerabilities"):
            crit = [v for v in results["vulnerabilities"] if v.get("severity") == "critical"]
            if crit:
                new_actions.append(Action(
                    id=f"exploit_critical_1",
                    agent="exploit",
                    action_type="exploit",
                    target=completed_action.target,
                    params={"vulnerabilities": crit, "auto_exploit": True},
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
