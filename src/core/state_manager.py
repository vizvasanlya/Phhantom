import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional
from enum import Enum


class Phase(Enum):
    INIT = "init"
    RECON = "recon"
    VULN_SCAN = "vuln_scan"
    EXPLOITATION = "exploitation"
    POST_EXPLOIT = "post_exploit"
    REPORTING = "reporting"
    COMPLETE = "complete"


class StateManager:
    def __init__(self, session_id: str = None, state_dir: str = None):
        self.session_id = session_id or datetime.utcnow().strftime("phantom_%Y%m%d_%H%M%S")
        self.state_dir = state_dir or os.path.expanduser("~/.phantom/sessions")
        os.makedirs(self.state_dir, exist_ok=True)
        self.state = {
            "session_id": self.session_id,
            "target": "",
            "scope": {},
            "phase": Phase.INIT.value,
            "completed_actions": [],
            "failed_actions": [],
            "findings": [],
            "active_pivots": [],
            "current_credentials": [],
            "agent_states": {},
            "created_at": datetime.utcnow().isoformat(),
            "updated_at": datetime.utcnow().isoformat(),
        }
        self._load()

    @property
    def state_path(self) -> str:
        return os.path.join(self.state_dir, f"{self.session_id}.json")

    def _load(self):
        if os.path.exists(self.state_path):
            try:
                with open(self.state_path) as f:
                    saved = json.load(f)
                    self.state.update(saved)
            except (json.JSONDecodeError, IOError):
                pass

    def save(self):
        self.state["updated_at"] = datetime.utcnow().isoformat()
        with open(self.state_path, "w") as f:
            json.dump(self.state, f, indent=2)

    def get(self, key: str, default=None):
        return self.state.get(key, default)

    def set(self, key: str, value: Any):
        self.state[key] = value
        self.save()

    def update_phase(self, phase: Phase):
        self.state["phase"] = phase.value
        self.save()

    def record_action(self, action: str, agent: str, success: bool, detail: dict = None):
        entry = {
            "action": action,
            "agent": agent,
            "success": success,
            "detail": detail or {},
            "timestamp": datetime.utcnow().isoformat(),
        }
        if success:
            self.state["completed_actions"].append(entry)
        else:
            self.state["failed_actions"].append(entry)
        self.save()

    def add_finding(self, finding_type: str, severity: str, target: str, detail: dict):
        finding = {
            "type": finding_type,
            "severity": severity,
            "target": target,
            "detail": detail,
            "timestamp": datetime.utcnow().isoformat(),
        }
        self.state["findings"].append(finding)
        self.save()

    def add_credential(self, service: str, username: str, password: str, target: str):
        cred = {
            "service": service,
            "username": username,
            "password": password,
            "target": target,
            "timestamp": datetime.utcnow().isoformat(),
        }
        self.state["current_credentials"].append(cred)
        self.save()

    def add_pivot(self, pivot_host: str, access_type: str, command: str):
        pivot = {
            "host": pivot_host,
            "access_type": access_type,
            "command": command,
            "timestamp": datetime.utcnow().isoformat(),
        }
        self.state["active_pivots"].append(pivot)
        self.save()

    def set_agent_state(self, agent_name: str, state: dict):
        self.state["agent_states"][agent_name] = state
        self.save()

    def summary(self) -> str:
        s = self.state
        lines = [
            f"Session: {s['session_id']}",
            f"Target: {s['target']}",
            f"Phase: {s['phase']}",
            f"Completed Actions: {len(s['completed_actions'])}",
            f"Failed Actions: {len(s['failed_actions'])}",
            f"Findings: {len(s['findings'])}",
            f"Credentials: {len(s['current_credentials'])}",
            f"Active Pivots: {len(s['active_pivots'])}",
        ]
        return "\n".join(lines)

    def actions_remaining(self, target: str) -> List[str]:
        completed = {a["action"] for a in self.state["completed_actions"] if a.get("detail", {}).get("target") == target}
        all_actions = {
            "nmap_scan", "nuclei_scan", "dirbuster", "dns_enum",
            "vuln_analysis", "exploit_attempt", "brute_force",
            "service_enum", "web_recon", "port_scan",
        }
        return list(all_actions - completed)
