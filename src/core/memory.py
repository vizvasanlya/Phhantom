import json
import os
import sqlite3
from datetime import datetime
from typing import Any, Dict, List, Optional


class EpisodicMemory:
    def __init__(self, db_path: str = None):
        self.db_path = db_path or os.path.expanduser("~/.phantom/memory.db")
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS episodes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent TEXT,
                    action TEXT,
                    input TEXT,
                    output TEXT,
                    success INTEGER,
                    target TEXT,
                    timestamp TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT,
                    finding_type TEXT,
                    severity TEXT,
                    detail TEXT,
                    timestamp TEXT
                )
            """)
            conn.commit()

    def record_episode(self, agent: str, action: str, input_data: dict,
                       output_data: dict, success: bool, target: str = ""):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO episodes (agent, action, input, output, success, target, timestamp) VALUES (?,?,?,?,?,?,?)",
                (agent, action, json.dumps(input_data), json.dumps(output_data),
                 int(success), target, datetime.utcnow().isoformat())
            )
            conn.commit()

    def record_finding(self, target: str, finding_type: str, severity: str, detail: dict):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO findings (target, finding_type, severity, detail, timestamp) VALUES (?,?,?,?,?)",
                (target, finding_type, severity, json.dumps(detail), datetime.utcnow().isoformat())
            )
            conn.commit()

    def get_recent_episodes(self, target: str = None, agent: str = None, limit: int = 50) -> List[dict]:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            query = "SELECT * FROM episodes WHERE 1=1"
            params = []
            if target:
                query += " AND target = ?"
                params.append(target)
            if agent:
                query += " AND agent = ?"
                params.append(agent)
            query += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            rows = conn.execute(query, params).fetchall()
            results = []
            for r in rows:
                d = dict(r)
                d["input"] = json.loads(d["input"])
                d["output"] = json.loads(d["output"])
                results.append(d)
            return results

    def get_findings(self, target: str = None, severity: str = None) -> List[dict]:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            query = "SELECT * FROM findings WHERE 1=1"
            params = []
            if target:
                query += " AND target = ?"
                params.append(target)
            if severity:
                query += " AND severity = ?"
                params.append(severity)
            query += " ORDER BY id DESC"
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]


class SemanticMemory:
    def __init__(self):
        self.knowledge: Dict[str, Any] = {}

    def store(self, key: str, value: Any):
        self.knowledge[key] = {
            "value": value,
            "timestamp": datetime.utcnow().isoformat(),
        }

    def recall(self, key: str) -> Optional[Any]:
        entry = self.knowledge.get(key)
        return entry["value"] if entry else None

    def search(self, query: str) -> List[Dict]:
        results = []
        q = query.lower()
        for key, entry in self.knowledge.items():
            if q in key.lower():
                results.append({"key": key, **entry})
        return results

    def load_technique_kb(self):
        techniques = {
            "port_scanning": "Use Nmap for port scanning. Start with -sS -sV -O for stealth + version + OS.",
            "web_recon": "Use WhatWeb, Wappalyzer, and Nuclei for web tech detection and vuln scanning.",
            "brute_force": "Use Hydra for online brute-force. Target SSH, FTP, HTTP forms, RDP.",
            "sql_injection": "Use SQLMap for automated SQL injection detection and exploitation.",
            "smb_enum": "Use enum4linux, smbclient, and CrackMapExec for SMB enumeration.",
            "waf_bypass": "Use proxy rotation, rate limiting, and payload mutation to bypass WAF.",
            "pivoting": "Use Chisel or SSH tunneling for lateral movement after initial foothold.",
            "privilege_escalation": "Use LinPEAS/WinPEAS for automated privilege escalation checks.",
            "password_spray": "Use Hydra or Crowbar with common passwords against multiple accounts.",
            "subdomain_enum": "Use Sublist3r, Amass, or DNS brute-force for subdomain discovery.",
        }
        for key, val in techniques.items():
            self.store(key, val)
