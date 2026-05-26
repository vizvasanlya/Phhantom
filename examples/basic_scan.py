#!/usr/bin/env python3
"""
Basic engagement example - scans a target with recon + vuln analysis only.
No exploitation, safe for authorized testing.
"""
import asyncio
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.main import load_config, register_all_tools
from src.core.llm_router import LLMRouter
from src.core.tool_registry import ToolRegistry
from src.core.knowledge_graph import KnowledgeGraph
from src.core.memory import EpisodicMemory, SemanticMemory
from src.core.state_manager import StateManager
from src.commander.orchestrator import Orchestrator
from src.agents.recon import ReconAgent
from src.agents.vuln_analyst import VulnAnalystAgent
from src.agents.reporting import ReportingAgent
from src.utils.logger import setup_logger
from src.utils.helpers import validate_target

logger = setup_logger("phantom.example")


async def main():
    if len(sys.argv) < 2:
        print("Usage: python basic_scan.py <target>")
        sys.exit(1)

    target = sys.argv[1]
    valid, _ = validate_target(target)
    if not valid:
        print(f"Invalid target: {target}")
        sys.exit(1)

    config = load_config()
    config["scope"] = config.get("scope", {})
    config["scope"]["quick"] = True
    config["export_html"] = True

    llm = LLMRouter(config)
    tools = ToolRegistry()
    register_all_tools(tools)
    kg = KnowledgeGraph()
    episodic = EpisodicMemory()
    semantic = SemanticMemory()
    state = StateManager()

    orchestrator = Orchestrator(llm, tools, kg, episodic, semantic, state, config)

    orchestrator.register_agent("recon", ReconAgent(llm, tools, kg, episodic, semantic, state, config))
    orchestrator.register_agent("vuln_analyst", VulnAnalystAgent(llm, tools, kg, episodic, semantic, state, config))
    orchestrator.register_agent("reporting", ReportingAgent(llm, tools, kg, episodic, semantic, state, config))

    print(f"\n  PHANTOM Basic Scan\n{'='*50}")
    print(f"  Target: {target}")
    print(f"  Session: {state.session_id}")
    print(f"  Tools loaded: {len(tools.list_tools())}")
    print(f"{'='*50}\n")

    report = await orchestrator.run(target, {"quick": True}, interactive=True)

    print(f"\n{'='*50}")
    print(f"  SCAN COMPLETE")
    print(f"  Findings: {len(report.get('findings', []))}")
    print(f"  Session: {state.session_id}")
    print(f"{'='*50}")

    import json
    report_path = f"/tmp/phantom_basic_{target}.json"
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"  Report: {report_path}")

    print(f"\n{'='*50}")
    print("  KNOWLEDGE GRAPH SUMMARY")
    print(kg.summary())


if __name__ == "__main__":
    asyncio.run(main())
