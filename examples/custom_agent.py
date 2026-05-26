#!/usr/bin/env python3
"""
Example: Adding a custom cloud enumeration agent to PHANTOM.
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
from src.commander.planner import Planner, Action
from src.agents.base import BaseAgent
from src.agents.recon import ReconAgent
from src.agents.vuln_analyst import VulnAnalystAgent
from src.agents.reporting import ReportingAgent
from src.utils.logger import setup_logger

logger = setup_logger("phantom.example.custom")


class CloudEnumAgent(BaseAgent):
    def __init__(self, *args, **kwargs):
        super().__init__("cloud_enum", *args, **kwargs)

    def _get_system_context(self) -> str:
        return "You enumerate cloud resources (S3, Azure, GCP) associated with a target domain."

    async def run(self, action: Action) -> dict:
        target = action.target
        results = {"target": target, "resources": []}
        permutations = [
            target,
            f"{target}-backup",
            f"{target}-dev",
            f"{target}-staging",
            f"{target}-prod",
            f"{target}-assets",
            f"{target}-media",
        ]
        import aiohttp
        for perm in permutations:
            for provider in [
                f"https://{perm}.s3.amazonaws.com",
                f"https://{perm}.s3.us-east-1.amazonaws.com",
                f"https://{perm}.blob.core.windows.net",
                f"https://storage.googleapis.com/{perm}",
            ]:
                try:
                    async with aiohttp.ClientSession() as session:
                        async with session.get(provider, timeout=aiohttp.ClientTimeout(total=3)) as resp:
                            if resp.status not in (404, 403):
                                results["resources"].append({
                                    "url": provider,
                                    "status": resp.status,
                                    "accessible": resp.status == 200,
                                })
                except Exception:
                    pass
        success = any(r.get("accessible") for r in results["resources"])
        self.record(action="cloud_enum", input_data={"target": target},
                    output_data=results, success=success, target=target)
        return results


class CustomPlanner(Planner):
    def generate_initial_plan(self, target, scope=None):
        actions = super().generate_initial_plan(target, scope)
        actions.insert(1, Action(
            id="cloud_enum_1",
            agent="cloud_enum",
            action_type="enumerate_cloud",
            target=target,
            priority=2,
            dependencies=["recon_passive_1"],
        ))
        return actions


async def main():
    if len(sys.argv) < 2:
        print("Usage: python custom_agent.py <target>")
        sys.exit(1)

    target = sys.argv[1]
    config = load_config()
    config["export_html"] = True

    llm = LLMRouter(config)
    tools = ToolRegistry()
    register_all_tools(tools)
    kg = KnowledgeGraph()
    episodic = EpisodicMemory()
    semantic = SemanticMemory()
    state = StateManager()

    orchestrator = Orchestrator(llm, tools, kg, episodic, semantic, state, config)
    orchestrator.planner = CustomPlanner(llm, kg, config)

    orchestrator.register_agent("recon", ReconAgent(llm, tools, kg, episodic, semantic, state, config))
    orchestrator.register_agent("vuln_analyst", VulnAnalystAgent(llm, tools, kg, episodic, semantic, state, config))
    orchestrator.register_agent("reporting", ReportingAgent(llm, tools, kg, episodic, semantic, state, config))
    orchestrator.register_agent("cloud_enum", CloudEnumAgent(llm, tools, kg, episodic, semantic, state, config))

    print(f"\n  PHANTOM Custom Agent Demo\n{'='*50}")
    print(f"  Target: {target}")
    print(f"  Agents: recon, vuln_analyst, cloud_enum, reporting")
    print(f"{'='*50}\n")

    report = await orchestrator.run(target, {"quick": True}, interactive=True)

    print(f"\n{'='*50}")
    print(f"  COMPLETE")
    print(f"  Findings: {len(report.get('findings', []))}")
    print(f"  Cloud resources found: {len(report.get('cloud', []))}")
    print(f"{'='*50}")


if __name__ == "__main__":
    asyncio.run(main())
