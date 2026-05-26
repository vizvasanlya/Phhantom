"""Verify all modules import correctly."""


def test_core_imports():
    from src.core.llm_router import LLMRouter, LLMConfig
    from src.core.tool_registry import ToolRegistry, Tool, tool
    from src.core.knowledge_graph import KnowledgeGraph, Node, Edge
    from src.core.memory import EpisodicMemory, SemanticMemory
    from src.core.state_manager import StateManager, Phase
    assert all([LLMRouter, LLMConfig, ToolRegistry, Tool, tool, KnowledgeGraph, Node, Edge,
                 EpisodicMemory, SemanticMemory, StateManager, Phase])


def test_commander_imports():
    from src.commander.planner import Planner, Action
    from src.commander.orchestrator import Orchestrator
    assert all([Planner, Action, Orchestrator])


def test_agents_imports():
    from src.agents.base import BaseAgent
    from src.agents.recon import ReconAgent
    from src.agents.vuln_analyst import VulnAnalystAgent
    from src.agents.exploit import ExploitAgent
    from src.agents.evasion import EvasionAgent
    from src.agents.reporting import ReportingAgent
    assert all([BaseAgent, ReconAgent, VulnAnalystAgent, ExploitAgent, EvasionAgent,
                 ReportingAgent])


def test_tools_imports():
    from src.tools.nmap_wrapper import nmap_scan
    from src.tools.nuclei_wrapper import nuclei_scan
    from src.tools.metasploit_wrapper import metasploit_check, searchsploit_search
    from src.tools.hydra_wrapper import hydra_brute
    from src.tools.shodan_wrapper import shodan_host
    assert all([nmap_scan, nuclei_scan, metasploit_check, searchsploit_search,
                 hydra_brute, shodan_host])


def test_utils_imports():
    from src.utils.logger import setup_logger, get_logger
    from src.utils.helpers import validate_target, resolve_hostname, sanitize_filename, check_tool_available
    assert all([setup_logger, get_logger, validate_target, resolve_hostname,
                 sanitize_filename, check_tool_available])


def test_knowledge_graph():
    kg = KnowledgeGraph()
    kg.add_node("host:1.2.3.4", "host", ip="1.2.3.4", os="Linux")
    kg.add_node("port:1.2.3.4:80", "port", port=80)
    kg.add_edge("host:1.2.3.4", "port:1.2.3.4:80", "has_port")

    assert kg.get_node("host:1.2.3.4") is not None
    assert len(kg.get_nodes_by_type("host")) == 1
    assert len(kg.get_neighbors("host:1.2.3.4")) == 1

    kg.add_node("vuln:vuln1", "vulnerability", name="CVE-2024-1234", severity="critical")
    kg.add_edge("host:1.2.3.4", "vuln:vuln1", "has_vulnerability")
    assert len(kg.get_attack_paths("host", "vulnerability")) == 1


def test_tool_registry():
    registry = ToolRegistry()

    @tool(name="test_tool", description="A test tool", parameters={"type": "object", "properties": {}}, category="test")
    async def test_fn(param: str = "default") -> dict:
        return {"result": param}

    from src.core.tool_registry import Tool
    tool_obj = Tool(
        name="test_tool",
        description="A test tool",
        handler=test_fn,
        parameters={"type": "object", "properties": {}},
        category="test",
    )
    registry.register(tool_obj)
    assert registry.get("test_tool") is not None
    assert len(registry.list_tools()) == 1
    assert len(registry.to_openai_tools()) == 1


def test_state_manager():
    import tempfile
    import os
    with tempfile.TemporaryDirectory() as tmp:
        state = StateManager(state_dir=tmp)
        assert state.get("phase") == "init"
        state.add_finding("test", "HIGH", "1.2.3.4", {"detail": "test finding"})
        assert len(state.get("findings", [])) == 1
        state.add_credential("ssh", "root", "toor", "1.2.3.4")
        assert len(state.get("current_credentials", [])) == 1
        assert "Session:" in state.summary()


def test_validator():
    from src.utils.helpers import validate_target
    assert validate_target("1.2.3.4") == (True, "ip")
    assert validate_target("example.com") == (True, "hostname")
    assert validate_target("10.0.0.0/24") == (True, "cidr")
    assert validate_target("not_a_valid_target!!!") == (False, "invalid")


def test_sanitize_filename():
    from src.utils.helpers import sanitize_filename
    assert sanitize_filename("test.com") == "test.com"
    assert ".." not in sanitize_filename("../../../etc/passwd")
