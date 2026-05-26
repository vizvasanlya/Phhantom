import logging
from abc import ABC, abstractmethod
from typing import Any, Dict, Optional

from src.core.llm_router import LLMRouter
from src.core.tool_registry import ToolRegistry
from src.core.knowledge_graph import KnowledgeGraph
from src.core.memory import EpisodicMemory, SemanticMemory
from src.core.state_manager import StateManager
from src.core.auth_manager import AuthManager
from src.core.scope_enforcer import ScopeEnforcer
from src.commander.planner import Action

logger = logging.getLogger("phantom.agent")


class BaseAgent(ABC):
    def __init__(self, name: str, llm_router: LLMRouter, tool_registry: ToolRegistry,
                 knowledge_graph: KnowledgeGraph, episodic_memory: EpisodicMemory,
                 semantic_memory: SemanticMemory, state_manager: StateManager,
                 config: dict = None):
        self.name = name
        self.llm = llm_router
        self.tools = tool_registry
        self.kg = knowledge_graph
        self.episodic = episodic_memory
        self.semantic = semantic_memory
        self.state = state_manager
        self.config = config or {}
        self.auth_manager: Optional[AuthManager] = None
        self.scope_enforcer: Optional[ScopeEnforcer] = None

    def set_auth_manager(self, auth_manager: AuthManager):
        self.auth_manager = auth_manager

    def set_scope_enforcer(self, scope_enforcer: ScopeEnforcer):
        self.scope_enforcer = scope_enforcer

    @abstractmethod
    async def run(self, action: Action) -> Dict[str, Any]:
        pass

    async def think(self, prompt: str, context: str = "", tools: list = None, role: str = "reasoning") -> tuple:
        system_prompt = f"""You are {self.name}, a specialized penetration testing agent.
You are part of the PHANTOM automated pentest system.
{self._get_system_context()}
{context}"""

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt},
        ]

        content, tool_calls = self.llm.chat(messages, role=role, tools=tools)
        return content, tool_calls

    def _get_system_context(self) -> str:
        return ""

    def record(self, action: str, input_data: dict, output_data: dict, success: bool, target: str = ""):
        self.episodic.record_episode(self.name, action, input_data, output_data, success, target)
