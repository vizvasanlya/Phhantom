import asyncio
import logging
from typing import Dict, Optional
from datetime import datetime

from src.core.llm_router import LLMRouter
from src.core.tool_registry import ToolRegistry
from src.core.knowledge_graph import KnowledgeGraph
from src.core.memory import EpisodicMemory, SemanticMemory
from src.core.state_manager import StateManager, Phase
from src.core.auth_manager import AuthManager
from src.core.scope_enforcer import ScopeEnforcer
from src.commander.planner import Planner, Action

logger = logging.getLogger("phantom.orchestrator")


class Orchestrator:
    def __init__(self, llm_router: LLMRouter, tool_registry: ToolRegistry,
                 knowledge_graph: KnowledgeGraph, episodic_memory: EpisodicMemory,
                 semantic_memory: SemanticMemory, state_manager: StateManager,
                 auth_manager: AuthManager, scope_enforcer: ScopeEnforcer,
                 config: dict = None):
        self.llm = llm_router
        self.tools = tool_registry
        self.kg = knowledge_graph
        self.episodic = episodic_memory
        self.semantic = semantic_memory
        self.state = state_manager
        self.auth = auth_manager
        self.scope = scope_enforcer
        self.config = config or {}
        self.planner = Planner(llm_router, knowledge_graph, config)
        self.agents = {}
        self.running = False

    def register_agent(self, name: str, agent_instance):
        agent_instance.set_auth_manager(self.auth)
        agent_instance.set_scope_enforcer(self.scope)
        self.agents[name] = agent_instance

    async def run(self, target: str, scope_config: dict = None, interactive: bool = True):
        logger.info(f"Starting PHANTOM engagement against: {target}")
        self.running = True
        self.state.set("target", target)
        self.state.set("scope", scope_config or {})
        self.state.update_phase(Phase.INIT)

        in_scope, reason = self.scope.is_in_scope(target)
        if not in_scope:
            logger.error(f"Target {target} is out of scope: {reason}")
            return {"error": f"Target out of scope: {reason}"}

        self.semantic.load_technique_kb()

        self.planner.generate_initial_plan(target, scope_config)
        logger.info(f"Initial plan generated:\n{self.planner.summarize()}")

        self.state.update_phase(Phase.RECON)

        if interactive and not self.auth.has_auth(target):
            if not scope_config or not scope_config.get("skip_auth_prompt", False):
                self.auth.prompt_for_credentials(target, interactive)

        if self.auth.has_auth(target) and self.auth.get_auth_type(target) == "form_login":
            login_success = await self.auth.login(target)
            if login_success:
                logger.info(f"Authenticated to {target}")
                self.kg.add_node(f"auth:{target}", "auth_session", type="authenticated")
                self.kg.add_edge(f"target:{target}", f"auth:{target}", "has_auth")
            else:
                logger.warning(f"Login failed for {target}, continuing unauthenticated")

        while self.running:
            ready_actions = self.planner.get_ready_actions()

            ready_actions = self.scope.filter_actions(ready_actions)

            if not ready_actions:
                pending = [a for a in self.planner.plan if a.status == "pending"]
                if not pending:
                    logger.info("All actions complete. Generating final report.")
                    break
                logger.debug(f"No ready actions, waiting... ({len(pending)} pending/blocked)")
                await asyncio.sleep(1)
                continue

            tasks = []
            for action in ready_actions:
                task = self._execute_action(action, interactive)
                tasks.append(task)

            results = await asyncio.gather(*tasks, return_exceptions=True)

            for action, result in zip(ready_actions, results):
                if isinstance(result, Exception):
                    logger.error(f"Action {action.id} failed with error: {result}")
                    action.status = "failed"
                    self.state.record_action(action.id, action.agent, False, {"error": str(result)})
                else:
                    findings_in_result = result.get("findings", []) if isinstance(result, dict) else []
                    if findings_in_result:
                        result["findings"] = self.scope.filter_findings(findings_in_result)

                    action.status = "completed"
                    self.state.record_action(action.id, action.agent, True, result)

                    new_actions = self.planner.dynamic_replan(action, result)
                    if new_actions:
                        new_actions = self.scope.filter_actions(new_actions)
                        logger.info(f"Dynamic re-plan generated {len(new_actions)} new actions")
                        logger.info(self.planner.summarize())

        self.state.update_phase(Phase.REPORTING)
        report = await self._generate_final_report(target)
        self.state.update_phase(Phase.COMPLETE)
        self.running = False
        self.auth.close()
        return report

    async def _execute_action(self, action: Action, interactive: bool) -> dict:
        logger.info(f"Executing: [{action.agent}] {action.action_type} on {action.target}")

        in_scope, reason = self.scope.is_in_scope(action.target)
        if not in_scope:
            logger.warning(f"Action {action.id} skipped: {reason}")
            return {"skipped": True, "reason": reason}

        action.status = "running"

        agent = self.agents.get(action.agent)
        if not agent:
            raise ValueError(f"Agent '{action.agent}' not registered")

        result = await agent.run(action)
        await asyncio.sleep(0.5)
        return result

    async def _generate_final_report(self, target: str) -> dict:
        findings = self.state.get("findings", [])
        findings = self.scope.filter_findings(findings)
        completed = self.state.get("completed_actions", [])
        creds = self.state.get("current_credentials", [])

        scope_summary = self.scope.summarize()
        auth_summary = self.auth.summarize()
        kg_summary = self.kg.summary()

        report_prompt = f"""You are a penetration testing report generator. Create an executive report for the engagement against {target}.

Scope:
{scope_summary}

Authentication:
{auth_summary}

Findings ({len(findings)}):
{chr(10).join(f"- [{f.get('severity','info').upper()}] {f.get('type','')} on {f.get('target','')}: {f.get('detail',{})}" for f in findings)}

Actions completed: {len(completed)}
Credentials obtained: {len(creds)}

Knowledge Graph:
{kg_summary}
"""

        content, _ = self.llm.chat(
            messages=[
                {"role": "system", "content": "You are an expert penetration testing report writer. Generate clear, actionable reports with executive summary, technical findings, and remediation steps."},
                {"role": "user", "content": report_prompt}
            ],
            role="reporting"
        )

        report = {
            "target": target,
            "timestamp": datetime.utcnow().isoformat(),
            "summary": self.state.summary(),
            "narrative": content,
            "findings": findings,
            "credentials": creds,
            "scope": scope_summary,
            "auth": auth_summary,
        }

        self.state.set("final_report", report)
        return report

    def stop(self):
        self.running = False
        self.auth.close()
        logger.info("Orchestrator stopping...")
