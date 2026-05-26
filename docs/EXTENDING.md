# Extending PHANTOM

## Adding a New Tool

Create a new file in `src/tools/` and use the `@tool` decorator:

```python
from src.core.tool_registry import tool

@tool(
    name="whatweb_scan",
    description="Run WhatWeb for web technology fingerprinting",
    parameters={
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "Target URL"},
            "aggression": {
                "type": "string",
                "enum": ["1", "2", "3", "4"],
                "description": "Aggression level (1-4)",
            },
        },
        "required": ["url"],
    },
    category="scanning",
)
async def whatweb_scan(url: str, aggression: str = "1") -> dict:
    import asyncio
    proc = await asyncio.create_subprocess_exec(
        "whatweb", f"--aggression={aggression}", "--no-errors", url,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
    return {"url": url, "result": stdout.decode(errors="ignore")}
```

The tool auto-registers when imported in `src/main.py:register_all_tools()`.

## Adding a New Agent

### 1. Create the agent class

```python
# src/agents/cloud_enum.py
import json
import logging
from typing import Any, Dict
from src.agents.base import BaseAgent
from src.commander.planner import Action

logger = logging.getLogger("phantom.agent.cloud_enum")

class CloudEnumAgent(BaseAgent):
    def __init__(self, *args, **kwargs):
        super().__init__("cloud_enum", *args, **kwargs)

    def _get_system_context(self) -> str:
        return """
You are a cloud enumeration specialist. You discover:
- S3 buckets, Azure Blob Storage, GCP Cloud Storage
- CloudFront distributions, Azure CDN
- Open Elasticsearch, MongoDB Atlas instances

Use permutations of the target name to discover exposed cloud resources.
"""

    async def run(self, action: Action) -> Dict[str, Any]:
        if action.action_type == "enumerate_cloud":
            return await self._enumerate_cloud(action.target, action.params)
        return {"target": action.target, "error": f"Unknown action: {action.action_type}"}

    async def _enumerate_cloud(self, target: str, params: dict) -> dict:
        results = {"target": target, "buckets": [], "findings": []}
        permutations = [f"{target}", f"{target}-backup", f"{target}-dev", f"{target}-prod"]
        import aiohttp
        for perm in permutations:
            url = f"https://{perm}.s3.amazonaws.com"
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                        if resp.status != 404:
                            results["buckets"].append({"url": url, "status": resp.status})
            except Exception:
                pass
        return results
```

### 2. Register in the orchestrator

```python
# In your engagement script or in src/main.py
from src.agents.cloud_enum import CloudEnumAgent
orchestrator.register_agent("cloud_enum", CloudEnumAgent(llm, tools, kg, episodic, semantic, state, config))
```

### 3. Add planner actions

In `commander/planner.py`, add actions to `generate_initial_plan` or `dynamic_replan`:

```python
if target_type == "hostname":
    actions.append(Action(
        id="cloud_enum_1",
        agent="cloud_enum",
        action_type="enumerate_cloud",
        target=target,
        priority=2,
        dependencies=["recon_passive_1"],
    ))
```

## Adding an LLM Provider

Add a method to `src/core/llm_router.py`:

```python
def _call_groq(self, cfg: LLMConfig, messages: list, tools: list = None) -> tuple:
    from groq import Groq
    client = Groq(api_key=cfg.api_key)
    params = {
        "model": cfg.model,
        "messages": messages,
        "temperature": cfg.temperature,
        "max_tokens": cfg.max_tokens,
    }
    if tools:
        params["tools"] = tools
    resp = client.chat.completions.create(**params)
    msg = resp.choices[0].message
    return msg.content or "", msg.tool_calls or []
```

Then add the provider to the router's `chat` method:

```python
elif provider == "groq":
    return self._call_groq(cfg, messages, tools)
```

## Customizing the Planner

Override the Planner class to implement custom attack strategies:

```python
from src.commander.planner import Planner, Action

class CustomPlanner(Planner):
    def generate_initial_plan(self, target: str, scope: dict = None) -> list:
        actions = super().generate_initial_plan(target, scope)
        # Add custom actions
        actions.append(Action(
            id="custom_osint",
            agent="recon",
            action_type="github_dorking",
            target=target,
            priority=1,
        ))
        return actions

    def dynamic_replan(self, completed_action: Action, results: dict) -> list:
        new_actions = super().dynamic_replan(completed_action, results)
        # Custom re-planning logic
        if completed_action.action_type == "dns_enum":
            subdomains = results.get("records", [])
            for rec in subdomains:
                new_actions.append(Action(
                    id=f"web_recon_{rec['value']}",
                    agent="recon",
                    action_type="web_tech_detect",
                    target=rec["value"],
                    priority=2,
                    dependencies=[completed_action.id],
                ))
        return new_actions
```

## Building a Custom Engagement Pipeline

```python
import asyncio
from src.main import load_config, register_all_tools
from src.core.llm_router import LLMRouter
from src.core.tool_registry import ToolRegistry
from src.core.knowledge_graph import KnowledgeGraph
from src.core.memory import EpisodicMemory, SemanticMemory
from src.core.state_manager import StateManager
from src.commander.orchestrator import Orchestrator
from src.commander.planner import Planner, Action
from src.agents.recon import ReconAgent
from src.agents.vuln_analyst import VulnAnalystAgent
from src.agents.reporting import ReportingAgent

async def custom_pipeline(targets: list):
    config = load_config()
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

    for target in targets:
        print(f"\n{'='*60}\nEngaging: {target}\n{'='*60}")
        report = await orchestrator.run(target, {"quick": True})
        print(f"Findings: {len(report.get('findings', []))}")

asyncio.run(custom_pipeline(["target1.com", "target2.com"]))
```
