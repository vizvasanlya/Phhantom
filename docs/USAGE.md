# Usage

## CLI

### Basic Scan

```bash
# Full engagement against a domain
phantom scan example.com

# Against an IP
phantom scan 192.168.1.1

# Against a CIDR range
phantom scan 10.0.0.0/24
```

### Options

| Flag | Description |
|------|-------------|
| `-c, --config FILE` | Path to custom config file |
| `--session-id ID` | Resume a previous session |
| `--no-interactive` | Run without human prompts |
| `--quick` | Quick mode (recon + basic vuln scan only) |
| `--export-html` | Export final report as HTML |
| `-v, --verbose` | Verbose logging |
| `--version` | Show version |

### Quick Mode

```bash
# Fast recon + basic vulnerability scan (no exploitation)
phantom scan target.com --quick
```

### Resume a Session

```bash
# Find your session ID
ls ~/.phantom/sessions/

# Resume
phantom scan target.com --session-id phantom_20250101_120000
```

## Programmatic Usage (Python API)

```python
import asyncio
from src.main import load_config, register_all_tools
from src.core.llm_router import LLMRouter
from src.core.tool_registry import ToolRegistry
from src.core.knowledge_graph import KnowledgeGraph
from src.core.memory import EpisodicMemory, SemanticMemory
from src.core.state_manager import StateManager
from src.commander.orchestrator import Orchestrator
from src.agents.recon import ReconAgent
from src.agents.vuln_analyst import VulnAnalystAgent
from src.agents.exploit import ExploitAgent
from src.agents.evasion import EvasionAgent
from src.agents.reporting import ReportingAgent

async def custom_engagement():
    config = load_config()

    llm = LLMRouter(config)
    tools = ToolRegistry()
    register_all_tools(tools)
    kg = KnowledgeGraph()
    episodic = EpisodicMemory()
    semantic = SemanticMemory()
    state = StateManager()

    orchestrator = Orchestrator(llm, tools, kg, episodic, semantic, state, config)

    # Register only the agents you need
    orchestrator.register_agent("recon", ReconAgent(llm, tools, kg, episodic, semantic, state, config))
    orchestrator.register_agent("vuln_analyst", VulnAnalystAgent(llm, tools, kg, episodic, semantic, state, config))
    orchestrator.register_agent("reporting", ReportingAgent(llm, tools, kg, episodic, semantic, state, config))

    report = await orchestrator.run("target.com", {"quick": True})
    print(report["narrative"])

asyncio.run(custom_engagement())
```

## Custom Scan with Specific Scope

```yaml
# config/scope.yml
scope:
  include_bruteforce: true
  max_hosts: 5
  safe_mode: true
  ports:
    - 22
    - 80
    - 443
    - 8080

agents:
  exploit:
    auto_exploit: false
    require_human_approval: true
```

```bash
phantom scan 192.168.1.0/28 -c config/scope.yml
```

## Understanding Output

### Console Output
```
2025-01-01 12:00:00 [INFO] Starting PHANTOM engagement against target.com
2025-01-01 12:00:00 [INFO] Session: phantom_20250101_120000
2025-01-01 12:00:00 [INFO] Registered 15 tools
2025-01-01 12:00:05 [INFO] [recon] Passive recon complete - found 3 subdomains, org: ACME Corp
2025-01-01 12:00:30 [INFO] [recon] Active recon complete - 5 open ports: 22,80,443,8080,3306
2025-01-01 12:00:31 [INFO] Dynamic re-plan: added web_recon_80, web_recon_443, web_recon_8080
2025-01-01 12:01:00 [INFO] [vuln_analyst] Vuln scan complete - 3 findings (1 critical, 2 high)
2025-01-01 12:01:30 [INFO] ENGAGEMENT COMPLETE
```

### Report Files
- JSON: `/tmp/phantom_report_target.com.json`
- HTML: `/tmp/phantom_report_target.com.html` (with `--export-html`)

### Session State
```bash
# View session summary
cat ~/.phantom/sessions/phantom_20250101_120000.json | python -m json.tool
```

## Safety Notes

- PHANTOM runs in **safe mode** by default (`scope.safe_mode: true`)
- Exploitation requires **human approval** by default (`auto_exploit: false`)
- Use in authorized environments only
- Always have written permission before testing
