# PHANTOM Architecture

## Overview

PHANTOM uses a **hierarchical multi-agent architecture** with a central Commander that plans, delegates, and re-plans based on findings. Each specialist agent handles a domain of the penetration test lifecycle.

```
┌─────────────────────────────────────────────────────────────┐
│                        COMMANDER                            │
│  ┌─────────────┐  ┌──────────────────┐  ┌───────────────┐  │
│  │   Planner    │  │   Orchestrator   │  │  Knowledge    │  │
│  │  (DAG-based  │  │  (Async task     │  │  Graph        │  │
│  │   attack     │  │   dispatch +     │  │  (Findings +  │  │
│  │   planning)  │  │   re-plan loop)  │  │   Relations)  │  │
│  └─────────────┘  └──────────────────┘  └───────────────┘  │
└──────────────────────────┬──────────────────────────────────┘
                           │
           ┌───────────────┼───────────────┐
           ▼               ▼               ▼
    ┌────────────┐  ┌────────────┐  ┌────────────┐
    │ Specialist │  │ Specialist │  │ Specialist │
    │  Agents    │  │  Agents    │  │  Agents    │
    └────────────┘  └────────────┘  └────────────┘
           │               │               │
           ▼               ▼               ▼
    ┌─────────────────────────────────────────────┐
    │              Tool Registry                   │
    │  (Nmap │ Nuclei │ Metasploit │ Hydra │ ...)  │
    └─────────────────────────────────────────────┘
```

## Core Components

### 1. LLM Router (`core/llm_router.py`)
Routes requests to different LLM providers based on task role:
- **Reasoning** (planning, analysis): GPT-4 / Claude Opus
- **Fast** (tool calling): GPT-4o-mini / Haiku
- **Reporting**: Long-context model

Supports: OpenAI, Anthropic, Ollama, vLLM

### 2. Tool Registry (`core/tool_registry.py`)
- Central registry for all tools
- Tools self-register via `@tool` decorator
- Provides OpenAI-compatible tool definitions for LLM function calling
- Async execution with automatic event loop management

### 3. Knowledge Graph (`core/knowledge_graph.py`)
- In-memory graph of all findings, hosts, services, vulnerabilities
- BFS-based attack path discovery
- Used by Planner to prioritize next actions
- Node types: domain, host, port, service, vulnerability, credential, shell

### 4. Episodic & Semantic Memory (`core/memory.py`)
- **Episodic**: SQLite-backed record of every action taken, input/output, success/failure
- **Semantic**: In-memory technique knowledge base loaded at startup

### 5. State Manager (`core/state_manager.py`)
- JSON-serialized session state
- Tracks phase, completed/failed actions, findings, credentials, pivots
- Supports session resume via `--session-id`

### 6. Planner (`commander/planner.py`)
- Generates initial DAG of actions based on target and scope
- Prioritizes actions (lowest number = highest priority)
- Dynamic re-planning: when recon finds web ports, schedules web tech detection
- Ready-action detection respecting dependency graph

### 7. Orchestrator (`commander/orchestrator.py`)
- Main event loop: get ready actions -> dispatch in parallel -> collect results -> re-plan
- Manages agent lifecycle
- Handles interrupts and graceful shutdown

## Agent Lifecycle

Each agent follows the perceive-think-act-observe loop:

1. **Perceive**: Receive action from Commander with target and parameters
2. **Think**: Optionally query LLM for analysis
3. **Act**: Execute tools (Nmap, Nuclei, etc.) or run LLM analysis
4. **Observe**: Record results to Knowledge Graph, Episodic Memory, State Manager
5. **Report**: Return structured results to Commander

## Data Flow

1. User runs `phantom scan target.com`
2. Commander initializes all components, registers agents
3. Planner generates initial attack plan (DAG)
4. Orchestrator starts loop:
   - Recon Agent runs passive recon (WHOIS, DNS, Shodan)
   - Results populate Knowledge Graph
   - Planner dynamically adds actions (web recon on port 80)
   - Vuln Analyst scans discovered services
   - Exploit Agent matches vulnerabilities to exploits
   - Evasion Agent checks for WAF/IDS
5. On completion, Reporting Agent generates comprehensive report
6. Report saved to JSON/HTML

## Attack Planning Strategy

The Planner uses a priority-based DAG approach:

```
Priority 1: Passive Recon (no dependencies)
Priority 2: Active Recon -> depends on Passive
Priority 2: Evasion Check -> depends on Active Recon
Priority 3: Vulnerability Scan -> depends on Active Recon
Priority 4: Exploitation -> depends on Vuln Scan
Priority 10: Reporting -> depends on everything
```

When findings change the attack surface, dynamic re-planning injects new actions at appropriate priority levels.
