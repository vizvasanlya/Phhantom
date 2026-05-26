# PHANTOM

**Penetration Hacking & Automated Network Tactical Operations Module**

## Origins — The Conversation That Designed This

This project was born from a discussion about AI agents and what it would take to build the ultimate autonomous penetration testing system. Below is the full design thread.

### Q: What are AI agents?

AI agents are autonomous software systems that perceive their environment, make decisions, and take actions to achieve specific goals. They can use tools, access memory, reason through tasks step-by-step, and leverage LLMs as their "brain" to plan and execute complex workflows without human intervention at every step.

### Q: Can I have my own AI agent flow and add any AI model to it?

Yes. You can build your own agent workflows using frameworks like LangChain, CrewAI, AutoGen, or this one (PHANTOM). All support plugging in any AI model — OpenAI, Anthropic, local models via Ollama/vLLM, etc. — by swapping the model provider config. The key pieces are:
1. Agent loop (perceive, think, act, observe)
2. Tool integrations (APIs, files, scanners, search)
3. Model adapter (unified interface for different LLMs)

### Q: Agents are specialized by domain, right? Like opencode is best at building apps. For cybersecurity, there will be many — what are they?

Yes, agents specialize by domain. Cybersecurity agent types include:

- **Red team / Pentesting agents** — autonomously discover vulnerabilities, exploit chains, lateral movement
- **Blue team / SOC agents** — triage alerts, correlate logs, investigate incidents, contain threats
- **Threat intel agents** — scrape OSINT, analyze malware, extract IOCs, generate signatures
- **Compliance & audit agents** — scan configs against CIS/GDPR/SOC2, produce evidence, track drift
- **Phishing analysis agents** — inspect emails/URLs/attachments, determine maliciousness
- **Vulnerability management agents** — prioritize CVEs against asset inventory, suggest patches

Each wraps domain tools (Shodan, VirusTotal, SIEM APIs, Nmap, Metasploit, etc.) with an LLM driving decisions — same pattern as opencode, but with security-specific tooling.

### Q: For pentesting, which existing agent is best? My goal is an out-and-out max pentest with every finding and vulnerability.

Existing options:
- **PentestGPT** — CLI-based, guides manual testing but not fully autonomous
- **AutoPwn / AutoNmap** — scripted automation, limited reasoning
- **ReaperAgent** (community) — autonomous recon to exploitation loop
- **Custom build on CrewAI / AutoGen** — most flexible; wire Burp, Nuclei, Nmap, Metasploit as agents with a coordinator

**Honest reality:** No single out-of-the-box agent gives you a thorough pentest today. The best approach is building your own multi-agent system with: Recon Agent, Vuln Detection Agent, Exploitation Agent, Reporting Agent. No agent is fully trusted for exploitation yet — most keep a human-in-the-loop.

### Q: I'm not asking what already exists — I'm asking about creating a new one. The best one.

To build the best autonomous pentest agent, architect it as a **hierarchical multi-agent system**:

```
                        ┌─────────────────┐
                        │  Commander Agent│  ← high-level planner (LLM)
                        │  (strategy,     │     breaks objective into sub-tasks
                        │   re-prioritize)│
                        └────────┬────────┘
              ┌──────────────────┼──────────────────┐
              ▼                  ▼                  ▼
   ┌──────────────────┐ ┌──────────────┐ ┌──────────────┐
   │ Recon Specialist │ │Vuln Analyst  │ │  Exploit     │
   │  (subdomain,     │ │(Nuclei,Nikto,│ │  Specialist  │
   │   port, tech     │ │  custom fuzz)│ │  (MSF, PoC)  │
   │   fingerprint)   │ │              │ │              │
   └──────────────────┘ └──────────────┘ └──────────────┘
   ┌──────────────────┐ ┌──────────────┐ ┌──────────────┐
   │  Evasion/        │ │  Cred/       │ │  Reporting   │
   │  Bypass Agent    │ │  Password   │ │  Agent       │
   └──────────────────┘ │  Spray Agent │ └──────────────┘
                        └──────────────┘
```

**Key ingredients that make it "the best":**

1. **Dynamic attack graph planning** — not linear. The Commander maintains a knowledge graph of findings and dynamically decides the next action based on what is discovered (e.g., "found Wordpress 5.8 → switch to WP-specific plugins").

2. **Multi-LLM router** — different models for different tasks:
   - Reasoning/planning: GPT-4 / Claude 4
   - Tool calling: cheaper/faster model (GPT-4o-mini, Llama 3 70B)
   - Report writing: long-context model (Claude)

3. **Tool abstraction layer** — unified interface wrapping:
   - Active: Nmap, Nuclei, Metasploit, Hydra, SQLMap
   - Passive: Shodan, Censys, VirusTotal, GitHub dorking
   - Chaining: "If Nmap finds port 445 open → trigger SMB enumeration → if MS17-010 → trigger exploit"

4. **Stateful persistence** — tracks what has been tested, what failed, credentials found, pivot paths. Never retests the same thing.

5. **Self-healing / adaptive** — if action fails, tag as "wall" and re-plan around it. If WAF blocks, trigger evasion agent (proxy rotate, rate-limit, payload mutation).

6. **Human feedback loop** — critical for destructive actions. Agent proposes exploit → human approves/rejects → agent learns.

7. **Memory** — episodic (what worked in similar targets) + semantic (CVE database, exploit technique knowledge).

**The differentiator:** Most current agents are linear script runners. The best one is a **hypothesis-driven agent** that generates attack hypotheses, tests them, and updates its belief state — which requires DAG-based planning (not chain), exactly what the Commander does.

### Q: Can you make a plan, put it in a folder with the best name, apply the plan, and build the agent properly with explaining docs and how-to-use docs?

Yes. That is exactly what PHANTOM is — built from scratch following that exact architecture. The name was chosen to reflect its purpose: **P**enetration **H**acking & **A**utomated **N**etwork **T**actical **O**perations **M**odule. Read on.

## What Are AI Agents?

AI agents are autonomous software systems that perceive their environment, make decisions, and take actions to achieve specific goals. They can use tools, access memory, reason through tasks step-by-step, and often leverage large language models (LLMs) as their "brain" to plan and execute complex workflows without requiring human intervention at every step.

You can build your own agent workflows using frameworks like LangChain, CrewAI, AutoGen, or PHANTOM itself. All support plugging in any AI model (OpenAI, Anthropic, local models via Ollama/vLLM, etc.) by swapping the model provider config. The key pieces are:

1. **Agent loop** — perceive, think, act, observe
2. **Tool integrations** — APIs, files, scanners, search
3. **Model adapter** — unified interface for different LLMs

Agents are specialized by domain. For example:
- **opencode** is an agent specialized in planning and building applications
- **PHANTOM** is specialized in penetration testing
- Other cybersecurity agents cover red teaming, SOC triage, threat intel, compliance, phishing analysis, and vulnerability management — each wrapping domain-specific tools (Shodan, VirusTotal, SIEM APIs, Nmap, Metasploit) with an LLM driving decisions

PHANTOM is an autonomous, multi-agent penetration testing system that orchestrates reconnaissance, vulnerability analysis, exploitation, evasion, and reporting through a hierarchical agent architecture powered by LLMs.

## Quick Start

```bash
# Install
pip install -r requirements.txt
pip install -e .

# Run against a target
phantom scan example.com

# Quick recon + basic vuln scan
phantom scan 192.168.1.1 --quick

# Custom config
phantom scan 10.0.0.0/24 -c my_config.yml
```

## Architecture

```
                   ┌─────────────────────┐
                   │   COMMANDER         │
                   │  (Planner +         │
                   │   Orchestrator)     │
                   └─────────┬───────────┘
         ┌───────────────────┼───────────────────┐
         ▼                   ▼                   ▼
   ┌──────────┐       ┌──────────┐       ┌──────────┐
   │  Recon   │       │   Vuln   │       │ Exploit  │
   │  Agent   │       │ Analyst  │       │  Agent   │
   └──────────┘       └──────────┘       └──────────┘
   ┌──────────┐       ┌──────────┐
   │ Evasion  │       │Reporting │
   │  Agent   │       │  Agent   │
   └──────────┘       └──────────┘
```

## Agents

| Agent | Role |
|-------|------|
| **Recon** | Passive OSINT + active scanning (Nmap, DNS, Shodan) |
| **Vuln Analyst** | Vulnerability scanning + false positive filtering (Nuclei) |
| **Exploit** | Exploit matching + execution with human-in-the-loop |
| **Evasion** | WAF/IDS detection + bypass strategy generation |
| **Reporting** | Executive + technical report generation |

## Configuration — AI Model & API Keys

Edit `config/default.yml` or `~/.phantom/config.yml`. The LLM router supports **4 providers**:

```yaml
llm:
  default:
    provider: openai       # openai | anthropic | ollama | vllm
    model: gpt-4            # model name
    api_key: "sk-..."       # or use env var (see below)
    api_base: ""            # custom endpoint (for vllm/proxies)
    temperature: 0.2
    max_tokens: 4096
```

**3 ways to supply the API key** (highest priority first):

1. `api_key` field in config YAML
2. Environment variable: `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`
3. Hardcoded in the config (not recommended)

**Separate models per role** (smart routing):

```yaml
llm:
  default:
    provider: openai
    model: gpt-4
    api_key: "sk-..."

  reasoning:       # planning, analysis, exploit matching
    provider: openai
    model: gpt-4

  fast:            # tool calling, simple decisions
    provider: openai
    model: gpt-4o-mini

  reporting:       # report writing (needs longer context)
    provider: anthropic
    model: claude-sonnet-4-20250514
    max_tokens: 8192
```

**Each provider example:**

```yaml
# Anthropic
llm:
  default:
    provider: anthropic
    model: claude-sonnet-4-20250514
    api_key: "sk-ant-..."

# Ollama (local)
llm:
  default:
    provider: ollama
    model: llama3:70b
    api_base: http://localhost:11434

# vLLM (self-hosted)
llm:
  default:
    provider: vllm
    model: casperhansen/llama-3-70b-instruct-awq
    api_base: http://localhost:8000/v1
```

You can mix providers — e.g., reasoning with Claude 4, fast tool calling with GPT-4o-mini.

## Walkthrough Example — What PHANTOM Actually Does

Run `phantom scan example.com`. Here is the full step-by-step:

### Step 1 — Commander generates the attack plan (DAG)

The Planner creates a dependency graph of actions:

```
[pending] recon: passive_recon -> example.com
[pending] recon: active_recon  -> example.com  [after passive]
[pending] evasion: detect_defenses -> example.com [after active]
[pending] vuln_analyst: vulnerability_scan -> example.com [after active]
[pending] exploit: exploit -> example.com  [after vuln scan]
[pending] reporting: generate_report -> example.com [after exploit]
```

Only actions whose dependencies are met become available. This ensures an orderly, logical pentest flow.

### Step 2 — Recon Agent fires

**Passive recon:**
- `whois example.com` → learns org "ACME Inc", nameservers, netrange
- DNS enumeration → resolves `www.example.com`, `mail.example.com`, `api.example.com`
- All findings populate the **Knowledge Graph**

**Active recon:**
- `nmap -sS -sV -O --top-ports 1000 example.com` → discovers:
  - Port **80** (nginx 1.24)
  - Port **443** (nginx 1.24, HTTPS)
  - Port **22** (OpenSSH 8.9)
  - Port **3306** (MySQL 8.0)
  - Port **8080** (Apache Tomcat 9)
- Knowledge Graph now has: `host:93.184.216.34`, 5 port nodes, edges linking them

### Step 3 — Planner dynamically re-plans based on findings

The Planner sees open ports and injects new targeted actions:

```
NEW: recon: web_tech_detect -> example.com:80
NEW: recon: web_tech_detect -> example.com:443
NEW: recon: web_tech_detect -> example.com:8080
NEW: recon: database_enum -> example.com:3306
```

Each web tech detect fetches the page and parses headers to identify server, framework, and CMS details.

### Step 4 — Evasion Agent checks defenses

- Fetches `http://example.com/?id=1'` — a WAF-probing request
- Detects `Server: cloudflare` in response headers
- Flags WAF presence and generates **bypass recommendations**: payload encoding, proxy rotation, rate limiting

### Step 5 — Vuln Analyst runs vulnerability scanning

- `nuclei -u https://example.com -severity critical,high,medium`
- Finds 3 potential vulnerabilities:
  - CVE-2024-1234 — Apache Tomcat on port 8080 (critical)
  - CVE-2023-5678 — nginx directory traversal (high)
  - Weak TLS cipher suite (medium)
- **LLM analyzes the raw findings** and filters false positives → confirms 2 real vulns
- Stored in Knowledge Graph + State Manager

### Step 6 — Exploit Agent matches and attempts exploitation

- `searchsploit CVE-2024-1234` → finds matching Metasploit module
- Since `auto_exploit: false` (default for safety), agent **pauses for human approval**:
  ```
  Found exploit for Apache Tomcat on port 8080 (CVE-2024-1234).
  Approve exploitation? (y/N):
  ```
- If approved, runs `msfconsole` with the module against the target
- On success: marks host as compromised, stores credential if obtained, triggers post-exploitation enumeration

### Step 7 — Reporting Agent generates comprehensive report

- Pulls all findings from Knowledge Graph + Episodic Memory + State Manager
- LLM generates an **executive summary** (non-technical), **technical findings** (with evidence), **remediation recommendations**
- Saves: `/tmp/phantom_report_example.com.json` (and HTML with `--export-html`)

### End result

```
ENGAGEMENT COMPLETE
Session: phantom_20260526_120000
Findings: 3 (1 critical, 1 high, 1 medium)
Completed Actions: 12
Credentials: 0
Report saved to: /tmp/phantom_report_example.com.json
```

The entire session persists in `~/.phantom/sessions/` and can be resumed with `--session-id`.

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — Full system design
- [Setup](docs/SETUP.md) — Installation and configuration
- [Usage](docs/USAGE.md) — CLI and programmatic usage
- [Extending](docs/EXTENDING.md) — Adding agents and tools
