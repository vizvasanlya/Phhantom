# PHANTOM

**Penetration Hacking & Automated Network Tactical Operations Module**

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
