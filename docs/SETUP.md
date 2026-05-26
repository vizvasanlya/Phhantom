# Setup

## Prerequisites

- **Python 3.10+**
- **Kali Linux** or **Parrot OS** (recommended) or any Debian-based Linux
- External tools (install via `apt`):
  ```bash
  sudo apt update
  sudo apt install -y nmap nuclei hydra whois
  ```

## Installation

### 1. Clone and install Python dependencies

```bash
cd phantom
pip install -r requirements.txt
pip install -e .
```

### 2. Verify external tools

```bash
phantom --version
which nmap nuclei hydra whois
```

### 3. Configure LLM Provider

Edit `config/default.yml` or create `~/.phantom/config.yml`:

```yaml
llm:
  default:
    provider: openai
    model: gpt-4
    api_key: "sk-..."  # Or set OPENAI_API_KEY env var
  fast:
    provider: openai
    model: gpt-4o-mini
```

**Environment variables** (alternative to config):
```bash
export OPENAI_API_KEY="sk-..."
export ANTHROPIC_API_KEY="sk-ant-..."
```

### Local models (Ollama)

```yaml
llm:
  default:
    provider: ollama
    model: llama3:70b
    api_base: http://localhost:11434
  fast:
    provider: ollama
    model: qwen2.5:7b
    api_base: http://localhost:11434
```

### vLLM

```yaml
llm:
  default:
    provider: vllm
    model: casperhansen/llama-3-70b-instruct-awq
    api_base: http://localhost:8000/v1
```

## Optional Tools

For full functionality, install:

```bash
# Shodan (API key required)
pip install shodan

# Metasploit
curl https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb > msfinstall
chmod +x msfinstall
sudo ./msfinstall

# Wordlists
sudo apt install -y wordlist rockyou seclists
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

## Configuration File Locations

PHANTOM loads config in this order (first found wins):
1. Path passed via `-c` flag
2. `config/default.yml` in project directory
3. `~/.phantom/config.yml`
4. `/etc/phantom/config.yml`

## Directory Structure

```
~/.phantom/
├── config.yml        # User config (overrides defaults)
├── memory.db         # SQLite episodic memory
├── sessions/
│   ├── phantom_20250101_120000.json   # Session state
│   └── phantom_20250102_090000.json
└── reports/
    └── phantom_report_target.html
```
