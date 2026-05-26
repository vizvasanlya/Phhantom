#!/usr/bin/env python3
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

import yaml

from src.core.llm_router import LLMRouter
from src.core.tool_registry import ToolRegistry
from src.core.knowledge_graph import KnowledgeGraph
from src.core.memory import EpisodicMemory, SemanticMemory
from src.core.state_manager import StateManager
from src.core.auth_manager import AuthManager
from src.core.scope_enforcer import ScopeEnforcer
from src.commander.orchestrator import Orchestrator
from src.agents.recon import ReconAgent
from src.agents.vuln_analyst import VulnAnalystAgent
from src.agents.exploit import ExploitAgent
from src.agents.evasion import EvasionAgent
from src.agents.reporting import ReportingAgent
from src.agents.crawler import CrawlerAgent
from src.utils.logger import setup_logger
from src.utils.helpers import validate_target, resolve_hostname

logger = setup_logger("phantom")


def load_config(config_path: str = None) -> dict:
    paths = [
        config_path,
        "config/default.yml",
        os.path.expanduser("~/.phantom/config.yml"),
        "/etc/phantom/config.yml",
    ]
    for p in paths:
        if p and os.path.exists(p):
            with open(p) as f:
                return yaml.safe_load(f) or {}
    return {}


def register_all_tools(registry: ToolRegistry):
    from src.tools import nmap_wrapper
    from src.tools import nuclei_wrapper
    from src.tools import metasploit_wrapper
    from src.tools import hydra_wrapper
    from src.tools import shodan_wrapper
    from src.tools import crawler_wrapper

    for module in [nmap_wrapper, nuclei_wrapper, metasploit_wrapper, hydra_wrapper, shodan_wrapper, crawler_wrapper]:
        for attr_name in dir(module):
            attr = getattr(module, attr_name)
            if hasattr(attr, "_tool_meta"):
                tool_def = getattr(attr, "_tool_meta")
                from src.core.tool_registry import Tool
                tool_obj = Tool(
                    name=tool_def["name"],
                    description=tool_def["description"],
                    handler=attr,
                    parameters=tool_def["parameters"],
                    category=tool_def["category"],
                )
                registry.register(tool_obj)
                logger.debug(f"Registered tool: {tool_def['name']}")


async def run_engagement(target: str, config: dict, interactive: bool = True):
    valid, target_type = validate_target(target)
    if not valid:
        logger.error(f"Invalid target: {target}")
        sys.exit(1)

    if target_type == "hostname":
        resolved = resolve_hostname(target)
        if resolved:
            logger.info(f"Resolved {target} -> {resolved}")
        else:
            logger.warning(f"Could not resolve {target}")

    llm = LLMRouter(config)
    tools = ToolRegistry()
    register_all_tools(tools)
    kg = KnowledgeGraph()
    episodic = EpisodicMemory(config.get("storage", {}).get("memory_path"))
    semantic = SemanticMemory()
    state = StateManager(config.get("session_id"))
    auth = AuthManager(config)
    scope = ScopeEnforcer(config)

    kg.add_node(f"target:{target}", "target", name=target, type=target_type)

    logger.info(f"Scope enforcement:\n{scope.summarize()}")

    orchestrator = Orchestrator(llm, tools, kg, episodic, semantic, state, auth, scope, config)

    agents = {
        "recon": ReconAgent,
        "vuln_analyst": VulnAnalystAgent,
        "exploit": ExploitAgent,
        "evasion": EvasionAgent,
        "crawler": CrawlerAgent,
        "reporting": ReportingAgent,
    }
    for name, cls in agents.items():
        agent = cls(llm, tools, kg, episodic, semantic, state, config)
        orchestrator.register_agent(name, agent)

    scope_config = config.get("scope", {})
    logger.info(f"Starting PHANTOM engagement against {target}")
    logger.info(f"Session: {state.session_id}")
    logger.info(f"Registered {len(tools.list_tools())} tools")
    logger.info(f"Agents: {', '.join(agents.keys())}")

    try:
        report = await orchestrator.run(target, scope_config, interactive)
        print("\n" + "=" * 60)
        print("ENGAGEMENT COMPLETE")
        print("=" * 60)
        print(f"Session: {state.session_id}")
        print(f"Findings: {len(report.get('findings', []))}")
        print(f"Completed Actions: {len(state.get('completed_actions', []))}")

        report_path = f"/tmp/phantom_report_{target}.json"
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2)
        print(f"Report saved to: {report_path}")

        if config.get("export_html", False):
            from src.agents.reporting import ReportingAgent
            html_path = await ReportingAgent(llm, tools, kg, episodic, semantic, state, config)._export_report("html")
            print(f"HTML report: {html_path}")

    except KeyboardInterrupt:
        logger.info("Engagement interrupted by user")
        orchestrator.stop()
    except Exception as e:
        logger.error(f"Engagement failed: {e}", exc_info=True)
        orchestrator.stop()


def main():
    parser = argparse.ArgumentParser(
        prog="phantom",
        description="PHANTOM - Penetration Hacking & Automated Network Tactical Operations Module",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  phantom scan example.com
  phantom scan 192.168.1.1 --config custom.yml
  phantom scan 10.0.0.0/24 --no-interactive

Auth examples:
  phantom scan example.com --auth-bearer "eyJhbGci..."
  phantom scan api.target.com --auth-header "X-API-Key: secret123"
  phantom scan target.com --auth-form --username admin --password secret --login-url https://target.com/login

Scope examples:
  phantom scan example.com --scope-domains example.com,api.example.com
  phantom scan 10.0.0.0/24 --scope-cidrs 10.0.0.0/24 --exclude-ips 10.0.0.1,10.0.0.2
        """,
    )

    parser.add_argument("target", nargs="?", help="Target IP, hostname, or CIDR range")
    parser.add_argument("-c", "--config", help="Path to config file", default=None)
    parser.add_argument("--session-id", help="Resume a previous session")
    parser.add_argument("--no-interactive", action="store_true", help="Run without human interaction prompts")
    parser.add_argument("--quick", action="store_true", help="Quick scan (recon + basic vuln scan only, no crawl)")
    parser.add_argument("--export-html", action="store_true", help="Export report as HTML")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument("--version", action="version", version="PHANTOM v0.1.0")

    auth_group = parser.add_argument_group("Authentication")
    auth_group.add_argument("--auth-bearer", help="Bearer token for authenticated testing")
    auth_group.add_argument("--auth-header", help="Custom auth header (e.g., 'X-API-Key: secret')")
    auth_group.add_argument("--auth-cookie", help="Session cookie (e.g., 'PHPSESSID=abc123')")
    auth_group.add_argument("--auth-form", action="store_true", help="Use form-based login")
    auth_group.add_argument("--username", help="Username for form login")
    auth_group.add_argument("--password", help="Password for form login")
    auth_group.add_argument("--login-url", help="Login page URL for form login")

    scope_group = parser.add_argument_group("Scope")
    scope_group.add_argument("--scope-domains", help="Comma-separated allowed domains")
    scope_group.add_argument("--scope-cidrs", help="Comma-separated allowed CIDR ranges")
    scope_group.add_argument("--exclude-domains", help="Comma-separated excluded domains")
    scope_group.add_argument("--exclude-ips", help="Comma-separated excluded IPs")
    scope_group.add_argument("--strict-scope", action="store_true", help="Strict mode: only test explicitly allowed targets")

    args = parser.parse_args()

    if not args.target:
        parser.print_help()
        sys.exit(1)

    config = load_config(args.config)
    if args.quick:
        config["scope"] = config.get("scope", {})
        config["scope"]["quick"] = True
    if args.export_html:
        config["export_html"] = True
    if args.session_id:
        config["session_id"] = args.session_id

    scope = config.setdefault("scope", {})

    if args.scope_domains:
        scope["allowed_domains"] = [d.strip() for d in args.scope_domains.split(",")]
    if args.scope_cidrs:
        scope["allowed_cidrs"] = [c.strip() for c in args.scope_cidrs.split(",")]
    if args.exclude_domains:
        scope["excluded_domains"] = [d.strip() for d in args.exclude_domains.split(",")]
    if args.exclude_ips:
        scope["excluded_ips"] = [i.strip() for i in args.exclude_ips.split(",")]
    if args.strict_scope:
        scope["strict_mode"] = True

    if args.auth_bearer:
        config.setdefault("auth", {})
        config["auth"]["target"] = args.target
        config["auth"]["type"] = "bearer_token"
        config["auth"]["token"] = args.auth_bearer
        os.environ["PHANTOM_AUTH_TOKEN"] = args.auth_bearer
    elif args.auth_header:
        config.setdefault("auth", {})
        config["auth"]["target"] = args.target
        config["auth"]["type"] = "api_key"
        if ":" in args.auth_header:
            key_name, key_value = args.auth_header.split(":", 1)
            config["auth"]["key_name"] = key_name.strip()
            config["auth"]["key_value"] = key_value.strip()
    elif args.auth_cookie:
        config.setdefault("auth", {})
        config["auth"]["target"] = args.target
        config["auth"]["type"] = "cookie"
        config["auth"]["cookie"] = args.auth_cookie
    elif args.auth_form:
        config.setdefault("auth", {})
        config["auth"]["target"] = args.target
        config["auth"]["type"] = "form_login"
        config["auth"]["username"] = args.username or input("Username: ").strip()
        config["auth"]["password"] = args.password or input("Password: ").strip()
        config["auth"]["login_url"] = args.login_url or input("Login URL: ").strip()

    if args.verbose:
        logger.setLevel("DEBUG")

    asyncio.run(run_engagement(args.target, config, not args.no_interactive))


if __name__ == "__main__":
    main()
