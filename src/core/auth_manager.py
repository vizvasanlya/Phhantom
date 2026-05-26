import asyncio
import logging
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

logger = logging.getLogger("phantom.auth")


@dataclass
class AuthContext:
    target: str
    auth_type: str  # form_login, basic_auth, bearer_token, api_key, cookie, none
    credentials: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    token: str = ""
    session: Any = None
    logged_in: bool = False
    login_url: str = ""
    login_success_indicator: str = ""
    verified_at: str = ""


class AuthManager:
    def __init__(self, config: dict = None):
        self.config = config or {}
        self.contexts: Dict[str, AuthContext] = {}
        self._sessions: Dict[str, Any] = {}
        self._aiohttp = None

    def _get_aiohttp(self):
        if self._aiohttp is None:
            import aiohttp
            self._aiohttp = aiohttp
        return self._aiohttp

    def add_credential(self, target: str, auth_type: str, **kwargs):
        ctx = AuthContext(target=target, auth_type=auth_type, credentials=kwargs)
        if auth_type == "bearer_token":
            ctx.token = kwargs.get("token", "")
            ctx.headers["Authorization"] = f"Bearer {ctx.token}"
            ctx.logged_in = True
        elif auth_type == "api_key":
            key_name = kwargs.get("key_name", "X-API-Key")
            key_value = kwargs.get("key_value", "")
            ctx.headers[key_name] = key_value
            ctx.logged_in = True
        elif auth_type == "cookie":
            cookie_str = kwargs.get("cookie", "")
            for pair in cookie_str.split(";"):
                if "=" in pair:
                    k, v = pair.strip().split("=", 1)
                    ctx.cookies[k] = v
            ctx.logged_in = True
        elif auth_type == "basic_auth":
            ctx.headers["Authorization"] = self._basic_auth_header(
                kwargs.get("username", ""), kwargs.get("password", "")
            )
            ctx.logged_in = True
        elif auth_type == "form_login":
            ctx.login_url = kwargs.get("login_url", "")
            ctx.credentials = {
                "username_field": kwargs.get("username_field", "username"),
                "password_field": kwargs.get("password_field", "password"),
                "username": kwargs.get("username", ""),
                "password": kwargs.get("password", ""),
                "extra_fields": kwargs.get("extra_fields", {}),
            }
            ctx.login_success_indicator = kwargs.get("success_indicator", "")
            ctx.logged_in = False

        self.contexts[target] = ctx
        return ctx

    def _basic_auth_header(self, username: str, password: str) -> str:
        import base64
        encoded = base64.b64encode(f"{username}:{password}".encode()).decode()
        return f"Basic {encoded}"

    async def ensure_session(self, target: str, base_url: str = "") -> Any:
        aiohttp = self._get_aiohttp()
        if target not in self._sessions or self._sessions[target].closed:
            ctx = self.contexts.get(target)
            headers = {}
            cookies = {}
            if ctx:
                headers.update(ctx.headers)
                cookies.update(ctx.cookies)

            connector = aiohttp.TCPConnector(ssl=False, limit=10)
            self._sessions[target] = aiohttp.ClientSession(
                headers=headers,
                cookies=cookies,
                connector=connector,
                timeout=aiohttp.ClientTimeout(total=30),
            )
        return self._sessions[target]

    async def login(self, target: str) -> bool:
        ctx = self.contexts.get(target)
        if not ctx:
            logger.warning(f"No auth context for {target}")
            return False
        if ctx.logged_in:
            return True

        if ctx.auth_type == "form_login":
            return await self._form_login(target, ctx)

        return ctx.logged_in

    async def _form_login(self, target: str, ctx: AuthContext) -> bool:
        aiohttp = self._get_aiohttp()
        login_url = ctx.login_url or f"https://{target}/login"
        creds = ctx.credentials
        try:
            async with aiohttp.ClientSession() as session:
                data = {
                    creds.get("username_field", "username"): creds.get("username", ""),
                    creds.get("password_field", "password"): creds.get("password", ""),
                }
                data.update(creds.get("extra_fields", {}))

                async with session.post(login_url, data=data, ssl=False) as resp:
                    body = await resp.text()
                    indicator = ctx.login_success_indicator or "logout"
                    if resp.status == 200 and indicator.lower() in body.lower():
                        ctx.cookies = dict(session.cookie_jar.filter_cookies(login_url))
                        ctx.logged_in = True
                        logger.info(f"Auth: login successful for {target}")
                        return True
                    else:
                        logger.warning(f"Auth: login failed for {target} (status {resp.status})")
                        return False
        except Exception as e:
            logger.error(f"Auth: login error for {target}: {e}")
            return False

    def get_headers(self, target: str) -> dict:
        ctx = self.contexts.get(target)
        if ctx:
            return dict(ctx.headers)
        return {}

    def get_cookies(self, target: str) -> dict:
        ctx = self.contexts.get(target)
        if ctx:
            return dict(ctx.cookies)
        return {}

    def has_auth(self, target: str) -> bool:
        ctx = self.contexts.get(target)
        return ctx is not None and ctx.logged_in

    def get_auth_type(self, target: str) -> str:
        ctx = self.contexts.get(target)
        return ctx.auth_type if ctx else "none"

    def get_all_targets(self) -> List[str]:
        return list(self.contexts.keys())

    def prompt_for_credentials(self, target: str, interactive: bool = True) -> Optional[AuthContext]:
        if not interactive:
            return None
        print(f"\n  PHANTOM Authentication Required")
        print(f"  {'='*40}")
        print(f"  Target: {target}")
        print(f"  Select auth type:")
        print(f"    1. Form login (username/password)")
        print(f"    2. Bearer token (JWT)")
        print(f"    3. API key (header)")
        print(f"    4. Cookie (session cookie)")
        print(f"    5. HTTP Basic Auth")
        print(f"    6. Skip auth (test without login)")
        print()

        try:
            choice = input("  Choice (1-6): ").strip()
            if choice == "1":
                u = input("  Username: ").strip()
                p = input("  Password: ").strip()
                lu = input("  Login URL (e.g., https://target.com/login): ").strip()
                uf = input("  Username field name [username]: ").strip() or "username"
                pf = input("  Password field name [password]: ").strip() or "password"
                si = input("  Success indicator keyword [logout]: ").strip() or "logout"
                return self.add_credential(target, "form_login", username=u, password=p,
                                           login_url=lu, username_field=uf, password_field=pf, success_indicator=si)
            elif choice == "2":
                t = input("  Token: ").strip()
                return self.add_credential(target, "bearer_token", token=t)
            elif choice == "3":
                kn = input("  Header name [X-API-Key]: ").strip() or "X-API-Key"
                kv = input("  Key value: ").strip()
                return self.add_credential(target, "api_key", key_name=kn, key_value=kv)
            elif choice == "4":
                c = input("  Cookie string (e.g., PHPSESSID=abc; token=xyz): ").strip()
                return self.add_credential(target, "cookie", cookie=c)
            elif choice == "5":
                u = input("  Username: ").strip()
                p = input("  Password: ").strip()
                return self.add_credential(target, "basic_auth", username=u, password=p)
            elif choice == "6":
                return self.add_credential(target, "none")
        except (EOFError, KeyboardInterrupt):
            print()
            pass
        return self.add_credential(target, "none")

    def close(self):
        for session in self._sessions.values():
            if not session.closed:
                asyncio.ensure_future(session.close())

    def summarize(self) -> str:
        lines = ["Auth Manager:"]
        for target, ctx in self.contexts.items():
            status = "authenticated" if ctx.logged_in else "not logged in"
            lines.append(f"  {target}: {ctx.auth_type} ({status})")
        return "\n".join(lines)
