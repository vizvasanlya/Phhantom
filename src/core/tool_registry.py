from typing import Any, Callable, Dict, Optional
import json


class Tool:
    def __init__(self, name: str, description: str, handler: Callable,
                 parameters: dict, category: str = "general"):
        self.name = name
        self.description = description
        self.handler = handler
        self.parameters = parameters
        self.category = category

    def to_openai_tool(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            }
        }

    async def execute(self, **kwargs) -> Any:
        return await self.handler(**kwargs)


class ToolRegistry:
    def __init__(self):
        self._tools: Dict[str, Tool] = {}

    def register(self, tool: Tool):
        self._tools[tool.name] = tool

    def register_class(self, instance: Any, category: str = "general"):
        for attr_name in dir(instance):
            attr = getattr(instance, attr_name)
            if hasattr(attr, "_tool_meta"):
                meta = attr._tool_meta
                tool = Tool(
                    name=meta["name"],
                    description=meta["description"],
                    handler=attr,
                    parameters=meta["parameters"],
                    category=category,
                )
                self.register(tool)

    def get(self, name: str) -> Optional[Tool]:
        return self._tools.get(name)

    def list_tools(self, category: str = None) -> list:
        if category:
            return [t for t in self._tools.values() if t.category == category]
        return list(self._tools.values())

    def to_openai_tools(self) -> list:
        return [t.to_openai_tool() for t in self._tools.values()]

    def execute(self, name: str, arguments: dict) -> Any:
        tool = self.get(name)
        if not tool:
            raise ValueError(f"Tool '{name}' not found")
        import asyncio
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                import asyncio
                return asyncio.ensure_future(tool.execute(**arguments))
            return asyncio.run(tool.execute(**arguments))
        except RuntimeError:
            return asyncio.run(tool.execute(**arguments))


def tool(name: str = None, description: str = "", parameters: dict = None, category: str = "general"):
    def decorator(func):
        meta = {
            "name": name or func.__name__,
            "description": description or func.__doc__ or "",
            "parameters": parameters or {
                "type": "object",
                "properties": {},
                "required": [],
            },
            "category": category,
        }
        func._tool_meta = meta
        return func
    return decorator
