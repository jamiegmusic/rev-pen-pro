from typing import Callable

class PluginManager:
    """Extensible plugin system for custom analyzers"""
    def __init__(self):
        self.plugins = {}
        self.hooks = {}

    def register_plugin(self, name: str, plugin_class):
        self.plugins[name] = plugin_class()

    def register_hook(self, event: str, callback: Callable):
        if event not in self.hooks:
            self.hooks[event] = []
        self.hooks[event].append(callback)

    async def execute_plugins(self, analysis_data: dict) -> dict:
        results = {}
        for name, plugin in self.plugins.items():
            try:
                result = await plugin.analyze(analysis_data)
                results[name] = result
            except Exception as e:
                results[name] = {'error': str(e)}
        return results
