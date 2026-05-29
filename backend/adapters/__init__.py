"""Tool Adapter framework — auto-register all adapters on import."""

from adapters.base import ToolAdapter
from adapters.registry import register, list_adapters, get, unregister


def _auto_register() -> None:
    """Import all adapter modules to trigger their registration."""
    import importlib

    adapter_modules = [
        "adapters.nmap",
        "adapters.masscan",
        "adapters.nuclei",
        "adapters.hydra",
    ]

    for mod_name in adapter_modules:
        try:
            mod = importlib.import_module(mod_name)
            # Look for adapter classes and instantiate + register
            for attr_name in dir(mod):
                attr = getattr(mod, attr_name)
                if (
                    isinstance(attr, type)
                    and issubclass(attr, ToolAdapter)
                    and attr is not ToolAdapter
                ):
                    try:
                        instance = attr()
                        register(instance)
                    except Exception:
                        pass  # Skip adapters that fail to instantiate
        except Exception:
            pass


# Auto-register on package import
_auto_register()

__all__ = [
    "ToolAdapter",
    "register",
    "unregister",
    "get",
    "list_adapters",
]
