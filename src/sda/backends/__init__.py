"""sda.backends — one interface, three implementations."""
from .base import Completion, LLMBackend
from .mock import MockBackend


def make_backend(name: str, **kwargs) -> LLMBackend:
    """Construct a backend by name. hf/anthropic are imported lazily."""
    if name == "mock":
        return MockBackend(**kwargs)
    if name == "hf":
        from .hf import HFBackend

        return HFBackend(**kwargs)
    if name == "anthropic":
        from .anthropic_backend import AnthropicBackend

        return AnthropicBackend(**kwargs)
    raise ValueError(f"unknown backend: {name}")
