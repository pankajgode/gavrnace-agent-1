"""RAG knowledge base for threat intelligence and compliance policies."""

__all__ = ["KnowledgeBase"]


def __getattr__(name: str):
    if name == "KnowledgeBase":
        from src.rag.knowledge_base import KnowledgeBase

        return KnowledgeBase
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
