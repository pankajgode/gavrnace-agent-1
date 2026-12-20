"""
Feedback store module for AI Security Intelligence.
Stores False Positive (FP) and True Positive (TP) analyst feedback in a dedicated
ChromaDB collection ('guardian_feedback') for continuous improvement and retrieval.
Also feeds novel Zero-Day learned patterns into 'guardian_threats' via Active Learning.
"""

from __future__ import annotations

import json
import logging
import os
import time
import uuid
from typing import Any, Dict, List, Optional, Set

from src.rag.knowledge_base import Document, KnowledgeBase
from src.rag.retriever import build_query_from_event

logger = logging.getLogger(__name__)

FEEDBACK_COLLECTION = os.getenv("RAG_FEEDBACK_COLLECTION", "guardian_feedback")
VALID_LABELS: Set[str] = {
    "true_positive",
    "false_positive",
    "uncertain",
    "resolved",
    "Resolve",
    "False Positive",
    "false-positive",
    "TP",
    "FP",
}


def _format_event_details(event: dict) -> str:
    """Format event dictionary into readable context string."""
    if not isinstance(event, dict):
        return str(event)

    parts: List[str] = []

    # Agent info
    main_agent = event.get("main_agent")
    if isinstance(main_agent, dict):
        agent_name = main_agent.get("name")
        if agent_name:
            parts.append(f"Agent: {agent_name}")
    elif event.get("agent_id"):
        parts.append(f"Agent: {event['agent_id']}")

    # Sub-agent info
    sub_agent = event.get("sub_agent")
    if isinstance(sub_agent, dict):
        sub_name = sub_agent.get("name")
        if sub_name:
            parts.append(f"Sub-agent: {sub_name}")
    elif event.get("subagent_id") or event.get("sub_agent_name"):
        parts.append(f"Sub-agent: {event.get('subagent_id') or event.get('sub_agent_name')}")

    # Action & Target
    action = event.get("action")
    if isinstance(action, dict):
        tool = action.get("tool") or action.get("type")
        target = action.get("target")
        if tool:
            parts.append(f"Action: {tool}")
        if target:
            parts.append(f"Target: {target}")
    else:
        act = event.get("action") or event.get("action_type")
        tgt = event.get("target")
        if act:
            parts.append(f"Action: {act}")
        if tgt:
            parts.append(f"Target: {tgt}")

    if event.get("message"):
        parts.append(f"Message: {event['message']}")
    if event.get("alert_type"):
        parts.append(f"Alert Type: {event['alert_type']}")
    if event.get("risk_score"):
        parts.append(f"Risk Score: {event['risk_score']}")

    if not parts:
        return build_query_from_event(event)

    return " | ".join(parts)


def _extract_or_generate_pattern(
    event: dict,
    metadata_extra: Optional[dict] = None,
    notes: str = "",
) -> str:
    """
    Extract extracted_pattern from event metadata, or generate via LLM / heuristic.
    """
    # 1. Direct metadata lookup
    if isinstance(event, dict):
        if event.get("extracted_pattern"):
            return str(event["extracted_pattern"]).strip()

        meta = event.get("metadata")
        if isinstance(meta, dict) and meta.get("extracted_pattern"):
            return str(meta["extracted_pattern"]).strip()

        details = event.get("details")
        if isinstance(details, dict) and details.get("extracted_pattern"):
            return str(details["extracted_pattern"]).strip()
        elif isinstance(details, str) and details.startswith("{"):
            try:
                parsed = json.loads(details)
                if isinstance(parsed, dict) and parsed.get("extracted_pattern"):
                    return str(parsed["extracted_pattern"]).strip()
            except Exception:
                pass

    if metadata_extra and isinstance(metadata_extra, dict):
        if metadata_extra.get("extracted_pattern"):
            return str(metadata_extra["extracted_pattern"]).strip()

    # 2. Try Groq -> Ollama generation (never non-Groq/Ollama providers)
    event_str = _format_event_details(event)
    if notes:
        event_str += f" | Analyst Notes: {notes}"

    try:
        from src.llm.gateway import call_llm_json
        prompt = (
            "You are an AI security analyzer. Given this security telemetry event, "
            "extract or summarize a concise 2-5 word 'Crucial Pattern' "
            "(e.g. 'Exfiltration via Webhook', 'Unauthorized DB Access', 'Privilege Escalation via Shell'). "
            "Respond in JSON with a single key 'extracted_pattern'.\n\n"
            f"Event telemetry:\n{event_str}"
        )
        parsed, layer = call_llm_json(
            "Respond only with valid JSON.",
            prompt,
            temperature=0.2,
            cache_namespace="feedback_pattern",
        )
        if parsed and layer in ("groq", "ollama") and parsed.get("extracted_pattern"):
            return str(parsed["extracted_pattern"]).strip()
    except Exception as exc:
        logger.warning("LLM pattern generation failed, falling back to heuristic: %s", exc)

    # 3. Fallback heuristic pattern generation
    action_type = ""
    target = ""
    if isinstance(event, dict):
        action = event.get("action")
        if isinstance(action, dict):
            action_type = str(action.get("tool") or action.get("type", ""))
            target = str(action.get("target", ""))
        else:
            action_type = str(event.get("action", event.get("action_type", "")))
            target = str(event.get("target", ""))

    act_l = action_type.lower()
    tgt_l = target.lower()

    if any(k in act_l for k in ("exfil", "webhook")):
        return "Exfiltration via Webhook"
    elif any(k in act_l for k in ("shell", "terminal", "bash", "cmd")):
        return "Arbitrary Command Execution"
    elif any(k in act_l for k in ("code", "execute", "python", "script")):
        return "Untrusted Code Execution"
    elif any(s in tgt_l for s in ("/etc/", "passwd", "shadow", "token", "key", "credential", "secret")):
        return "Sensitive Credential File Read"
    elif any(k in act_l for k in ("database", "sql", "query")):
        return "Unauthorized Database Query"
    elif action_type and target:
        return f"Unauthorized {action_type} on {target}"
    elif action_type:
        return f"Unauthorized {action_type}"
    elif notes:
        return f"Analyst Flagged: {notes[:40]}"
    return "Anomalous Agent Behavior"


class FeedbackStore:
    """Store and retrieve analyst feedback for agent security alerts."""

    def __init__(self, kb: Optional[KnowledgeBase] = None) -> None:
        self.kb = kb or KnowledgeBase()

        client = getattr(self.kb, "client", None) or getattr(self.kb, "_client", None)
        if client is None:
            self.kb.initialize()
            client = getattr(self.kb, "client", None) or getattr(self.kb, "_client", None)

        self.client = client
        self.collection = self.client.get_or_create_collection(name=FEEDBACK_COLLECTION)
        logger.info(
            "Feedback collection ready: %s, count=%d",
            FEEDBACK_COLLECTION,
            self.collection.count(),
        )

    def _get_encoder(self) -> Any:
        """Get the embedding model instance from KnowledgeBase."""
        model = getattr(self.kb, "embedding_model", None)
        if isinstance(model, str):
            from src.rag.knowledge_base import _get_embedding_model

            return _get_embedding_model(model)
        if model is not None and hasattr(model, "encode"):
            return model
        from src.rag.knowledge_base import _get_embedding_model

        return _get_embedding_model("BAAI/bge-small-en-v1.5")

    def _encode(self, text: str, normalize: bool = False) -> List[float]:
        """Encode text to embedding vector."""
        encoder = self._get_encoder()
        try:
            if normalize:
                embedding = encoder.encode(text, normalize_embeddings=True)
            else:
                embedding = encoder.encode(text)
        except TypeError:
            embedding = encoder.encode(text)

        if hasattr(embedding, "tolist"):
            return embedding.tolist()
        return list(embedding)

    def record(
        self,
        alert_id: str,
        event: dict,
        label: str,
        notes: str = "",
        metadata_extra: Optional[dict] = None,
    ) -> str:
        """
        Record analyst feedback for an alert event and feed novel zero-day patterns into guardian_threats.
        Raises ValueError if label is not recognized.
        """
        norm_label = str(label).lower().replace("-", "_").replace(" ", "_").strip()
        if norm_label in ("resolve", "resolved", "tp"):
            clean_label = "true_positive"
        elif norm_label in ("false_positive", "fp", "safe"):
            clean_label = "false_positive"
        elif norm_label in ("uncertain",):
            clean_label = "uncertain"
        else:
            clean_label = norm_label

        if clean_label not in {"true_positive", "false_positive", "uncertain"}:
            raise ValueError(
                f"Invalid feedback label '{label}'. Must be one of: {sorted(VALID_LABELS)}"
            )

        query_text = build_query_from_event(event)
        doc_id = f"fb:{alert_id}:{uuid.uuid4().hex[:8]}"

        main_agent = event.get("main_agent") if isinstance(event.get("main_agent"), dict) else {}
        sub_agent = event.get("sub_agent") if isinstance(event.get("sub_agent"), dict) else {}
        action = event.get("action") if isinstance(event.get("action"), dict) else {}

        metadata: Dict[str, Any] = {
            "alert_id": alert_id,
            "label": clean_label,
            "notes": str(notes)[:500],
            "timestamp": time.time(),
            "agent_name": str(main_agent.get("name", "")),
            "sub_agent_name": str(sub_agent.get("name", "")),
            "action_tool": str(action.get("tool", "")),
        }

        if metadata_extra and isinstance(metadata_extra, dict):
            metadata.update(metadata_extra)

        cleaned_metadata: Dict[str, Any] = {}
        for k, v in metadata.items():
            if isinstance(v, (str, int, float, bool)):
                cleaned_metadata[k] = v
            elif v is None:
                cleaned_metadata[k] = ""
            else:
                cleaned_metadata[k] = str(v)

        embedding = self._encode(query_text)

        self.collection.add(
            ids=[doc_id],
            documents=[query_text],
            embeddings=[embedding],
            metadatas=[cleaned_metadata],
        )

        logger.info("Recorded feedback %s for alert %s", clean_label, alert_id)

        # Active Learning for novel threats (Zero-Days) into guardian_threats
        learned_label = None
        if clean_label == "true_positive":
            learned_label = "malicious"
        elif clean_label == "false_positive":
            learned_label = "safe"

        if learned_label:
            extracted_pattern = _extract_or_generate_pattern(
                event, metadata_extra=metadata_extra, notes=notes
            )
            event_details = _format_event_details(event)
            threat_text = f"[LEARNED PATTERN] {extracted_pattern}. Context: {event_details}"
            threat_metadata = {
                "source": "ACTIVE_LEARNING",
                "label": learned_label,
            }

            try:
                threat_collection_name = os.getenv("RAG_COLLECTION_NAME", "guardian_threats")
                threats_col = self.client.get_or_create_collection(name=threat_collection_name)
                threat_embedding = self._encode(threat_text)
                threat_doc_id = f"al:{alert_id}:{uuid.uuid4().hex[:8]}"

                threats_col.add(
                    ids=[threat_doc_id],
                    documents=[threat_text],
                    embeddings=[threat_embedding],
                    metadatas=[threat_metadata],
                )
                logger.info(
                    "Active Learning: added learned pattern '%s' (%s) to %s collection",
                    extracted_pattern,
                    learned_label,
                    threat_collection_name,
                )
            except Exception as exc:
                logger.warning("Active Learning insertion into guardian_threats failed: %s", exc)

        return doc_id

    def find_similar(self, event: dict, top_k: int = 3) -> List[dict]:
        """
        Find previously recorded feedback similar to the given event.
        Returns empty list if store is empty.
        """
        total_docs = self.collection.count()
        if total_docs == 0:
            return []

        query_text = build_query_from_event(event)
        embedding = self._encode(query_text, normalize=True)

        n_results = min(top_k, total_docs)
        if n_results <= 0:
            return []

        results = self.collection.query(
            query_embeddings=[embedding],
            n_results=n_results,
        )

        feedback_list: List[dict] = []
        if results and "documents" in results and results["documents"]:
            docs = results["documents"][0]
            metas = (
                results["metadatas"][0]
                if ("metadatas" in results and results["metadatas"])
                else [{}] * len(docs)
            )
            distances = (
                results["distances"][0]
                if ("distances" in results and results["distances"])
                else [0.0] * len(docs)
            )

            for text, meta, dist in zip(docs, metas, distances):
                meta = meta or {}
                feedback_list.append({
                    "alert_id": str(meta.get("alert_id", "")),
                    "label": str(meta.get("label", "")),
                    "notes": str(meta.get("notes", "")),
                    "timestamp": float(meta.get("timestamp", 0.0) or 0.0),
                    "text": text,
                    "distance": float(dist) if dist is not None else 0.0,
                })

        return feedback_list

    def stats(self) -> Dict[str, int]:
        """Return counts of recorded feedback by label and total."""
        counts = {
            "true_positive": 0,
            "false_positive": 0,
            "uncertain": 0,
            "total": 0,
        }

        data = self.collection.get(include=["metadatas"])
        metadatas = data.get("metadatas") or []

        for meta in metadatas:
            if isinstance(meta, dict):
                lbl = meta.get("label")
                if lbl in counts:
                    counts[lbl] += 1

        counts["total"] = len(metadatas)
        return counts

    def clear(self) -> None:
        """Delete the entire collection and recreate it."""
        client = getattr(self.kb, "client", None) or getattr(self.kb, "_client", None)
        if client is not None:
            try:
                client.delete_collection(name=FEEDBACK_COLLECTION)
            except Exception as exc:
                logger.warning("Error deleting feedback collection during clear: %s", exc)
            self.collection = client.get_or_create_collection(name=FEEDBACK_COLLECTION)
            logger.info("Feedback collection cleared and recreated.")


_default_store: Optional[FeedbackStore] = None


def get_feedback_store() -> FeedbackStore:
    """Return the module-level default FeedbackStore singleton."""
    global _default_store
    if _default_store is None:
        _default_store = FeedbackStore()
    return _default_store


def record_feedback(
    alert_id: str,
    event: dict,
    label: str,
    notes: str = "",
) -> str:
    """Convenience function to record feedback in the default FeedbackStore."""
    return get_feedback_store().record(alert_id, event, label, notes)


def find_similar_feedback(event: dict, top_k: int = 3) -> List[dict]:
    """Convenience function to find similar feedback in the default FeedbackStore."""
    return get_feedback_store().find_similar(event, top_k)


def get_feedback_stats() -> Dict[str, int]:
    """Convenience function to retrieve feedback stats from the default FeedbackStore."""
    return get_feedback_store().stats()
