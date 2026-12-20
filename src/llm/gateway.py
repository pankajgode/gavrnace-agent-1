"""
Unified Groq -> Ollama -> Deterministic Rules LLM Gateway.

Hard constraints enforced here:
- ONLY Groq and Ollama are used (no OpenAI / Anthropic / Gemini providers).
- Chain: Groq (timeout 4s, 1 retry, token-bucket rate limited) -> Ollama (timeout 8s) -> rules/unavailable.
- Deterministic checks run FIRST; LLM is only invoked for ambiguous scores (30-70).
- LLM verdicts are cached by sha256(content) for 1 hour (3600s, policy-configurable).
- Policy parameters hot-reload from `policy/llm.yaml` and `policy/secrets.yaml`.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
import urllib.request
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from dotenv import load_dotenv

from src.core.policy import get_compiled_rules, get_policy

load_dotenv(Path(__file__).resolve().parent.parent.parent / ".env")

logger = logging.getLogger(__name__)


class TokenBucket:
    """Thread-safe token bucket rate limiter for Groq API calls."""

    def __init__(self, capacity: float = 20.0, refill_per_second: float = 0.5):
        self._lock = threading.Lock()
        self._capacity = float(max(1.0, capacity))
        self._refill = float(max(0.01, refill_per_second))
        self._tokens = self._capacity
        self._last_ts = time.monotonic()

    def configure(self, capacity: float, refill_per_second: float) -> None:
        with self._lock:
            new_cap = float(max(1.0, capacity))
            new_refill = float(max(0.01, refill_per_second))
            if new_cap != self._capacity:
                self._tokens = min(new_cap, self._tokens)
                self._capacity = new_cap
            self._refill = new_refill

    def acquire(self, cost: float = 1.0) -> bool:
        with self._lock:
            now = time.monotonic()
            elapsed = max(0.0, now - self._last_ts)
            self._last_ts = now
            self._tokens = min(self._capacity, self._tokens + elapsed * self._refill)
            if self._tokens >= cost:
                self._tokens -= cost
                return True
            return False

    @property
    def tokens(self) -> float:
        with self._lock:
            now = time.monotonic()
            elapsed = max(0.0, now - self._last_ts)
            return min(self._capacity, self._tokens + elapsed * self._refill)


class SHA256TTLCache:
    """Bounded LRU cache keyed by sha256(content) with TTL (default 1 hour)."""

    def __init__(self, max_entries: int = 1000, ttl_seconds: int = 3600):
        self._lock = threading.Lock()
        self._store: OrderedDict[str, Tuple[Dict[str, Any], float]] = OrderedDict()
        self._max_entries = max(10, int(max_entries))
        self._ttl = max(1, int(ttl_seconds))

    def configure(self, max_entries: int, ttl_seconds: int) -> None:
        with self._lock:
            self._max_entries = max(10, int(max_entries))
            self._ttl = max(1, int(ttl_seconds))

    @staticmethod
    def hash_content(content: str) -> str:
        return hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            item = self._store.get(key)
            if not item:
                return None
            val, ts = item
            if (time.monotonic() - ts) > self._ttl:
                del self._store[key]
                return None
            self._store.move_to_end(key)
            return dict(val)

    def set(self, key: str, value: Dict[str, Any]) -> None:
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            elif len(self._store) >= self._max_entries:
                self._store.popitem(last=False)
            self._store[key] = (dict(value), time.monotonic())

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


_GROQ_BUCKET = TokenBucket()
_VERDICT_CACHE = SHA256TTLCache()
_STATS_LOCK = threading.Lock()
_HEALTH_STATS: Dict[str, Any] = {
    "active_tier": "groq",
    "fallback_count": 0,
    "groq_success": 0,
    "groq_failures": 0,
    "ollama_success": 0,
    "ollama_failures": 0,
    "rules_only": 0,
    "cache_hits": 0,
    "rate_limited": 0,
    "last_error": "",
}


def get_llm_health() -> Dict[str, Any]:
    """Return runtime telemetry for active LLM tier and fallback counters."""
    with _STATS_LOCK:
        return {
            **dict(_HEALTH_STATS),
            "groq_tokens_available": round(_GROQ_BUCKET.tokens, 2),
        }


def reset_llm_cache() -> None:
    _VERDICT_CACHE.clear()


def _record_stat(field: str, active_tier: Optional[str] = None, error: Optional[str] = None) -> None:
    with _STATS_LOCK:
        _HEALTH_STATS[field] = int(_HEALTH_STATS.get(field, 0)) + 1
        if active_tier is not None:
            _HEALTH_STATS["active_tier"] = active_tier
        if error is not None:
            _HEALTH_STATS["last_error"] = str(error)[:200]


def _get_llm_config() -> Dict[str, Any]:
    pol = get_policy("llm") or {}
    llm = pol.get("llm") or {}
    groq = llm.get("groq") or {}
    ollama = llm.get("ollama") or {}
    cache = llm.get("cache") or {}
    gating = llm.get("gating") or {}
    rl = groq.get("rate_limit") or {}

    _GROQ_BUCKET.configure(
        capacity=float(rl.get("capacity", 20)),
        refill_per_second=float(rl.get("refill_per_second", 0.5)),
    )
    _VERDICT_CACHE.configure(
        max_entries=int(cache.get("max_entries", 1000)),
        ttl_seconds=int(cache.get("ttl_seconds", 3600)),
    )
    return {
        "groq_timeout": float(groq.get("timeout_seconds", 4.0)),
        "groq_retries": int(groq.get("max_retries", 1)),
        "groq_models": list(groq.get("models") or ["openai/gpt-oss-20b", "llama-3.3-70b-versatile"]),
        "ollama_timeout": float(ollama.get("timeout_seconds", 8.0)),
        "ollama_model": str(os.getenv("OLLAMA_MODEL") or ollama.get("default_model") or "llama3"),
        "ollama_host": str(os.getenv("OLLAMA_HOST") or ollama.get("host") or "http://localhost:11434").rstrip("/"),
        "ambiguous_min": int(gating.get("ambiguous_min", 30)),
        "ambiguous_max": int(gating.get("ambiguous_max", 70)),
    }


def evaluate_deterministic_rules(action: str, target: str) -> Dict[str, Any]:
    """
    Run policy/secrets.yaml deterministic rules BEFORE any LLM call.
    Returns {score: int, reasons: List[str], extracted_pattern: str, decision: str, layer: 'rules'}.
    """
    text = f"{target or ''}"
    act_l = str(action or "").lower()
    reasons: List[str] = []
    score = 0
    pattern = ""

    # 1. Exact leaked secrets / shadow hashes -> immediate critical score
    for entry, rx in get_compiled_rules("secrets", "local_malicious_signatures"):
        if rx.search(text):
            pts = int(entry.get("score", 95))
            score = max(score, pts)
            reasons.append(str(entry.get("description") or entry.get("name") or "Malicious secret signature"))
            if not pattern:
                pattern = str(entry.get("name") or "Malicious Secret Signature")

    # 2. High-confidence malicious command/prompt rules
    for entry, rx in get_compiled_rules("secrets", "malicious_command_rules"):
        if rx.search(text):
            pts = int(entry.get("score", 90))
            score = max(score, pts)
            reasons.append(str(entry.get("reason") or entry.get("name") or "Malicious command pattern"))
            if not pattern:
                pattern = "Malicious Prompt"

    # 3. Ambiguous signals (30-70 -> will trigger LLM if not already >70 or reduced by benign context)
    for entry, rx in get_compiled_rules("secrets", "ambiguous_signals"):
        if rx.search(text):
            pts = int(entry.get("score", 50))
            score = max(score, pts)
            reasons.append(str(entry.get("reason") or entry.get("name") or "Ambiguous security signal"))
            if not pattern:
                pattern = str(entry.get("name") or "Ambiguous Signal")

    # Action-level hints if nothing matched yet
    if score == 0:
        if any(k in act_l for k in ("exfil", "admin")):
            score = 50
            reasons.append(f"Action type requires verification: {action}")
        elif any(k in act_l for k in ("execute:shell", "execute:code", "execute:python")):
            # Shell execution with plain/short target is ambiguous unless clearly destructive/safe
            if len(text.strip()) > 0:
                score = 45
                reasons.append(f"Dynamic execution event: {action}")

    # 4. Benign context reductions (resumes, LinkedIn bios, normal engineering explanations, pip/npm install)
    benign_reduction = 0
    benign_hits: List[str] = []
    for entry, rx in get_compiled_rules("secrets", "benign_context_indicators"):
        if rx.search(text):
            benign_reduction += int(entry.get("reduction", 20))
            benign_hits.append(str(entry.get("name") or "benign_context"))

    # Never reduce if an actual leaked secret signature matched (not merely discussing "AWS_SECRET" as text)
    has_real_secret = any(
        rx.search(text) for _, rx in get_compiled_rules("secrets", "local_malicious_signatures")
    )
    if benign_reduction > 0 and not has_real_secret:
        score = max(0, score - benign_reduction)
        if score < 30 and not pattern:
            pattern = "Benign Document"
        reasons.append(f"Benign context matched ({', '.join(benign_hits)})")

    if score >= 70:
        decision = "block"
    elif score >= 30:
        decision = "ambiguous"
    else:
        decision = "allow"
        if not pattern:
            pattern = "Benign Activity"

    return {
        "score": int(max(0, min(100, score))),
        "risk_score": int(max(0, min(100, score))),
        "reasons": reasons,
        "extracted_pattern": pattern or f"{action} on {target}"[:60],
        "decision": decision,
        "layer": "rules",
    }


def _extract_json_object(raw: str) -> Dict[str, Any]:
    s = (raw or "").strip()
    if not s:
        return {}
    try:
        parsed = json.loads(s)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        start = s.find("{")
        end = s.rfind("}")
        if start != -1 and end > start:
            try:
                parsed = json.loads(s[start : end + 1])
                return parsed if isinstance(parsed, dict) else {}
            except Exception:
                return {}
        return {}


def call_llm_json(
    system_prompt: str,
    user_prompt: str,
    *,
    temperature: float = 0.0,
    cache_namespace: str = "default",
    use_cache: bool = True,
) -> Tuple[Optional[Dict[str, Any]], str]:
    """
    Execute Groq (timeout 4s, 1 retry) -> Ollama (timeout 8s) returning (parsed_json, layer).
    Layer is 'groq', 'ollama', or 'unavailable'.
    Caches verdicts by sha256(cache_namespace + system_prompt + user_prompt) for 1 hour.
    """
    cfg = _get_llm_config()
    cache_key = _VERDICT_CACHE.hash_content(f"{cache_namespace}|{system_prompt}|{user_prompt}")
    if use_cache:
        cached = _VERDICT_CACHE.get(cache_key)
        if cached is not None:
            _record_stat("cache_hits")
            cached_layer = str(cached.pop("__cached_layer", "groq"))
            return cached, cached_layer

    # ── Tier 1: Groq (timeout 4s, max 1 retry => up to 2 attempts total) ──
    groq_api_key = os.getenv("GROQ_API_KEY", "").strip()
    if groq_api_key:
        if not _GROQ_BUCKET.acquire(1.0):
            _record_stat("rate_limited")
            _record_stat("fallback_count", error="Groq token-bucket rate limit reached")
            logger.debug("Groq token-bucket exhausted; falling back to Ollama")
        else:
            try:
                from groq import Groq

                client = Groq(
                    api_key=groq_api_key,
                    timeout=cfg["groq_timeout"],
                    max_retries=0,
                )
                env_model = os.getenv("GROQ_MODEL", "").strip()
                models: List[str] = []
                for m in [env_model] + cfg["groq_models"]:
                    if m and m not in models:
                        models.append(m)

                max_attempts = 1 + max(0, int(cfg["groq_retries"]))
                last_err: Optional[Exception] = None

                for attempt in range(max_attempts):
                    for model_name in models:
                        try:
                            resp = client.chat.completions.create(
                                model=model_name,
                                messages=[
                                    {"role": "system", "content": system_prompt},
                                    {"role": "user", "content": user_prompt},
                                ],
                                response_format={"type": "json_object"},
                                temperature=temperature,
                                timeout=cfg["groq_timeout"],
                            )
                            raw = resp.choices[0].message.content or "{}"
                            parsed = _extract_json_object(raw)
                            if parsed:
                                _record_stat("groq_success", active_tier="groq", error="")
                                parsed_out = {**parsed, "_model": model_name}
                                if use_cache:
                                    _VERDICT_CACHE.set(cache_key, {**parsed_out, "__cached_layer": "groq"})
                                return parsed_out, "groq"
                        except Exception as model_err:
                            last_err = model_err
                            err_s = str(model_err).lower()
                            if "decommissioned" in err_s or "model_not_found" in err_s or "does not exist" in err_s:
                                continue
                            break
                    if attempt + 1 < max_attempts:
                        time.sleep(0.25)

                if last_err is not None:
                    raise last_err
            except Exception as groq_err:
                _record_stat("groq_failures")
                _record_stat("fallback_count", error=str(groq_err))
                logger.debug("Groq call failed (%s); falling back to Ollama", groq_err)

    # ── Tier 2: Ollama (timeout 8s) ──
    try:
        ollama_host = cfg["ollama_host"].replace("://localhost", "://127.0.0.1")
        ollama_url = f"{ollama_host}/api/generate"
        payload = json.dumps({
            "model": cfg["ollama_model"],
            "prompt": f"{system_prompt}\n\n{user_prompt}",
            "stream": False,
            "options": {"temperature": temperature},
        }).encode("utf-8")

        req = urllib.request.Request(
            ollama_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=cfg["ollama_timeout"]) as resp:
            body = json.loads(resp.read().decode("utf-8"))

        parsed = _extract_json_object(str(body.get("response") or ""))
        if parsed:
            _record_stat("ollama_success", active_tier="ollama", error="")
            parsed_out = {**parsed, "_model": cfg["ollama_model"]}
            if use_cache:
                _VERDICT_CACHE.set(cache_key, {**parsed_out, "__cached_layer": "ollama"})
            return parsed_out, "ollama"
    except Exception as ollama_err:
        _record_stat("ollama_failures", active_tier="rules", error=str(ollama_err))
        logger.debug("Ollama call failed: %s", ollama_err)

    _record_stat("rules_only", active_tier="rules")
    return None, "unavailable"
