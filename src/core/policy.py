"""
Policy loader & hot-reload engine for Guardian Agent (`policy/*.yaml`).

All patterns, thresholds, allowlists, blocklists, and LLM timeouts live in YAML
files under `policy/` and automatically reload whenever a file's mtime changes.
"""

from __future__ import annotations

import logging
import os
import re
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

logger = logging.getLogger(__name__)

_DEFAULT_POLICY_DIR = Path(__file__).resolve().parent.parent.parent / "policy"


def _resolve_policy_dir(policy_dir: Optional[Path] = None) -> Path:
    if policy_dir is not None:
        return Path(policy_dir)
    env_dir = os.getenv("GUARDIAN_POLICY_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return _DEFAULT_POLICY_DIR


class PolicyLoader:
    """Thread-safe YAML policy cache with mtime-based hot-reloading."""

    def __init__(self, policy_dir: Optional[Path] = None):
        self._override_dir = Path(policy_dir) if policy_dir is not None else None
        self._lock = threading.RLock()
        self._cache: Dict[str, Dict[str, Any]] = {}
        # Cache keyed by (filename, mtime_ns, size) -> compiled regex entries
        self._regex_cache: Dict[Tuple[str, int, int, str], List[Tuple[Dict[str, Any], re.Pattern[str]]]] = {}

    @property
    def policy_dir(self) -> Path:
        return _resolve_policy_dir(self._override_dir)

    def get(self, name: str, default: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Return parsed YAML policy dictionary, hot-reloading on disk modification."""
        filename = name if name.endswith((".yaml", ".yml")) else f"{name}.yaml"
        path = self.policy_dir / filename

        with self._lock:
            if not path.exists():
                return dict(default or {})

            try:
                stat = path.stat()
                mtime_ns = stat.st_mtime_ns
                size = stat.st_size
            except OSError:
                return dict(default or {})

            cached = self._cache.get(filename)
            if cached and cached["mtime_ns"] == mtime_ns and cached["size"] == size:
                return cached["data"]

            try:
                raw = path.read_text(encoding="utf-8")
                parsed = yaml.safe_load(raw) or {}
                if not isinstance(parsed, dict):
                    parsed = {}
            except Exception as exc:
                logger.warning("Failed to parse policy %s: %s", path, exc)
                if cached:
                    return cached["data"]
                return dict(default or {})

            self._cache[filename] = {
                "mtime_ns": mtime_ns,
                "size": size,
                "data": parsed,
            }
            # Invalidate compiled regexes for old mtimes of this file
            stale = [k for k in self._regex_cache if k[0] == filename and (k[1] != mtime_ns or k[2] != size)]
            for k in stale:
                self._regex_cache.pop(k, None)
            return parsed

    def get_compiled_rules(
        self,
        policy_name: str,
        section: str,
        flags: int = 0,
    ) -> List[Tuple[Dict[str, Any], re.Pattern[str]]]:
        """Compile and cache regex entries `{name, pattern, ...}` from `policy[section]`."""
        filename = policy_name if policy_name.endswith((".yaml", ".yml")) else f"{policy_name}.yaml"
        path = self.policy_dir / filename
        data = self.get(filename)

        with self._lock:
            cached = self._cache.get(filename)
            mtime_ns = cached["mtime_ns"] if cached else 0
            size = cached["size"] if cached else 0
            cache_key = (filename, mtime_ns, size, f"{section}:{flags}")
            if cache_key in self._regex_cache:
                return self._regex_cache[cache_key]

            compiled: List[Tuple[Dict[str, Any], re.Pattern[str]]] = []
            entries = data.get(section) or []
            if isinstance(entries, list):
                for entry in entries:
                    if not isinstance(entry, dict) or not entry.get("pattern"):
                        continue
                    try:
                        pat = re.compile(str(entry["pattern"]), flags)
                        compiled.append((entry, pat))
                    except re.error as exc:
                        logger.warning("Invalid regex in %s[%s] (%s): %s", path.name, section, entry.get("name"), exc)
            self._regex_cache[cache_key] = compiled
            return compiled

    def clear_cache(self) -> None:
        with self._lock:
            self._cache.clear()
            self._regex_cache.clear()


_GLOBAL_LOADER = PolicyLoader()


def get_policy(name: str, default: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Convenience accessor on the singleton hot-reloading policy loader."""
    return _GLOBAL_LOADER.get(name, default=default)


def get_compiled_rules(
    policy_name: str,
    section: str,
    flags: int = 0,
) -> List[Tuple[Dict[str, Any], re.Pattern[str]]]:
    """Convenience accessor for compiled regex rules in a policy section."""
    return _GLOBAL_LOADER.get_compiled_rules(policy_name, section, flags=flags)


def get_policy_loader() -> PolicyLoader:
    return _GLOBAL_LOADER
