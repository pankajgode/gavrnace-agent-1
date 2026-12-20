"""
Threat Radar - Automated sync of new CVEs from NVD API into ChromaDB.
Periodically queries the NVD 2.0 API for newly published CVEs since the last sync,
filters for AI/ML packages, embeds them, and inserts them into ChromaDB.
"""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import requests

logger = logging.getLogger(__name__)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.getenv("NVD_API_KEY")

# Primary AI packages/keywords to query NVD API
CORE_AI_SEARCH_KEYWORDS: List[str] = [
    "langchain",
    "openai",
    "anthropic",
    "transformers",
    "torch",
    "tensorflow",
    "llama",
    "chromadb",
    "vllm",
    "gradio",
    "streamlit",
]

DEFAULT_SYNC_DAYS = 7


def _get_base_dir() -> Path:
    """Return project root directory."""
    return Path(__file__).resolve().parent.parent.parent


def _get_canonical_db_path() -> str:
    try:
        from dotenv import load_dotenv
        load_dotenv(_get_base_dir() / ".env")
    except Exception:
        pass
    env_db = os.getenv("GUARDIAN_DB")
    if env_db:
        p = Path(env_db)
        return str(p if p.is_absolute() else (_get_base_dir() / p))
    return str(_get_base_dir() / "guardian.db")


def get_last_sync_path() -> Path:
    """Return path to data/last_sync.json."""
    return _get_base_dir() / "data" / "last_sync.json"


def get_sync_status() -> Dict[str, Any]:
    """Read Threat Radar sync status from data/last_sync.json and SQLite threat_sync_status."""
    file_data: Optional[Dict[str, Any]] = None
    sync_file = get_last_sync_path()
    db_path = _get_canonical_db_path()
    if sync_file.exists():
        try:
            with open(sync_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict) and (data.get("last_sync") or data.get("sync_time")):
                    file_data = data
        except Exception as exc:
            logger.warning("Could not read last_sync.json (%s): %s", sync_file, exc)

    db_data: Optional[Dict[str, Any]] = None
    try:
        from src.core.database import Database
        db_data = Database(db_path).get_threat_sync_status()
    except Exception as exc:
        logger.debug("Could not read threat_sync_status from DB (%s): %s", db_path, exc)

    chosen: Dict[str, Any]
    if db_data and (db_data.get("last_sync") or db_data.get("sync_time")):
        if not file_data:
            chosen = db_data
        else:
            db_ts = str(db_data.get("last_sync") or "")
            file_ts = str(file_data.get("last_sync") or file_data.get("sync_time") or "")
            chosen = db_data if db_ts >= file_ts else file_data
    elif file_data:
        chosen = file_data
    else:
        chosen = {
            "last_sync": None,
            "sync_time": None,
            "new_threats_added": 0,
            "status": "never_synced",
        }

    logger.info("[THREAT RADAR READ] last_sync.json=%s db_path=%s status=%s", sync_file, db_path, chosen)
    return chosen


def fetch_cves_in_range(
    start_iso: str,
    end_iso: str,
    keyword: Optional[str] = None,
    results_per_page: int = 100,
) -> List[dict]:
    """
    Fetch CVEs from NVD API 2.0 published between start_iso and end_iso.
    Optionally filters by keywordSearch.
    """
    params: Dict[str, Any] = {
        "pubStartDate": start_iso,
        "pubEndDate": end_iso,
        "resultsPerPage": min(results_per_page, 200),
    }
    if keyword:
        params["keywordSearch"] = keyword

    headers: Dict[str, str] = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    try:
        response = requests.get(
            NVD_API_URL, params=params, headers=headers, timeout=25
        )
        if response.status_code in (403, 429):
            logger.warning("NVD rate limited (%d) for keyword '%s'", response.status_code, keyword)
            return []

        response.raise_for_status()
        data = response.json()
        vulnerabilities = data.get("vulnerabilities", [])
        cve_list: List[dict] = []
        if isinstance(vulnerabilities, list):
            for item in vulnerabilities:
                if isinstance(item, dict):
                    if "cve" in item and isinstance(item["cve"], dict):
                        cve_list.append(item["cve"])
                    else:
                        cve_list.append(item)
        return cve_list
    except Exception as exc:
        logger.warning("Error fetching CVEs from NVD (keyword=%s): %s", keyword, exc)
        return []


def is_ai_cve(cve: dict, keywords: List[str]) -> Tuple[bool, str]:
    """
    Determine if a CVE pertains to AI/ML packages based on its ID, descriptions, or tags.
    Returns (True, matched_keyword) or (False, "").
    """
    from src.rag.ingest_cve import _extract_description
    desc = _extract_description(cve.get("descriptions", [])).lower()
    cve_id = cve.get("id", "").lower()
    combined_text = f"{cve_id} {desc}"

    for kw in keywords:
        kw_clean = kw.lower().strip()
        if not kw_clean:
            continue
        if kw_clean in combined_text:
            return True, kw

    return False, ""


def run_sync() -> Dict[str, Any]:
    """
    Execute proactive Threat Radar sync:
    1. Read data/last_sync.json (default 7 days ago if missing).
    2. Query NVD API with pubStartDate and pubEndDate.
    3. Filter results for AI packages.
    4. Embed and insert new CVEs into ChromaDB collection guardian_threats.
    5. Update data/last_sync.json.
    6. Return summary dict {"new_threats_added": int, "sync_time": str}.
    """
    logger.info("[THREAT RADAR] Starting CVE sync...")
    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%S.000")

    # 1. Read last_sync.json
    status = get_sync_status()
    last_sync_val = status.get("last_sync") or status.get("sync_time")

    if last_sync_val:
        try:
            cleaned_str = last_sync_val.replace("Z", "+00:00")
            last_sync_dt = datetime.fromisoformat(cleaned_str)
            if last_sync_dt.tzinfo is None:
                last_sync_dt = last_sync_dt.replace(tzinfo=timezone.utc)
            else:
                last_sync_dt = last_sync_dt.astimezone(timezone.utc)
            if (now_utc - last_sync_dt).days > 115:
                last_sync_dt = now_utc - timedelta(days=DEFAULT_SYNC_DAYS)
        except Exception:
            last_sync_dt = now_utc - timedelta(days=DEFAULT_SYNC_DAYS)
    else:
        last_sync_dt = now_utc - timedelta(days=DEFAULT_SYNC_DAYS)

    start_iso = last_sync_dt.strftime("%Y-%m-%dT%H:%M:%S.000")
    logger.info("[THREAT RADAR] Syncing CVEs from %s to %s", start_iso, now_iso)

    # 2. Query NVD API with pubStartDate and pubEndDate and filter for AI packages
    from src.rag.ingest_cve import AI_PACKAGES, cve_to_document
    from src.rag.knowledge_base import Document, KnowledgeBase

    seen_cves: Dict[str, Tuple[dict, str]] = {}

    for kw in CORE_AI_SEARCH_KEYWORDS:
        cves = fetch_cves_in_range(start_iso=start_iso, end_iso=now_iso, keyword=kw)
        for cve in cves:
            cve_id = cve.get("id")
            if cve_id and cve_id not in seen_cves:
                matched, match_kw = is_ai_cve(cve, AI_PACKAGES)
                if matched:
                    seen_cves[cve_id] = (cve, match_kw)
                else:
                    seen_cves[cve_id] = (cve, kw)
        time.sleep(0.3)

    logger.info("[THREAT RADAR] Found %d matching AI CVEs from NVD", len(seen_cves))

    # 3. Embed and insert into ChromaDB collection guardian_threats
    base_dir = _get_base_dir()
    vectorstore_path = str(base_dir / "data" / "vectorstore")
    kb = KnowledgeBase(persist_directory=vectorstore_path)

    # Check which CVEs are already in collection to avoid duplicates
    new_documents: List[Document] = []
    for cve_id, (cve, kw) in seen_cves.items():
        try:
            existing = kb.collection.get(where={"cve_id": cve_id})
            if existing and existing.get("ids") and len(existing["ids"]) > 0:
                continue
        except Exception:
            pass

        doc = cve_to_document(cve, kw)
        if doc:
            new_documents.append(doc)

    added_count = 0
    if new_documents:
        added_count = kb.add_documents(new_documents)
        logger.info("[THREAT RADAR] Added %d new CVE documents to ChromaDB", added_count)
    else:
        logger.info("[THREAT RADAR] No new unique CVEs to add to ChromaDB")

    # 4. Update data/last_sync.json AND SQLite threat_sync_status
    now_iso_utc = now_utc.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    sync_file = get_last_sync_path()
    db_path = _get_canonical_db_path()
    sync_file.parent.mkdir(parents=True, exist_ok=True)
    sync_payload = {
        "last_sync": now_iso_utc,
        "sync_time": now_iso_utc,
        "new_threats_added": added_count,
        "status": "synced",
    }
    with open(sync_file, "w", encoding="utf-8") as f:
        json.dump(sync_payload, f, indent=2)

    try:
        from src.core.database import Database
        Database(db_path).save_threat_sync_status(
            last_sync=now_iso_utc,
            new_threats_added=added_count,
            status="synced",
        )
    except Exception as db_exc:
        logger.warning("[THREAT RADAR] Could not persist sync status to DB (%s): %s", db_path, db_exc)

    print(
        f"[THREAT RADAR WRITE] last_sync.json={sync_file} db_path={db_path} last_sync={now_iso_utc} status=synced new_threats_added={added_count}",
        flush=True,
    )
    logger.info(
        "[THREAT RADAR WRITE] last_sync.json=%s db_path=%s timestamp=%s added=%d",
        sync_file,
        db_path,
        now_iso_utc,
        added_count,
    )

    return {
        "new_threats_added": added_count,
        "sync_time": now_iso_utc,
        "last_sync": now_iso_utc,
        "status": "synced",
    }
