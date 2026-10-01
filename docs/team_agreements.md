# Team Governance & Architecture Agreement

**Date**: 2026-09-30  
**Status**: ACTIVE & APPROVED  

## Ownership Matrix

| Module | Primary Owner | Scope & Responsibilities |
| :--- | :--- | :--- |
| `src/main.py` | **Person C** | CLI commands, entrypoints, configuration flags (`--config`, `--port`, `--model`), graceful signal shutdown (`SIGINT`/`SIGTERM`). |
| `src/ui.py` | **Person C** | Terminal Rich UI, ASCII tables, risk badges, interactive command menus. |
| `src/core/` & `src/database.py` | **Person A** | Database schemas, migrations, SQLite connection pooling, entity persistence. |
| `src/web/` | **Person A** | Flask-SocketIO server (`port 5001`), Web Dashboard UI (`port 5003`). |
| `src/rag/` & `src/llm/` | **Person B** | ChromaDB vector store, CTI/ATLAS ingest, RAG REST API (`port 5002`), LLM Risk Analyzer. |
| `src/reporting/` & `src/reports/` | **Person C** | Compliance PDF/JSON/CSV generator, Splunk HEC SIEM Exporter. |
| `guardian_extension/` | **Person A** | Chrome extension manifest v3, popup UI, content script DOM interceptors. |

---

## Guidelines for Cross-Module Changes
1. All database modifications must retain backward compatibility with schema migrations.
2. Person C retains merge authority for `src/main.py`, `src/ui.py`, and `requirements.txt`.
3. All dependencies must be specified in `requirements.txt` with minimum versions.
