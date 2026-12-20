@echo off
title Guardian Agent - Boot Sequence
echo Starting all services in separate windows...

start "Guardian Extension" cmd /k ".venv-rag\Scripts\python.exe extension_server.py"
start "Guardian WebSocket" cmd /k ".venv-rag\Scripts\python.exe -m src.web.websocket"
start "Guardian RAG API" cmd /k ".venv-rag\Scripts\python.exe -m src.rag.api"
start "Guardian Dashboard" cmd /k ".venv-rag\Scripts\python.exe -m src.web.dashboard"
start "Guardian OS Monitor" cmd /k ".venv-rag\Scripts\python.exe -m src.core.os_monitor"
start "Guardian Radar" cmd /k ".venv-rag\Scripts\python.exe run_threat_radar.py"

echo Starting Frontend...
cd frontend
start "Guardian Frontend" cmd /k "npm run dev"