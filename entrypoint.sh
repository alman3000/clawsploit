#!/bin/bash
set -e

# ClaWSploit Docker Entrypoint
# Unterstützt nur API-Modus für den OpenFang-Backend-Service

MODE=${1:-api}

if [ "$MODE" != "api" ]; then
  echo "Unbekannter Mode: $MODE"
  echo "Erlaubte Modi: api"
  exit 1
fi

echo "[ClaWSploit] Starte API Server auf http://0.0.0.0:8000"
echo "[ClaWSploit] Dokumentation: http://0.0.0.0:8000/docs"
exec uvicorn api:app --host 0.0.0.0 --port 8000 --reload
