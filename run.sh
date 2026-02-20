#!/bin/bash
cd "$(dirname "$0")"
source venv/bin/activate 2>/dev/null || . venv/Scripts/activate
uvicorn src.main:app --reload --host 0.0.0.0 --port 8000
