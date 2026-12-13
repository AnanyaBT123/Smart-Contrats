@echo off
title Smart Contract Security Streamlit Server
echo ============================================================
echo Starting Streamlit Web Dashboard on http://localhost:8501
echo ============================================================
cd /d "%~dp0"
start "" "http://localhost:8501"
python -m streamlit run frontend/app.py --server.port 8501
pause
