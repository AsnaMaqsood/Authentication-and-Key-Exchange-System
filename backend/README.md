# Backend API + Gateway

This backend exposes HTTP endpoints for the frontend and runs the existing gateway (TCP/UDP) listeners internally.

## Install

```powershell
# From repo root
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt
```

## Run

```powershell
python backend/api_server.py
```

This starts:
- Flask API on http://127.0.0.1:5000
- Gateway TCP (8000) and UDP (9000) listeners in background threads

## Endpoints
- POST `/sensor/register` { sensorId }
- POST `/user/register` { username, password }
- POST `/bind` { username, sensorId }
- POST `/authenticate` { username, password, sensorId }
- GET `/logs` – M1–M4 flow
- POST `/logs/clear`
