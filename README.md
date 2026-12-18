# AegisOps – Network Threat Detection and Investigation Platform

## Overview

AegisOps is a network security monitoring platform designed to analyse network traffic, identify suspicious activity, detect anomalies using machine learning, and support threat investigation.

## Key Features

- **Network Flow Management:** Ingest and manage network flow records.
- **PCAP Analysis:** Upload PCAP and PCAPNG files and extract network flows.
- **Rule-Based Threat Detection:** Identify suspicious ports, risky services, unusual protocols, excessive data transfers, and port scans.
- **Machine Learning Anomaly Detection:** Use an Isolation Forest model to identify unusual network behaviour.
- **Automatic Analysis:** Automatically analyse imported network flows using detection rules and the trained ML model.
- **Threat Investigation:** View flow details, detection indicators, analyst assessments, and recommended actions.
- **IP Threat Intelligence:** Classify IP addresses and optionally retrieve external reputation information using AbuseIPDB.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React, TypeScript, Vite, Tailwind CSS |
| Backend | Python, FastAPI |
| Database | SQLite, SQLAlchemy |
| Machine Learning | Scikit-learn, Isolation Forest |
| PCAP Processing | Scapy |
| Testing | Pytest |

## Project Structure

- `backend/` – FastAPI application, database models, APIs, services, and tests.
- `frontend/` – React and TypeScript user interface.
- `ml_models/` – Saved machine learning model artifacts.

## Setup and Execution

### Backend

```bash
cd backend
python -m venv .venv
```

Activate the virtual environment on Windows:

```powershell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Start the backend:

```bash
uvicorn app.main:app --reload
```

API documentation:

`http://127.0.0.1:8000/docs`

### Frontend

Open a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open the local frontend URL displayed in the terminal.

## Testing

Run backend tests from the backend directory:

```bash
python -m pytest tests -v
```

Check Python compilation:

```bash
python -m compileall app
```

Build the frontend:

```bash
npm run build
```

## Machine Learning

AegisOps uses an Isolation Forest model for unsupervised anomaly detection. The model is trained using extracted network-flow features and identifies traffic patterns that differ from learned normal behaviour.

## IP Threat Intelligence

The platform classifies IP addresses and supports optional AbuseIPDB reputation lookups. Configure the `ABUSEIPDB_API_KEY` environment variable to enable external reputation checks for public IP addresses.

## Project Objective

The objective of AegisOps is to combine network traffic analysis, rule-based detection, machine learning, and threat investigation in one platform to make suspicious network activity easier to identify and understand.