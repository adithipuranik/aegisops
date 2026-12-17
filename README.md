# AegisOps
### AI-Powered Network Threat Detection and Security Intelligence Platform

AegisOps is a network security monitoring platform designed to analyze network traffic flows, identify suspicious activities using rule-based threat detection, assign risk scores, and provide security analytics through an interactive dashboard.

The platform helps visualize network activity, monitor detected threats, analyze severity distributions, track threat trends, and export threat history for further investigation.

## Features

### Network Monitoring
- Analyze network flow data.
- Monitor source and destination IP addresses.
- View network protocols and traffic statistics.
- Track packet and byte information.

### Threat Detection
- Rule-based network threat detection.
- Detection of suspicious port activity.
- Port scan detection.
- Threat severity classification: LOW, MEDIUM, HIGH, and CRITICAL.
- Risk scoring on a scale of 0–100.
- Persistent threat history.
- Duplicate detection prevention based on flow and rule identifiers.

### Security Analytics
- Threat distribution by severity.
- Rule-wise threat statistics.
- Average and maximum risk scores.
- Daily threat trend analysis.

### Dashboard
- Interactive Security Overview dashboard.
- Network flow statistics.
- Threat monitoring and analytics visualizations.
- CSV export of threat history.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React, TypeScript |
| Frontend Build Tool | Vite |
| Backend | Python, FastAPI |
| Database | SQLite |
| ORM | SQLAlchemy |
| API Testing | Pytest, FastAPI TestClient |

## Project Structure

```text
aegisops/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── db/
│   │   ├── models/
│   │   ├── schemas/
│   │   └── services/
│   ├── tests/
│   │   └── test_threat_detection.py
│   ├── aegisops.db
│   └── requirements.txt
├── datasets/
├── docs/
├── frontend/
│   ├── src/
│   ├── public/
│   ├── package.json
│   └── vite.config.ts
├── infrastructure/
├── ml-engine/
├── network-monitor/
├── notebooks/
├── scripts/
├── streaming/
└── README.md
```

## Backend API Endpoints

Base URL:

```text
http://localhost:8000/api/v1
```

| Endpoint | Method | Description |
|---|---|---|
| `/network-flows/` | GET | Retrieve network flow information |
| `/threat-detection/` | GET | Analyze network flows and detect threats |
| `/threat-detection/history` | GET | Retrieve persistent threat history |
| `/threat-detection/analytics/severity` | GET | Retrieve severity analytics |
| `/threat-detection/analytics/rules` | GET | Retrieve rule-wise analytics |
| `/threat-detection/analytics/trends` | GET | Retrieve daily threat trends |
| `/threat-detection/export/csv` | GET | Export threat history as CSV |

## Installation and Setup

### Prerequisites

- Python 3.12
- Node.js and npm
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/adithipuranik/aegisops.git
cd aegisops
```

### 2. Set Up the Backend

```powershell
cd backend
python -m venv .venv
```

Activate the virtual environment:

```powershell
..\.venv\Scripts\Activate.ps1
```

Install backend dependencies:

```powershell
python -m pip install -r requirements.txt
```

Start the FastAPI server:

```powershell
python -m uvicorn app.main:app --reload
```

Backend URL:

```text
http://localhost:8000
```

API documentation:

```text
http://localhost:8000/docs
```

### 3. Set Up the Frontend

Open a new terminal:

```powershell
cd frontend
npm install
npm run dev
```

Frontend URL:

```text
http://localhost:5173
```

## Testing

Backend automated tests are implemented using Pytest.

Run the tests from the backend directory:

```powershell
python -m pytest tests\test_threat_detection.py -v
```

The test suite validates:

- Threat history retrieval.
- Severity filtering.
- Invalid severity validation.
- Severity analytics.
- Rule analytics.
- Trend analytics.
- CSV export.

The test database uses an isolated in-memory SQLite database.

## Production Build

Build the frontend for production:

```powershell
cd frontend
npm run build
```

## Project Objective

The objective of AegisOps is to develop a network security intelligence platform that combines network flow analysis, threat detection, risk scoring, and security analytics to support the monitoring and investigation of suspicious network activities.

## License

This project is currently under development.
## Machine Learning-Based Anomaly Detection

AegisOps uses the Isolation Forest algorithm from Scikit-learn to identify unusual patterns in network traffic.

### How It Works

1. Network flow records are retrieved from the database.
2. Relevant traffic features are extracted, including source port, destination port, flow duration, packet count, byte count, and protocol.
3. The Isolation Forest model is trained using the extracted features.
4. The trained model is saved using Joblib for future analysis.
5. New analysis requests use the saved model to classify network flows as ANOMALY or NORMAL.

### Model Configuration

- Algorithm: Isolation Forest
- Library: Scikit-learn
- Number of estimators: 100
- Random state: 42
- Default contamination: 0.05 (5%)
- Minimum training records: 5

### ML API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/v1/anomaly-detection/status` | Checks model availability and training information |
| POST | `/api/v1/anomaly-detection/train` | Trains and saves the anomaly detection model |
| GET | `/api/v1/anomaly-detection/analyze` | Analyzes stored network flows |

### Anomaly Detection Results

The analysis returns:
- Total flows analyzed
- Total anomalies detected
- Total normal flows
- Prediction for each flow
- Anomaly score for each flow

Anomaly scores are model decision values, not probabilities.

**Important:** An anomaly indicates unusual network behaviour. It does not independently confirm a cyberattack. The model's output should be investigated alongside rule-based detections and other security evidence.

### Model Storage

The trained model is saved at:

`ml_models/isolation_forest.joblib`

Generated model files are excluded from Git using `.gitignore`.

### Testing

The backend automated test suite includes:

- Anomaly detection and model training tests
- Network flow ingestion tests
- Threat detection and analytics tests
- CSV export tests

Latest verification:
- Backend: 16 tests passed
- Frontend: Production build completed successfully