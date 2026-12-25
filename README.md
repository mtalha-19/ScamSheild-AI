# 🛡️ ScamShield AI
### AI-Powered Digital Scam Detection & Protection Platform

ScamShield AI is an AI-powered cybersecurity platform designed to identify potential online scams, phishing URLs, fraudulent emails, and suspicious messages. It combines rule-based detection, threat intelligence, risk scoring, and AI-generated explanations to help users recognize digital threats and make safer online decisions.

---

## 🚀 Project Overview

Online scams and phishing attacks are becoming increasingly sophisticated. Fraudsters use deceptive websites, fake emails, SMS messages, and social engineering techniques to steal personal information and financial credentials.

**ScamShield AI** aims to make digital threat detection easier by allowing users to submit suspicious content and receive an analysis report containing:

- Risk score and threat classification.
- Detected suspicious indicators.
- URL and domain analysis.
- Threat intelligence results.
- AI-generated explanations.
- Recommended safety actions.

The platform is designed to provide understandable security insights rather than simply labeling content as safe or dangerous.

## ✨ Key Features

- **URL Scanner:** Analyzes suspicious URLs and identifies potentially dangerous characteristics.
- **Message Analyzer:** Examines emails, SMS messages, and other text-based content for scam indicators.
- **Threat Intelligence:** Integrates external threat intelligence services to check URL reputation.
- **Risk Scoring:** Calculates risk scores using detected indicators and predefined rules.
- **AI Explanations:** Converts technical findings into easy-to-understand explanations.
- **Safety Recommendations:** Provides actionable suggestions to help users avoid potential scams.
- **Scan History:** Maintains a record of previous scans.
- **Interactive Dashboard:** Displays scan statistics and threat classifications.

## 🧠 How It Works

1. The user submits a suspicious URL, email, or message.
2. The backend validates the submitted content.
3. The relevant analysis module examines suspicious characteristics.
4. Threat intelligence services provide reputation information where available.
5. The risk engine calculates a risk score and classification.
6. The AI explanation service describes the detected findings.
7. The result is returned to the frontend and relevant scan metadata is stored.

### Risk Classification

| Risk Score | Classification |
|---|---|
| 0–29 | LOW |
| 30–59 | SUSPICIOUS |
| 60–100 | HIGH |
| N/A | INCONCLUSIVE |

*Risk scores are heuristic indicators, not statistically calibrated probabilities. A LOW result does not guarantee that content is safe.*

## 🛠️ Technology Stack

| Component | Technologies |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, FastAPI |
| Database | SQLite, SQLAlchemy |
| Data Validation | Pydantic |
| Threat Intelligence | VirusTotal API, optional URLhaus |
| AI Integration | LLM API |
| Charts | Chart.js |
| Testing | Pytest |
| Version Control | Git and GitHub |
| Deployment | Render or another compatible hosting platform |

## 🏗️ Project Architecture

```text
                   USER
                     |
                     v
              FRONTEND (HTML/CSS/JS)
                     |
                     v
                FASTAPI BACKEND
                     |
             INPUT VALIDATION
                     |
          +----------+----------+
          |                     |
          v                     v
     URL ANALYZER         MESSAGE ANALYZER
          |                     |
          +----------+----------+
                     |
                     v
              THREAT INTELLIGENCE
                     |
                     v
                 RISK ENGINE
                     |
                     v
              AI EXPLANATION
                     |
                     v
                SQLITE DATABASE
                     |
                     v
              ANALYSIS RESULTS
                     |
                     v
                  USER
```

## 📂 Project Structure

```text
ScamShield-AI/
│
├── backend/
│   └── app/
│       ├── __init__.py
│       ├── main.py
│       ├── config.py
│       ├── database.py
│       ├── models.py
│       ├── schemas.py
│       │
│       ├── routes/
│       │   ├── __init__.py
│       │   ├── url_routes.py
│       │   ├── message_routes.py
│       │   └── dashboard_routes.py
│       │
│       ├── analyzers/
│       │   ├── __init__.py
│       │   ├── url_analyzer.py
│       │   ├── message_analyzer.py
│       │   └── risk_engine.py
│       │
│       └── services/
│           ├── __init__.py
│           ├── threat_intel.py
│           └── ai_explainer.py
│
├── frontend/
│   ├── index.html
│   ├── scanner.html
│   ├── dashboard.html
│   ├── css/
│   │   └── style.css
│   └── js/
│       ├── app.js
│       ├── scanner.js
│       └── dashboard.js
│
├── tests/
│   ├── test_url.py
│   ├── test_message.py
│   ├── test_risk_engine.py
│   └── test_api.py
│
├── docs/
│   └── api-contract.md
│
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

## ⚙️ Installation & Setup

Follow these steps to run the project locally.

### 1. Clone the repository

```bash
git clone https://github.com/YOUR-USERNAME/ScamShield-AI.git
```

```bash
cd ScamShield-AI
```

Replace `YOUR-USERNAME` with your GitHub username or organization.

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then activate the environment again.

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Configure environment variables

Create a `.env` file in the project root using `.env.example` as a template.

Example:

```env
APP_NAME=ScamShield AI
DATABASE_URL=sqlite:///./scamshield.db

VIRUSTOTAL_API_KEY=
AI_API_KEY=
```

Add the appropriate API keys when available.

**Important:** Never upload your `.env` file or API keys to GitHub.

### 5. Run the backend

From the project root:

```bash
uvicorn backend.app.main:app --reload
```

### 6. Open the application

Once the backend is running, visit:

| Resource | URL |
|---|---|
| Application | http://127.0.0.1:8000/ |
| API Health | http://127.0.0.1:8000/api/health |
| API Documentation | http://127.0.0.1:8000/docs |

FastAPI serves the frontend (`frontend/`) from the same address, so no extra setup or CORS configuration is needed. Pages: Home (`/`), Scanner (`/scanner.html`), Dashboard (`/dashboard.html`).

## 🔌 API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/health` | Checks application status |
| POST | `/api/scan/url` | Analyzes a suspicious URL |
| POST | `/api/scan/message` | Analyzes suspicious text |
| GET | `/api/history` | Retrieves previous scans |
| GET | `/api/dashboard` | Retrieves dashboard statistics |

Interactive API documentation is available through FastAPI Swagger UI at `/docs`.

## 🧪 Testing

Run the test suite from the project root:

```bash
pytest
```

Testing should cover:

- Legitimate URLs and messages.
- Suspicious URLs and messages.
- Malformed inputs.
- Risk score calculations.
- Threat intelligence failures.
- AI service failures.
- API response validation.
- Database operations.

Actual performance metrics should be calculated using a labeled test dataset rather than assumed.

## 👥 Team Contributions

This project is being developed collaboratively by a team of four members.

| Member | Responsibilities |
|---|---|
| Member 1 | Backend Architecture, Database & API Integration |
| Member 2 | URL Scanner & Threat Intelligence |
| Member 3 | Message Analyzer, Risk Engine & AI Integration |
| Member 4 | Frontend, Dashboard & User Experience |

## 🔐 Security & Privacy

ScamShield AI follows several security principles:

- API keys are stored in backend environment variables.
- Submitted URLs are analyzed without automatically visiting them.
- User input is validated before processing.
- External API failures are handled without assuming content is safe.
- Sensitive message content should not be stored by default.
- AI explanations are generated using detected evidence rather than unrestricted model decisions.

## 🎯 Project Goals

Our primary goal is to build an accessible and practical digital scam detection platform that combines cybersecurity techniques with AI-assisted explanations.

The project also aims to demonstrate how Python, APIs, threat intelligence, and AI services can be integrated into a real-world application.

## 🔮 Future Improvements

Potential future features include:

- Urdu-language scam explanations.
- QR-code phishing detection.
- Screenshot and OCR-based scam analysis.
- Browser extension integration.
- Advanced phishing detection models.
- Improved threat intelligence coverage.
- User accounts and personalized security reports.

## ⚠️ Disclaimer

ScamShield AI is an educational and risk-assessment tool. It does not guarantee the detection of every scam, phishing attempt, or malicious website.

A LOW risk score should never be interpreted as proof that content is safe. Users should always exercise caution when sharing personal information or making financial transactions online.

## 📌 Project Status

**Status:** All backend modules and the three frontend pages are implemented. Tests: `python -m pytest`. Offline accuracy report: `python tests/evaluate_messages.py` (run with `PYTHONPATH=.`).

Without a `VIRUSTOTAL_API_KEY`, URL scans return `partial` status (rules only); this is expected. Add the key to `.env` to enable threat intelligence.

Built as a university hackathon project.

---

**ScamShield AI — Think Before You Click. Stay Safe Online.**
