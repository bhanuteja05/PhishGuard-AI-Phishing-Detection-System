# PhishGuard AI — Phishing URL Detection & Threat Intelligence Platform

[![PhishGuard CI](https://github.com/bhanuteja05/PhishGuard-AI-Phishing-Detection-System/actions/workflows/ci.yml/badge.svg)](https://github.com/bhanuteja05/PhishGuard-AI-Phishing-Detection-System/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white)](requirements.txt)
[![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi&logoColor=white)](backend/app.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

PhishGuard AI is an AppSec & threat-detection web application that detects phishing URLs using **scikit-learn RandomForest ML (12 features)**, **lexical/IDN punycode & Shannon entropy heuristics**, **SSRF protection**, **rate limiting**, and **optional threat intelligence feeds** (VirusTotal v3, OpenPhish, PhishTank).

## Architecture

```mermaid
flowchart LR
    UI["Dark-Mode Web Dashboard<br/>(Single & Batch Scan)"] --> API["FastAPI Backend<br/>(Rate Limiter + SSRF Guard)"]
    API --> Heur["Lexical / Punycode /<br/>Entropy Heuristics"]
    API --> ML["RandomForest Classifier<br/>(12 Features)"]
    API --> TI["Threat Intel Feeds<br/>(VT v3 / OpenPhish / PhishTank)"]
    Heur --> Score["Threat Scoring Engine<br/>(0–100: SAFE / SUSPICIOUS / PHISHING)"]
    ML --> Score
    TI --> Score
    Score --> DB[("SQLite History &<br/>Stats API")]
```

---

## Live Dashboard Preview

![PhishGuard AI Threat Detection Dashboard](docs/screenshots/dashboard.png)

### Features

- **URL Analysis**
  - Domain age estimation (WHOIS).
  - SSL/TLS certificate presence check.
  - URL structure features: length, number of dots, subdomains, hyphens.
  - Detection of IP-based URLs and `@` symbol.
  - Suspicious keyword detection (e.g., `login`, `verify`, `banking`).

- **Machine Learning Model**
  - Python / scikit-learn RandomForest classifier.
  - Features:
    - URL length, dots, hyphens.
    - Presence of HTTPS.
    - Suspicious characters (`@`) and IP usage.
    - Domain age in days.
    - Suspicious keyword count.
  - Outputs a phishing probability used in the final threat score.

- **Threat Intelligence Integrations (Optional)**
  - **VirusTotal**: malicious / suspicious votes for the URL.
  - **OpenPhish**: checks if the URL is present in a phishing feed.
  - **PhishTank**: verifies if the URL is a known phishing domain.
  - All integrations are **fail-safe** and optional (controlled by environment variables).

- **Threat Scoring System (0–100)**
  - Weighted blend of:
    - Heuristic URL risk score.
    - Machine learning prediction + probability.
    - Threat intelligence reputation signals.
  - Final classification:
    - `SAFE` (0–39)
    - `SUSPICIOUS` (40–69)
    - `PHISHING` (70–100)

- **Security Dashboard UI**
  - URL input and scan button.
  - Gauge-style threat meter visualization.
  - Classification badges (SAFE, SUSPICIOUS, PHISHING).
  - Human-readable explanation of detected risks.
  - Scan history table with timestamped results.
  - Dark mode with toggle.

- **Logging & Persistence**
  - All scans are logged to SQLite and to a rotating log file.
  - Each entry contains URL, classification, threat score, and timestamp.

---

### Project Structure

```text
PhishGuard-AI/
 ├── backend/
 │   ├── app.py                # FastAPI application & endpoints
 │   ├── url_analyzer.py       # URL feature extraction & heuristics
 │   ├── threat_scoring.py     # Threat score fusion logic
 │   ├── api_integrations.py   # VirusTotal / OpenPhish / PhishTank clients
 │   ├── database.py           # SQLite persistence & logging
 │   └── logs/                 # Application logs
 │
 ├── ml_model/
 │   ├── phishing_model.py     # Feature mapping & model loader
 │   ├── train_model.py        # Training script for RandomForest model
 │   └── dataset.csv           # Sample feature dataset for training
 │
 ├── frontend/
 │   ├── index.html            # Security dashboard UI
 │   ├── styles.css            # Dark mode styling & layout
 │   └── app.js                # Frontend logic & gauge visualization
 │
 ├── docs/
 │   └── architecture.md       # High-level architecture & data flow
 │
 ├── README.md
 └── requirements.txt
```

---

### Installation & Setup

#### 1. Clone the repository

```bash
git clone https://github.com/bhanuteja05/PhishGuard-AI-Phishing-Detection-System.git
cd PhishGuard-AI-Phishing-Detection-System
```

#### 2. Create a virtual environment

```bash
python -m venv .venv
source .venv/bin/activate      # On Windows: .venv\Scripts\activate
```

#### 3. Install dependencies

```bash
pip install -r requirements.txt
```

#### 4. Train the phishing detection model

This will read `ml_model/dataset.csv`, train a RandomForest classifier, and persist the model to `ml_model/phishing_model.pkl`.

```bash
python -m ml_model.train_model
```

#### 5. Configure optional threat intelligence APIs (optional but recommended)

Set the following environment variables if you want to enable external reputation checks:

- `VT_API_KEY` – VirusTotal API key.
- `OPENPHISH_FEED` – URL to an OpenPhish CSV/text feed.
- `PHISHTANK_API_KEY` – PhishTank API key.

If these are omitted, the application falls back to heuristic + ML-only detection.

#### 6. Run the backend API

```bash
uvicorn backend.app:app --reload --host 0.0.0.0 --port 8000
```

The FastAPI docs will be available at `http://localhost:8000/docs`, and health status at `http://localhost:8000/health`.

#### 7. Run Automated Tests

```bash
PYTHONPATH=. PHISHGUARD_OFFLINE=1 pytest -v
```

#### 7. Open the frontend dashboard

For simple local use, you can open `frontend/index.html` directly in your browser.

For a more production-like setup, serve the `frontend/` directory via a static web server and point it at the backend API (`http://localhost:8000` by default).

---

### How Phishing Detection Works

PhishGuard AI combines three layers of defense:

1. **Structural URL Analysis (Heuristics)**
   - Extracts URL features such as:
     - Length, dots, hyphens, subdomains.
     - Presence of HTTPS, usage of `@`, and IP-only hosts.
     - Domain age via WHOIS.
     - Suspicious keyword hits.
   - Applies expert-inspired rules:
     - Very long or deeply nested URLs increase risk.
     - Raw IPs, many hyphens, and `@` symbols are red flags.
     - Very young domains are more likely to be malicious.
     - HTTPS claims without a valid certificate are suspicious.
   - Outputs a heuristic risk score and a list of human-readable reasons that are shown in the UI.

2. **Machine Learning Classifier**
   - Uses the above features (without external feeds) as a feature vector.
   - RandomForest learns patterns between benign and phishing URLs.
   - Produces a phishing probability; the adapter converts this into:
     - A coarse label (`SAFE` / `SUSPICIOUS` / `PHISHING`).
     - A probability used by the threat scoring engine.

3. **Threat Intelligence (Optional)**
   - If configured, VirusTotal / OpenPhish / PhishTank responses are inspected for:
     - Malicious or suspicious votes.
     - Inclusion in known phishing URL feeds.
   - These signals boost the threat score when a URL is already known-bad.

The **threat scoring engine** combines these sources into a single normalized score (0–100) and a final classification. This is what you see in the gauge meter and the history table.

---

### Architecture & Security Controls

```mermaid
flowchart LR
    Client["Dashboard / API Client"] --> MW["Rate Limiter & Security Headers"]
    MW --> API["FastAPI (/scan-url, /scan-batch, /stats)"]
    API --> Guard["SSRF Target Guard (Blocks RFC1918/169.254.169.254)"]
    Guard --> Features["12-Feature Lexical, Punycode, Entropy & SSL Extractor"]
    Features --> Fusion["Threat Score Engine (40% Heuristic + 40% ML + 20% Intel)"]
    Fusion --> DB["SQLite Audit History"]
```

- **12-Feature ML + Heuristics:** Evaluates `url_length`, `num_dots`, `num_hyphens`, `num_subdomains`, `has_https`, `has_at_symbol`, `is_ip`, `has_punycode`, `has_risky_tld`, `hostname_entropy`, `domain_age_days`, and `keyword_count` (`ml_model/train_model.py` exports `ml_model/metrics.json`).
- **SSRF & API Hardening:** Blocks outbound socket/WHOIS probes against loopback, RFC 1918, and cloud metadata endpoints (`169.254.169.254`), enforces sliding-window rate limiting (`429`), and serves security headers (`X-Frame-Options: DENY`, `nosniff`).
- **1-Click Cloud Deploy:** Includes `render.yaml` and unified FastAPI static hosting for single-URL deployment.

---

### Future Improvements

- Deeper page content analysis (HTML, JavaScript, form targets).
- Screenshot capture and visual similarity analysis.
- Multi-model ensemble (gradient boosting, deep learning).
- User accounts with per-user scan history and tagging.
- Role-based access control for security teams.
- Containerization with Docker and CI/CD pipeline.

---

### Disclaimer

PhishGuard AI is a **demo / educational tool** and should not be used as the only control in production security environments. Always combine automated detection with multiple defense layers and human review.

