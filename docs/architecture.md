## PhishGuard AI Architecture

PhishGuard AI is a small, production-style phishing URL detection system composed of three main layers: a FastAPI backend, a Python-based machine learning model, and a static HTML/CSS/JS frontend dashboard.

### 1. Backend (FastAPI)

- **Entry point**: `backend/app.py`
- **Endpoints**:
  - `POST /scan-url`: Full analysis pipeline. Accepts a URL, runs feature extraction, heuristic rules, ML prediction, external reputation lookups, threat scoring, and logging. Returns the final classification, threat score, and rich details.
  - `GET /scan-history`: Returns the last N scans from SQLite for display in the UI.
  - `POST /analyze`: Alias for `/scan-url` (kept for extensibility or API consumers).
- **CORS** is enabled so the frontend can call the API from `http://localhost` in development.
- **Startup hook** ensures the SQLite database schema is created at process start.

#### 1.1 URL Feature Extraction & Heuristics

File: `backend/url_analyzer.py`

- **Feature extraction** (`extract_url_features`):
  - Parses the URL and computes:
    - `url_length`, `num_dots`, `num_hyphens`, `num_subdomains`
    - `has_https`, `has_at_symbol`, `is_ip`
    - `keyword_count` and `keyword_hits` using a curated list of phishing-related keywords (e.g., `login`, `verify`, `banking`).
  - Uses `whois` to estimate **domain age** in days. Young domains are a common phishing signal.
  - Uses `ssl` + TCP connect to check if a real TLS certificate is present when HTTPS is claimed.
- **Heuristic engine** (`apply_heuristics`):
  - Applies weighted rules for known phishing indicators:
    - Very long URLs, raw IP in URL, many nested subdomains, multiple hyphens.
    - `"@"` in URL path, missing HTTPS, suspicious keywords.
    - Very young domains and HTTPS claims that fail SSL checks.
  - Produces a `heuristic_score` (0–100), `heuristic_label` (SAFE/SUSPICIOUS/PHISHING), and a list of human-readable **reasons** used in the UI.

#### 1.2 Threat Scoring

File: `backend/threat_scoring.py`

- Combines three signals into a final **threat score** (0–100):
  - **Heuristic score** from `url_analyzer`.
  - **ML component**: maps the model’s label plus phishing probability into a numeric risk score.
  - **Reputation score**: derives additional risk from VirusTotal / OpenPhish / PhishTank if configured.
- Uses a weighted blend (heuristics 40%, ML 40%, reputation 20%) and then maps the final score into:
  - `SAFE` (0–39), `SUSPICIOUS` (40–69), `PHISHING` (70–100).

#### 1.3 External Threat Intelligence

File: `backend/api_integrations.py`

- Optional integrations with:
  - **VirusTotal** (`VT_API_KEY`): reads analysis stats to count malicious/suspicious votes.
  - **OpenPhish** (`OPENPHISH_FEED`): checks if the URL appears in an OpenPhish feed.
  - **PhishTank** (`PHISHTANK_API_KEY`): queries PhishTank’s API to see if the URL is a known phish.
- All integrations are **fail-safe**:
  - If API keys or feeds are not configured, the module returns an `"enabled": false` flag and a reason instead of raising.
  - Network errors are caught and turned into structured error info, keeping the main scan flow resilient.

#### 1.4 Persistence & Logging

File: `backend/database.py`

- **Database**: SQLite (`phishguard.db`) with a single `scans` table:
  - `url`, `classification`, `threat_score`, `details` (JSON), `created_at`.
- `log_scan` inserts a scan row and writes an INFO log line with URL, classification, and score.
- `get_scan_history` returns recent scans with parsed JSON details.
- **Logging**:
  - Uses `logging` with both file and console handlers.
  - Log file: `backend/logs/phishguard.log`.
  - Every scan is logged for auditability and debugging.

#### 1.5 ML Adapter

File: `backend/phishing_model_adapter.py`

- Thin adapter between the backend and the ML model in `ml_model/`:
  - Lazily loads the trained model from disk using `ml_model.phishing_model.load_model`.
  - Converts extracted URL features into the feature vector expected by the model.
  - Returns a normalized label (`SAFE`, `SUSPICIOUS`, `PHISHING`) and the phishing probability.

### 2. Machine Learning Model

Directory: `ml_model/`

- **Dataset**: `dataset.csv`
  - Synthetic, labeled examples with features:
    - `url_length`, `num_dots`, `num_hyphens`
    - `has_https`, `has_at_symbol`, `is_ip`
    - `domain_age_days`, `keyword_count`
  - `label` is binary (0 = benign, 1 = phishing).
- **Model definition**: `phishing_model.py`
  - Defines the feature vector schema and mapping from extracted URL features into numeric inputs.
  - Provides `load_model()` which loads `phishing_model.pkl` and raises a clear error if it is missing.
- **Training script**: `train_model.py`
  - Loads the dataset, performs a train/test split, fits a `RandomForestClassifier`, prints a classification report, and persists the trained model as `phishing_model.pkl`.
  - The backend relies on this model file at runtime.

### 3. Frontend Dashboard

Directory: `frontend/`

- **Static assets**: `index.html`, `styles.css`, `app.js`
- The UI is designed as a **single-page security dashboard** with:
  - URL input and scan button.
  - Threat gauge visualization (0–100) using `<canvas>`.
  - Classification badge (SAFE/SUSPICIOUS/PHISHING).
  - Human-readable risk reasons derived from backend heuristics.
  - Detailed breakdown panel showing:
    - URL structural features.
    - Heuristic scores and label.
    - ML prediction and probability.
    - Reputation intelligence from VirusTotal, OpenPhish, and PhishTank (or configuration status).
  - Scan history table populated from `GET /scan-history`.
- A basic **dark mode** is enabled by default with a toggle for light mode.

### 4. Data Flow for a Scan

1. User submits a URL from the frontend.
2. `app.js` issues `POST /scan-url` with the URL in JSON.
3. `backend/app.py`:
   - Extracts URL features via `url_analyzer.extract_url_features`.
   - Applies heuristic rules via `url_analyzer.apply_heuristics`.
   - Calls the ML adapter to obtain label and phishing probability.
   - Queries optional external reputation services.
   - Combines everything via `threat_scoring.compute_threat_score`.
   - Persists the scan in SQLite and logs it.
   - Returns the final classification, threat score, and detailed evidence.
4. The frontend renders:
   - Updated gauge and classification badge.
   - Risk reasons and technical details.
   - Updated scan history table via `GET /scan-history`.

### 5. Security Considerations

- **Input validation**:
  - The backend uses FastAPI + Pydantic’s `HttpUrl` type to reject malformed inputs early.
  - The frontend also performs basic URL presence validation.
- **Fail-safe design**:
  - Missing threat-intel credentials or network errors never break scans; the system gracefully degrades to heuristic + ML-only analysis.
- **Logging & auditing**:
  - Each scan is logged and stored with timestamp and threat score to support later incident review.
- **Limitations**:
  - The included dataset is small and synthetic – the model is intentionally simple for portfolio/demo use.
  - In a real environment, you would retrain on a large, up-to-date phishing corpus and harden rate-limiting, authentication, and sandboxing for deeper content analysis.

