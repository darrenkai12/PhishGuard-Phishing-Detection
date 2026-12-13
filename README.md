# PhishGuard — AI-Powered Phishing Detection, Digital Forensics & Browser Extension

A full-stack **machine learning phishing defense platform** and **Manifest V3 browser extension** built with Python, Flask, Scikit-learn, SQLite, Tailwind CSS, and Vanilla JavaScript.

> **Final Year Project (FYP)** — Co-developed by **Ong Shi Kai** & **Tang Wai Chung**

---

## Key Highlights

- **99.35% Test Accuracy (99.55% Recall)** using a leakage-free TF-IDF (5,000 features) + Linear SVM pipeline benchmarked on **38,945 emails** (Enron & SpamAssassin corpora) with **5-Fold Stratified Cross-Validation**.
- **Intrinsic Explainable AI (XAI) in < 20 ms**: Computes exact token-level contributions (`Contribution(w) = TF-IDF(w) × SVM coef_(w)`) directly on sparse matrices without SHAP/LIME overhead, rendering Top-6 phishing/safe driver bars and XSS-safe red/green highlights.
- **In-Memory `.eml` Forensics & Batch Triage**: Parses raw `.eml` files strictly in volatile memory (`io.BytesIO`, zero disk writes) for dual-layer SPF/DKIM/DMARC forgery checks, binary magic-byte spoofing, embedded OpenXML `vbaProject.bin` VBA macros, and SHA-256 fingerprinting alongside unified `.eml` / `.csv` batch scanning.
- **Standalone URL & Client-Side QR ("Quishing") Scanner**: Detects homoglyph spoofing and brand typosquatting via Levenshtein edit distance across 21 protected Malaysian and global brands, paired with browser-side `jsQR` `<canvas>` decoding and a **2.0-second bounded live DNS/TLS probe guarded against SSRF**.
- **Privacy-First Manifest V3 Extension + REST API**: On-demand extraction of only the single currently opened email in Gmail/Outlook Web (plus hidden `<a href>` targets), authenticated via revocable `pg_live_...` API keys, strict CORS, 100 KB payload limits, `20 req/min` rate limiting, and **3-minute single-use HMAC tickets** for seamless report handoff.
- **Defense-in-Depth Identity & Security Awareness**: Bcrypt (`$2b$12$`) password hashing, dual-mode MFA (5-min Email OTP & Google Authenticator TOTP), 30-day `HttpOnly` trusted-device cookies, 3-tier RBAC (`customer`, `staff`, `admin`), Chart.js analytics, ReportLab PDF/CSV exports, and an interactive 10-scenario phishing awareness quiz.

---

## Model Benchmark Summary

Evaluated on an unseen 20% test split (**7,789 emails**; TF-IDF fitted strictly on the 80% training split of **31,156 emails** to prevent data leakage):

| Classifier | Test Accuracy | Precision | Recall | F1-Score | 5-Fold CV Mean | Avg Inference Latency |
|---|---:|---:|---:|---:|---:|---:|
| **Linear SVM (Champion)** | **99.35%** | **99.30%** | **99.55%** | **99.42%** | **99.32% ± 0.08%** | **3.4 ms** |
| Logistic Regression | 99.19% | 99.07% | 99.50% | 99.29% | 99.17% ± 0.09% | 1.2 ms |
| Random Forest (100 trees) | 99.14% | 99.23% | 99.25% | 99.24% | 99.12% ± 0.11% | 18.6 ms |

![5-Fold Cross-Validation Comparison](ml_models/kfold_comparison.png)

---

## System Modules

| Module | Core Capabilities | Key Files |
|---|---|---|
| **1. User & Security Management** | Bcrypt hashing, Email OTP (5-min TTL, 3-attempt lockout, 60s cooldown), Google TOTP QR pairing, 30-day trusted devices, RBAC, dual-channel audit logs | `blueprints/auth.py`, `blueprints/mfa_settings.py`, `blueprints/admin.py` |
| **2. NLP & Feature Engineering** | HTML stripping, NLTK tokenization, stopword filtering, 5,000-term TF-IDF, URL & header heuristic extraction | `preprocess_data.py`, `utils/feature_extractor.py` |
| **3. ML Engine & Hybrid Scoring** | SVM / RF / LR training, singleton model caching, `60-20-20` hybrid risk scoring (`LOW < 35`, `MEDIUM 35–74`, `HIGH ≥ 75`) | `train_models.py`, `cv_and_risk_engine.py`, `utils/model_loader.py` |
| **4. Dashboards & Exports** | Personal scan console, Chart.js Doughnut & 7-day trend analytics, single-page ReportLab PDF & MYT-localized CSV exports | `blueprints/dashboard.py`, `blueprints/detection.py` |
| **5. Phishing Awareness & Quiz** | Interactive phishing defense study guide & 10-scenario simulation quiz with persisted breakdowns | `blueprints/awareness.py`, `templates/awareness/` |
| **6. Model Evaluation** | Classifier metrics dashboard, `2×2` Confusion Matrix, 5-fold CV charts, live inference latency sandbox | `kfold_validation.py`, `blueprints/evaluation.py` |
| **7. Email Forensics & Batch Triage** | In-memory `.eml` header forgery & 3-layer attachment binary/macro forensics + unified `.eml`/`.csv` batch triage (`413` size guard) | `blueprints/forensics.py`, `utils/eml_forensics.py` |
| **8. XAI & URL/QR Threat Scanner** | Linear SVM word attribution (`TF-IDF × Coef`) with XSS-safe highlights; Levenshtein typosquatting, pre/post-DNS SSRF guard & client-side `jsQR` | `utils/xai_explainer.py`, `utils/url_analyzer.py`, `blueprints/url_qr.py` |
| **9. Browser Extension & REST API** | Chrome/Edge Manifest V3 popup for Gmail/Outlook/active tabs, `X-API-Key` auth, `20 req/min` rate limit, CORS & single-use HMAC ticket handoff | `browser_extension/`, `blueprints/extension_api.py` |

---

## Project Structure

```text
Phishing_Detection_System/
├── app.py                     # Flask application factory, SQLite schema check & 413/cache guards
├── config.py                  # Environment-backed configuration (.env loader)
├── .env.example               # Environment variable template (copy to .env)
├── create_super_admin.py      # CLI script to seed the initial administrator account
├── preprocess_data.py         # Leakage-free 80/20 split & 5,000-term TF-IDF generation
├── train_models.py            # Multi-model training & champion serialization
├── cv_and_risk_engine.py      # Hybrid 60-20-20 risk scoring & 5-fold CV utilities
├── kfold_validation.py        # Cross-validation benchmark & chart generator
├── requirements.txt           # Python dependencies
├── blueprints/                # Modular Flask route controllers (auth, admin, detection, forensics, url_qr, extension_api, ...)
├── models/models.py           # SQLAlchemy ORM models (User, ActivityLog, DetectionHistory, QuizResult)
├── utils/                     # Stateless engines (model_loader, eml_forensics, xai_explainer, url_analyzer, otp/totp/session)
├── templates/ & static/       # Tailwind CSS + Chart.js templates with persistent Dark/Light mode
├── browser_extension/         # Chrome/Edge Manifest V3 extension (manifest.json, content.js, popup.*)
└── ml_models/                 # Serialized Linear SVM model, TF-IDF vectorizer & CV benchmark chart
```

---

## Quick Start (Local Setup)

### 1. Clone & Create Virtual Environment
```bash
git clone <your-repo-url>
cd Phishing_Detection_System
python -m venv venv

# Windows
venv\Scripts\activate
# macOS / Linux
source venv/bin/activate
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Configure Environment Variables
Copy `.env.example` to `.env` and set a `SECRET_KEY` (and optional Gmail SMTP credentials):
```bash
copy .env.example .env   # Windows
```
> **Note:** Leaving `MAIL_USERNAME` and `MAIL_PASSWORD` empty automatically runs Email OTP in safe console-output mode for local testing.

### 4. Bootstrap Admin Account & Start Server
```bash
python create_super_admin.py
python app.py
```
Open `http://127.0.0.1:5000` in your browser.

### 5. Load the Manifest V3 Browser Extension (Optional)
1. Open `chrome://extensions` or `edge://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select the `browser_extension/` folder.
3. Log in to PhishGuard, go to `/auth/profile`, generate a `pg_live_...` API key, and paste both the Server URL (`http://127.0.0.1:5000`) and API key into the extension's Settings panel.

---

## Security Controls Summary

- **Credential Protection**: Bcrypt (`$2b$12$`) salted password hashing; zero plaintext credentials in source control.
- **SSRF Isolation**: Pre-DNS (`is_blocked_hostname`) and post-DNS (`is_blocked_ip`) filtering blocks loopback, private RFC-1918, and cloud metadata (`169.254.169.254`) targets with strict 2.0-second socket caps and zero HTTP redirect following.
- **Upload & Memory Safety**: Client-side and Flask `MAX_CONTENT_LENGTH` (`10 MB` total / `5 MB` per `.eml`) HTTP `413` guards; attachments are inspected strictly in RAM.
- **XSS & Replay Defense**: Jinja2 auto-escaping on all XAI tokens, `textContent`-only DOM rendering in the browser extension, `20 req/min` sliding-window API rate limiting, strict CORS, and 3-minute single-use HMAC tickets.
