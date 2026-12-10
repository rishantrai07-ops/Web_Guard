# WebGuard - Web Application Vulnerability Assessment Platform

WebGuard is a modular, professional Python and Flask-based Dynamic Application Security Testing (DAST) tool designed for authorized web application vulnerability assessment, security posture auditing, and compliance reporting referencing OWASP standards.

---

## 🌟 Key Features & Core Modules

1. **Internal Web Crawler (`scanner/crawler.py`)**:
   - Breadth-first traversal discovering internal links and HTML forms.
   - Strict same-domain enforcement preventing out-of-scope testing.
   - Configurable crawl depth, maximum pages limit, request timeouts, and rate-limiting delays.
   - Comprehensive form input extraction (names, types, methods, action endpoints).

2. **Safe SQL Injection Detector (`scanner/sqli.py`)**:
   - Safe, non-destructive test probes (syntax error probes and boolean differential tests).
   - Multi-DBMS error pattern recognition (MySQL/MariaDB, PostgreSQL, SQLite, MS SQL Server, Oracle).
   - Distinguishes **Confirmed** (database syntax error matched) from **Suspected** (internal server error 500 on quote).
   - *Never performs destructive queries, DROP/INSERT/UPDATE, or database exfiltration.*

3. **Harmless Reflected XSS Detector (`scanner/xss.py`)**:
   - Uses inert, unique alphanumeric canary tokens and non-malicious special character probes.
   - Context-aware reflection parsing (HTML body tag injection, attribute breakouts, script contexts).
   - **Playwright Headless Chromium Integration**: Executes browser-based DOM verification to evaluate rendered DOM state.
   - Distinguishes **Confirmed** vs **Suspected** reflection.

4. **HTTP Security Header Analyzer (`scanner/headers.py`)**:
   - Checks `Content-Security-Policy` (CSP) and flags weak directives (`unsafe-inline`, `unsafe-eval`, wildcards).
   - Checks `Strict-Transport-Security` (HSTS) on HTTPS origins.
   - Checks `X-Frame-Options` and CSP `frame-ancestors` against clickjacking (CWE-1021).
   - Checks `X-Content-Type-Options: nosniff` against MIME sniffing (CWE-16).
   - Checks `Referrer-Policy` against query leakage (CWE-200).
   - Audits `Permissions-Policy` and server banner disclosures (`Server`, `X-Powered-By`).

5. **Session & Cookie Security Analyzer (`scanner/session.py`)**:
   - Evaluates `Set-Cookie` directives for `HttpOnly`, `Secure`, and `SameSite` flags.
   - Flags sensitive session identifiers exposed to client-side JavaScript or cleartext HTTP transmission.

6. **Cross-Site Request Forgery (CSRF) Analyzer (`scanner/csrf.py`)**:
   - Audits all state-changing HTML forms (POST, PUT, DELETE) for anti-CSRF synchronizer tokens.
   - Detects weak or unpopulated tokens.

7. **Vulnerability Severity & Risk Scoring**:
   - Findings categorized into High, Medium, Low, and Informational tiers.
   - Dynamic 0–100 Security Health Score calculation with severity weighting.
   - OWASP Top 10 (2021) and CWE classification.

8. **SQLite Database (`database/db.py`)**:
   - Persistent scan history, configuration tracking, findings storage, and log records.
   - Thread-safe connection handling and aggregate queries.

9. **ReportLab PDF Report Generator (`reports/generator.py`)**:
   - Executive-ready cybersecurity audit report with target metadata and health score.
   - Severity breakdown tables and OWASP remediation timelines.
   - Detailed technical findings with observed evidence code boxes and step-by-step remediation advice.
   - Two-pass canvas with dynamic page numbering ("Page X of Y") and confidentiality notices.

10. **Interactive Cyber Dashboard**:
    - Modern dark cybersecurity aesthetic with glassmorphism and cyan/emerald neon accents.
    - Chart.js interactive visualizations (Severity Doughnut, Top Vulnerability Bar Chart).
    - Real-time terminal console output with live scan log streaming.
    - Interactive findings table with instant search and severity filtering.
    - Finding detail modals with complete technical evidence and OWASP remediations.

11. **Built-in Local Test Sandbox (`/sandbox`)**:
    - Embedded safe demonstration target with endpoints for reflected parameters, database error probes, and forms without CSRF tokens.

---

## 🛠️ Technology Stack

- **Backend**: Python 3.10+, Flask, SQLite
- **Networking & Parsing**: Requests, BeautifulSoup4
- **Browser Automation**: Playwright (Headless Chromium)
- **PDF Generation**: ReportLab
- **Frontend**: HTML5, Vanilla CSS, JavaScript, Bootstrap 5, Bootstrap Icons, Chart.js

---

## 💻 Installation & Execution Guide (Windows)

### 1. Prerequisites
- Python 3.10 or higher installed on Windows.
- Ensure `python` and `pip` are accessible in PowerShell or Command Prompt.

### 2. Set Up Virtual Environment & Dependencies

Open PowerShell in the project directory:

```powershell
# Navigate to the project root
cd c:\Users\risha\OneDrive\Desktop\Minor_project

# Create a virtual environment (if not already created)
python -m venv venv

# Activate the virtual environment
.\venv\Scripts\Activate.ps1

# Upgrade pip and install all required dependencies
pip install -r requirements.txt

# Install Playwright Chromium browser binaries
playwright install chromium
```

*(Note: If PowerShell displays a script execution policy error when activating the venv, run `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned` or use `.\venv\Scripts\activate.bat` in CMD).*

### 3. Launch WebGuard

Run the Flask application:

```powershell
python app.py
```

### 4. Access the Application

- **Cybersecurity Operations Dashboard**: [http://127.0.0.1:5000](http://127.0.0.1:5000)
- **Built-in Test Target Sandbox**: [http://127.0.0.1:5000/sandbox](http://127.0.0.1:5000/sandbox)
- **New Assessment Configuration**: [http://127.0.0.1:5000/scan/new](http://127.0.0.1:5000/scan/new)
- **Scan History & Archives**: [http://127.0.0.1:5000/history](http://127.0.0.1:5000/history)

---

## 🔒 Responsible Assessment & Safety Guarantee

WebGuard adheres to strict defensive security engineering standards:
- **Authorization Required**: Users must explicitly confirm authorization before any scan can proceed.
- **Strict Domain Boundary**: Crawling and analysis strictly adhere to the hostname of the target URL.
- **Non-Destructive Testing**: Only safe syntax checks and harmless canary tokens are transmitted. No SQL injection payloads that alter databases (`DROP`, `INSERT`, `UPDATE`), no denial-of-service stress tests, and no data extraction are performed.

---

## 📁 Project Structure

```text
Minor_project/
├── app.py                      # Flask web server, REST endpoints, and Sandbox routes
├── requirements.txt            # Dependency specification
├── README.md                   # System documentation & Windows instructions
├── database/
│   ├── __init__.py
│   ├── db.py                   # SQLite schema, queries, metrics, and models
│   └── webguard.db             # Auto-generated SQLite database
├── scanner/
│   ├── __init__.py
│   ├── crawler.py              # Same-domain web crawler and form extractor
│   ├── headers.py              # HTTP security headers analyzer (CSP, HSTS, etc.)
│   ├── session.py              # Cookie and session security analyzer
│   ├── csrf.py                 # CSRF protection analyzer for HTML forms
│   ├── sqli.py                 # Safe SQL injection detector
│   ├── xss.py                  # Reflected XSS detector with Playwright verification
│   └── engine.py               # Asynchronous multi-phase scan orchestrator
├── reports/
│   ├── __init__.py
│   └── generator.py            # ReportLab PDF report generation engine
├── static/
│   ├── css/
│   │   └── style.css           # Dark cybersecurity theme and terminal styles
│   └── js/
│       └── dashboard.js        # Chart.js charts, live log stream, and UI filters
└── templates/
    ├── base.html               # Master layout template
    ├── dashboard.html          # Executive cybersecurity dashboard
    ├── scan.html               # New assessment configuration form
    ├── results.html            # Real-time scan monitoring & findings console
    ├── index.html              # Scan history and PDF download archives
    └── sandbox.html            # Safe local test target playground
```
