# PhishGuard – Smart Phishing Website Detection System

A free, local educational project built with Python, Flask, SQLite, HTML, CSS and JavaScript.

## Features
- URL validation and local rule-based risk scoring
- Three result levels: SAFE WEBSITE, SUSPICIOUS WEBSITE, PHISHING WEBSITE
- Explainable reasons and security recommendations
- SQLite scan history, dashboard counters, view previous result, clear history
- Copy results, responsive dark cybersecurity UI
- No submitted URL is fetched, opened, or executed

## Requirements
- Python 3.10 or newer
- VS Code (recommended)
- Internet is not required for scanning. Google Fonts may fall back to system fonts when offline.

## Run in VS Code (Windows PowerShell)
1. Extract the ZIP and open the `PhishGuard` folder in VS Code.
2. Open Terminal → New Terminal.
3. Create a virtual environment:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that terminal, then activate again. Alternatively use `.\.venv\Scripts\python.exe` for commands without activation.

4. Install dependencies:

   ```powershell
   py -m pip install -r requirements.txt
   ```

5. Start the application:

   ```powershell
   py app.py
   ```

6. Open `http://127.0.0.1:5000` in your browser. Stop the server with `Ctrl+C`.

The SQLite database `phishguard.db` is created automatically on first start.

## How the detection algorithm works
The scanner validates and normalizes the submitted URL, then adds risk points for indicators such as:
- HTTP instead of HTTPS: +15
- Very long URL: +5 or +10
- IP address used as hostname: +25
- Multiple subdomain levels: +7 or +15
- Suspicious words: weighted points, capped at +24
- Known link shortener: +12
- Certain unusual authority/domain patterns: +6 to +20
- Brand terms in a hostname: +8 heuristic points

The score is capped at 100:
- 0–29: SAFE WEBSITE
- 30–59: SUSPICIOUS WEBSITE
- 60–100: PHISHING WEBSITE

This is a simple, explainable demonstration model. The labels are heuristic classifications, not proof. A safe label means only that these particular checks did not find enough indicators. Legitimate websites can be flagged and malicious websites can evade these rules.

## Test examples
Use these as text-only examples; the app does not visit them:
- `https://example.com` – expected low-risk example
- `http://example.com/login` – HTTP and login-word indicators
- `http://192.0.2.10/verify-account` – documentation-only IP example plus suspicious wording
- `https://secure-login.example.com.account-check.example.net/verify` – deliberately suspicious-looking demonstration string

The IP range `192.0.2.0/24` is reserved for documentation. These are examples for testing the scoring logic, not live threat verdicts.

## API endpoints
- `POST /api/scan` JSON: `{"url":"https://example.com"}`
- `GET /api/history` – most recent 100 scans
- `GET /api/scan/<id>` – retrieve a saved scan
- `DELETE /api/history` – clear all scan history

## Security and privacy notes
- The backend never performs an HTTP request to the submitted URL. This avoids the core SSRF risk of server-side URL fetching.
- Only HTTP and HTTPS schemes are accepted. URLs with embedded credentials and local hostnames are rejected.
- Request body limit is 16 KB and URL length limit is 2,048 characters.
- No passwords or personal information are requested.
- This local demo does not include user accounts, production deployment hardening, or external threat-intelligence checks.
- Do not expose the Flask development server to the public internet. For production, use a production WSGI server, HTTPS, CSRF protection where applicable, authentication/authorization for history, secure configuration, logging, and rate limiting at the edge.

## Future improvements
A trusted threat-intelligence provider can be added behind a server-side adapter. Store API keys in environment variables, send only the required URL/hash data under the provider's terms, handle timeouts/errors, and display a separate “external lookup” field only after a real successful response. A trained ML model can later be added as a separate signal alongside the transparent heuristic score.
