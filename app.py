from flask import Flask, render_template, request, jsonify, abort
import sqlite3, re, ipaddress
from urllib.parse import urlsplit, urlunsplit
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "phishguard.db"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # 16 KB request limit
app.config["JSON_SORT_KEYS"] = False

SUSPICIOUS_WORDS = {
    "login": 8, "log-in": 8, "verify": 10, "verification": 10,
    "update": 6, "free": 7, "reward": 10, "prize": 10,
    "secure": 5, "account": 5, "password": 8, "banking": 8,
    "wallet": 6, "gift": 7, "claim": 8, "confirm": 7,
    "signin": 8, "security": 4, "urgent": 10
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "ow.ly", "buff.ly"}
BRANDS = ("paypal", "google", "microsoft", "apple", "amazon", "facebook", "instagram", "netflix", "bank")

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                normalized_url TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                reasons TEXT NOT NULL,
                recommendations TEXT NOT NULL,
                scanned_at TEXT NOT NULL
            )
        """)

def validate_and_normalize(raw):
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Please enter a website URL.")
    raw = raw.strip()
    if len(raw) > 2048:
        raise ValueError("URL is too long. Maximum length is 2,048 characters.")
    if any(ord(ch) < 32 or ch.isspace() for ch in raw):
        raise ValueError("URL cannot contain spaces or control characters.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        if parts.scheme.lower() not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS URLs are supported.")
        if not parts.hostname:
            raise ValueError("Enter a valid domain name.")
        if parts.username is not None or parts.password is not None:
            raise ValueError("URLs containing embedded usernames or passwords are not accepted.")
        # Accessing port triggers validation for malformed ports.
        _ = parts.port
        host = parts.hostname.rstrip(".").lower()
        try:
            host_ascii = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("The domain name is not valid.")
        if len(host_ascii) > 253:
            raise ValueError("Domain name is too long.")
        if host_ascii == "localhost" or host_ascii.endswith(".local"):
            raise ValueError("Localhost and local-network hostnames are not accepted.")
        normalized = urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, ""))
        return normalized, parts, host_ascii
    except ValueError as exc:
        if str(exc).startswith(("Only ", "Enter ", "URLs ", "The domain", "Domain ", "Localhost")):
            raise
        raise ValueError("Please enter a valid HTTP or HTTPS URL.")

def analyse_url(url):
    normalized, parts, host = validate_and_normalize(url)
    score = 0
    reasons = []
    scheme = parts.scheme.lower()
    path_query = (parts.path + "?" + parts.query).lower()
    full_lower = normalized.lower()

    def add(points, message):
        nonlocal score
        score += points
        reasons.append(message)

    if scheme != "https":
        add(15, "The URL uses HTTP rather than encrypted HTTPS.")
    if len(normalized) > 100:
        add(10, "The URL is unusually long (over 100 characters).")
    elif len(normalized) > 75:
        add(5, "The URL is longer than typical (over 75 characters).")

    try:
        ipaddress.ip_address(host.strip("[]"))
        add(25, "The hostname is an IP address instead of a normal domain.")
    except ValueError:
        pass

    labels = host.split(".")
    if len(labels) >= 5:
        add(15, "The domain contains many subdomain levels.")
    elif len(labels) == 4:
        add(7, "The domain contains several subdomain levels.")

    word_hits = [word for word in SUSPICIOUS_WORDS if word in full_lower]
    if word_hits:
        points = min(24, sum(SUSPICIOUS_WORDS[w] for w in word_hits))
        add(points, "Suspicious wording appears in the URL: " + ", ".join(word_hits[:6]) + ".")

    if host in SHORTENERS:
        add(12, "The URL uses a known link-shortening domain, which hides the destination.")

    if "@" in parts.netloc:
        add(20, "The URL contains an @ symbol in its authority section.")
    if "%" in parts.netloc:
        add(10, "The hostname section contains percent-encoding.")
    if host.count("-") >= 3:
        add(8, "The domain contains an unusually high number of hyphens.")
    if re.search(r"[0-9]{5,}", host):
        add(6, "The domain contains a long numeric sequence.")

    # A brand name appearing as part of an unrelated hostname can be a clue,
    # but this is deliberately a small heuristic and not proof of impersonation.
    brand_hits = [b for b in BRANDS if b in host and not host.endswith(b + ".com")]
    if brand_hits:
        add(8, "A well-known brand name appears inside the hostname; verify the exact registered domain.")

    if not reasons:
        reasons.append("No high-risk URL patterns were detected by the local heuristic checks.")

    score = min(100, score)
    if score >= 60:
        status = "PHISHING WEBSITE"
    elif score >= 30:
        status = "SUSPICIOUS WEBSITE"
    else:
        status = "SAFE WEBSITE"

    if status == "SAFE WEBSITE":
        recommendations = [
            "No major warning signs were found by this basic URL analysis.",
            "Still verify the domain spelling and the website owner before sharing information.",
            "Use multi-factor authentication and never reuse passwords."
        ]
    elif status == "SUSPICIOUS WEBSITE":
        recommendations = [
            "Do not enter passwords, payment details, or personal information until independently verified.",
            "Open the organisation's official website by typing its known address yourself.",
            "Check the sender and domain spelling carefully; HTTPS alone does not prove legitimacy."
        ]
    else:
        recommendations = [
            "Avoid opening the link or entering any information.",
            "Do not download files or approve unexpected sign-in prompts from this address.",
            "Report the message to the impersonated organisation or your IT/security team."
        ]

    return {
        "url": url.strip(),
        "normalized_url": normalized,
        "status": status,
        "risk_score": score,
        "reasons": reasons,
        "recommendations": recommendations,
        "scanned_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "analysis_type": "Local rule-based URL analysis",
        "external_lookup": "Not performed"
    }

@app.route("/")
def home():
    with get_db() as db:
        stats = db.execute("""
            SELECT COUNT(*) total,
            SUM(CASE WHEN status='SAFE WEBSITE' THEN 1 ELSE 0 END) safe,
            SUM(CASE WHEN status='SUSPICIOUS WEBSITE' THEN 1 ELSE 0 END) suspicious,
            SUM(CASE WHEN status='PHISHING WEBSITE' THEN 1 ELSE 0 END) phishing
            FROM scans
        """).fetchone()
        history = db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 8").fetchall()
    return render_template("index.html", stats=dict(stats), history=[dict(x) for x in history])

@app.post("/api/scan")
def scan():
    data = request.get_json(silent=True) or request.form
    try:
        result = analyse_url(data.get("url", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    with get_db() as db:
        cur = db.execute("""
            INSERT INTO scans (url, normalized_url, status, risk_score, reasons, recommendations, scanned_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (result["url"], result["normalized_url"], result["status"], result["risk_score"],
              "\n".join(result["reasons"]), "\n".join(result["recommendations"]), result["scanned_at"]))
        result["id"] = cur.lastrowid
    return jsonify(result)

@app.get("/api/history")
def history():
    with get_db() as db:
        rows = db.execute("SELECT id, url, status, risk_score, scanned_at FROM scans ORDER BY id DESC LIMIT 100").fetchall()
    return jsonify([dict(row) for row in rows])

@app.get("/api/scan/<int:scan_id>")
def scan_detail(scan_id):
    with get_db() as db:
        row = db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if row is None:
        return jsonify({"error": "Scan not found."}), 404
    item = dict(row)
    item["reasons"] = item["reasons"].splitlines()
    item["recommendations"] = item["recommendations"].splitlines()
    item["analysis_type"] = "Local rule-based URL analysis"
    item["external_lookup"] = "Not performed"
    return jsonify(item)

@app.delete("/api/history")
def clear_history():
    with get_db() as db:
        db.execute("DELETE FROM scans")
    return jsonify({"message": "Scan history cleared."})

@app.errorhandler(413)
def too_large(_):
    return jsonify({"error": "Request is too large."}), 413

if __name__ == "__main__":
    init_db()
    app.run(debug=True, host="127.0.0.1", port=5000)
