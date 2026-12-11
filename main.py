import os
import re
import secrets
import time
from collections import defaultdict
from datetime import timezone

import psycopg
from psycopg.rows import dict_row
from flask import Flask, jsonify, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=os.environ.get("RENDER", "") != "",
    MAX_CONTENT_LENGTH=64 * 1024,
)

DOMAIN = "usumail.app"
USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,24}$")
RATE_BUCKET = defaultdict(list)
_DB_INITIALIZED = False


def get_db():
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        raise RuntimeError("DATABASE_URL environment variable is missing.")
    return psycopg.connect(db_url, row_factory=dict_row)


def ensure_db():
    global _DB_INITIALIZED
    if _DB_INITIALIZED:
        return
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS messages (
                    id SERIAL PRIMARY KEY,
                    sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
            """)
        conn.commit()
    _DB_INITIALIZED = True


def rate_limited(key: str, limit: int = 10, window: int = 60) -> bool:
    now = time.time()
    recent = [t for t in RATE_BUCKET[key] if now - t < window]
    RATE_BUCKET[key] = recent
    if len(recent) >= limit:
        return True
    RATE_BUCKET[key].append(now)
    return False


def client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    return forwarded.split(",")[0].strip() or request.remote_addr or "unknown"


def require_csrf() -> bool:
    token = request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf_token", "")
    return bool(token and expected and secrets.compare_digest(token, expected))


@app.after_request
def apply_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';"
    )
    return resp


@app.get("/")
def home():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return render_template("index.html", csrf_token=session["csrf_token"], domain=DOMAIN)


@app.get("/api/me")
def me():
    uid = session.get("user_id")
    if not uid:
        return jsonify({"user": None, "csrf_token": session.get("csrf_token")})
    try:
        ensure_db()
        with get_db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, username, email FROM users WHERE id = %s", (uid,))
                user = cur.fetchone()
    except Exception:
        return jsonify({"error": "Database unavailable."}), 503
    if not user:
        session.clear()
        return jsonify({"user": None})
    return jsonify({"user": user, "csrf_token": session.get("csrf_token")})


@app.post("/api/register")
def register():
    if not require_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 403
    if rate_limited(f"reg:{client_ip()}", limit=5, window=300):
        return jsonify({"error": "Too many attempts. Try again later."}), 429

    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""

    if not USERNAME_RE.match(username):
        return jsonify({"error": "Username must be 3-24 chars (a-z, 0-9, ., _, -)."}), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify({"error": "Password must be 8-128 characters."}), 400

    email = f"{username}@{DOMAIN}"
    pw_hash = generate_password_hash(password)

    try:
        ensure_db()
        with get_db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO users (username, email, password_hash) VALUES (%s, %s, %s) RETURNING id, username, email",
                    (username, email, pw_hash),
                )
                user = cur.fetchone()
            conn.commit()
    except psycopg.errors.UniqueViolation:
        return jsonify({"error": "That Usumail address is already taken."}), 409
    except Exception:
        return jsonify({"error": "Database unavailable."}), 503

    session.clear()
    session["user_id"] = user["id"]
    session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify({"user": user, "csrf_token": session["csrf_token"]}), 201


@app.post("/api/login")
def login():
    if not require_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 403
    if rate_limited(f"login:{client_ip()}", limit=8, window=300):
        return jsonify({"error": "Too many login attempts. Wait 5 minutes."}), 429

    data = request.get_json(silent=True) or {}
    raw_user = (data.get("username") or "").strip().lower()
    username = raw_user.removesuffix(f"@{DOMAIN}")
    password = data.get("password") or ""

    try:
        ensure_db()
        with get_db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, username, email, password_hash FROM users WHERE username = %s", (username,))
                user = cur.fetchone()
    except Exception:
        return jsonify({"error": "Database unavailable."}), 503

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid username or password."}), 401

    session.clear()
    session["user_id"] = user["id"]
    session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify({
        "user": {"id": user["id"], "username": user["username"], "email": user["email"]},
        "csrf_token": session["csrf_token"],
    })


@app.post("/api/logout")
def logout():
    if not require_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 403
    session.clear()
    session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify({"ok": True, "csrf_token": session["csrf_token"]})


@app.get("/api/messages")
def list_messages():
    uid = session.get("user_id")
    if not uid:
        return jsonify({"error": "Authentication required."}), 401

    try:
        ensure_db()
        with get_db() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT
                        m.id,
                        s.email AS sender_email,
                        r.email AS recipient_email,
                        m.subject,
                        m.body,
                        m.created_at,
                        (m.recipient_id = %s) AS is_inbox
                    FROM messages m
                    JOIN users s ON s.id = m.sender_id
                    JOIN users r ON r.id = m.recipient_id
                    WHERE m.recipient_id = %s OR m.sender_id = %s
                    ORDER BY m.created_at DESC
                    LIMIT 100
                """, (uid, uid, uid))
                rows = cur.fetchall()
    except Exception:
        return jsonify({"error": "Database unavailable."}), 503

    for row in rows:
        row["created_at"] = row["created_at"].astimezone(timezone.utc).isoformat()
    return jsonify({"messages": rows})


@app.post("/api/send")
def send_message():
    uid = session.get("user_id")
    if not uid:
        return jsonify({"error": "Authentication required."}), 401
    if not require_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 403
    if rate_limited(f"send:{uid}", limit=20, window=60):
        return jsonify({"error": "Rate limit reached. Slow down."}), 429

    data = request.get_json(silent=True) or {}
    to_raw = (data.get("to") or "").strip().lower()
    subject = (data.get("subject") or "(No subject)").strip()[:140]
    body = (data.get("body") or "").strip()[:10000]

    if not body:
        return jsonify({"error": "Message body is required."}), 400

    if "@" in to_raw:
        if not to_raw.endswith(f"@{DOMAIN}"):
            return jsonify({"error": f"External addresses blocked. You can only email @{DOMAIN} users."}), 400
        target_username = to_raw.removesuffix(f"@{DOMAIN}")
    else:
        target_username = to_raw

    if not USERNAME_RE.match(target_username):
        return jsonify({"error": f"Invalid @{DOMAIN} recipient."}), 400

    try:
        ensure_db()
        with get_db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, email FROM users WHERE username = %s", (target_username,))
                recipient = cur.fetchone()
                if not recipient:
                    return jsonify({"error": f"No Usumail user found for {target_username}@{DOMAIN}."}), 404

                cur.execute(
                    "INSERT INTO messages (sender_id, recipient_id, subject, body) VALUES (%s, %s, %s, %s) RETURNING id",
                    (uid, recipient["id"], subject, body),
                )
            conn.commit()
    except Exception:
        return jsonify({"error": "Database unavailable."}), 503

    return jsonify({"ok": True, "to": recipient["email"]}), 201


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
