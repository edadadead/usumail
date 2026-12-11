import os
import re
import secrets
import sqlite3
import time
from collections import defaultdict
from datetime import timedelta, timezone
from urllib.parse import urlparse

import requests
from flask import Flask, jsonify, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:
    psycopg = None

# ==============================================================================
# EDIT YOUR DATA CENTERS & RENDER LINKS HERE
# ==============================================================================
DATA_CENTERS = {
    "primary": {
        "name": "Primary DC (UWS)",
        "region": "frankfurt",
        "url": "https://uwsmail.onrender.com",
    },
    "us-east": {
        "name": "US East DC (Virginia)",
        "region": "virginia",
        "url": "https://usumail-us.onrender.com",
    },
    "asia": {
        "name": "Asia DC (Singapore)",
        "region": "singapore",
        "url": "https://usumail-sg.onrender.com",
    },
}
DEFAULT_DC_KEY = "primary"
# ==============================================================================

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
CLUSTER_SECRET = os.environ.get("CLUSTER_SECRET") or app.secret_key

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=os.environ.get("RENDER", "") != "",
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    MAX_CONTENT_LENGTH=64 * 1024,
)

DOMAIN = "usumail.app"
USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,24}$")
RATE_BUCKET = defaultdict(list)
_DB_INITIALIZED = False


def get_active_dc() -> tuple[str, dict]:
    """Match active data center by request host, env var, or DEFAULT_DC_KEY."""
    req_host = (request.headers.get("X-Forwarded-Host") or request.host or "").split(":")[0].lower()
    for key, cfg in DATA_CENTERS.items():
        cfg_host = urlparse(cfg["url"]).hostname or ""
        if req_host and cfg_host.lower() == req_host:
            return key, cfg

    env_dc = (os.environ.get("DATA_CENTER") or os.environ.get("RENDER_REGION") or "").strip().lower()
    for key, cfg in DATA_CENTERS.items():
        if env_dc and (key.lower() == env_dc or cfg["region"].lower() == env_dc):
            return key, cfg

    fallback_key = DEFAULT_DC_KEY if DEFAULT_DC_KEY in DATA_CENTERS else next(iter(DATA_CENTERS))
    return fallback_key, DATA_CENTERS[fallback_key]


def bytes_to_io(data: bytes) -> str:
    """Convert raw bytes to i/o binary string where i=1 and o=0."""
    return "".join(
        "".join("i" if bit == "1" else "o" for bit in f"{b:08b}")
        for b in data
    )


def io_to_bytes(io_str: str) -> bytes:
    """Convert 8-char-per-byte i/o binary string back to raw bytes."""
    if len(io_str) % 8 != 0:
        raise ValueError("Invalid i/o binary length.")
    bits = "".join("1" if ch == "i" else "0" if ch == "o" else "" for ch in io_str)
    if len(bits) != len(io_str):
        raise ValueError("Invalid character in i/o binary.")
    return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))


def encode_2layer_io(secret_hash: str) -> str:
    """Layer 1: hash -> i/o binary. Layer 2: Layer 1 i/o string -> i/o binary."""
    layer1_io = bytes_to_io(secret_hash.encode("utf-8"))
    layer2_io = bytes_to_io(layer1_io.encode("ascii"))
    return layer2_io


def decode_2layer_io(layer2_io: str) -> str:
    """Decode 2-layer i/o binary back to the original hash string."""
    layer1_io = io_to_bytes(layer2_io).decode("ascii")
    secret_hash = io_to_bytes(layer1_io).decode("utf-8")
    return secret_hash


class DBConnection:
    def __init__(self, conn, is_postgres: bool):
        self.conn = conn
        self.is_postgres = is_postgres

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type:
            self.conn.rollback()
        self.conn.close()

    def execute(self, sql: str, params: tuple = ()):
        query = sql if self.is_postgres else sql.replace("%s", "?")
        cur = self.conn.cursor()
        cur.execute(query, params)
        return cur

    def commit(self):
        self.conn.commit()


def using_postgres() -> bool:
    return bool(os.environ.get("DATABASE_URL")) and psycopg is not None


def get_db() -> DBConnection:
    db_url = os.environ.get("DATABASE_URL")
    if db_url:
        if psycopg is None:
            raise RuntimeError("psycopg is not installed for DATABASE_URL.")
        conn = psycopg.connect(db_url, row_factory=dict_row)
        return DBConnection(conn, is_postgres=True)

    sqlite_path = os.environ.get("SQLITE_PATH", "usumail.db")
    conn = sqlite3.connect(sqlite_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return DBConnection(conn, is_postgres=False)


def ensure_db():
    global _DB_INITIALIZED
    if _DB_INITIALIZED:
        return
    pg = using_postgres()
    id_col = "SERIAL PRIMARY KEY" if pg else "INTEGER PRIMARY KEY AUTOINCREMENT"
    ts_col = "TIMESTAMPTZ NOT NULL DEFAULT NOW()" if pg else "TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP"

    with get_db() as db:
        db.execute(f"""
            CREATE TABLE IF NOT EXISTS users (
                id {id_col},
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_io_2layer TEXT NOT NULL,
                created_at {ts_col}
            );
        """)
        db.execute(f"""
            CREATE TABLE IF NOT EXISTS messages (
                id {id_col},
                sender_email TEXT NOT NULL,
                recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at {ts_col}
            );
        """)
        db.execute(f"""
            CREATE TABLE IF NOT EXISTS sent_messages (
                id {id_col},
                sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                recipient_email TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at {ts_col}
            );
        """)
        db.commit()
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
    dc_key, dc_cfg = get_active_dc()
    return render_template(
        "index.html",
        csrf_token=session["csrf_token"],
        domain=DOMAIN,
        active_dc_key=dc_key,
        active_dc=dc_cfg,
        data_centers=DATA_CENTERS,
    )


@app.get("/api/me")
def me():
    dc_key, dc_cfg = get_active_dc()
    uid = session.get("user_id")
    if not uid:
        return jsonify({
            "user": None,
            "csrf_token": session.get("csrf_token"),
            "active_dc_key": dc_key,
            "active_dc": dc_cfg,
            "data_centers": DATA_CENTERS,
        })
    try:
        ensure_db()
        with get_db() as db:
            row = db.execute("SELECT id, username, email FROM users WHERE id = %s", (uid,)).fetchone()
    except Exception:
        return jsonify({"error": "Database unavailable."}), 503
    if not row:
        session.clear()
        return jsonify({"user": None})
    return jsonify({
        "user": dict(row),
        "csrf_token": session.get("csrf_token"),
        "active_dc_key": dc_key,
        "active_dc": dc_cfg,
        "data_centers": DATA_CENTERS,
    })


@app.post("/api/register")
def register():
    if not require_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 403
    if rate_limited(f"reg:{client_ip()}", limit=5, window=300):
        return jsonify({"error": "Too many attempts. Try again later."}), 429

    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""
    remember = bool(data.get("remember", True))

    if not USERNAME_RE.match(username):
        return jsonify({"error": "Username must be 3-24 chars (a-z, 0-9, ., _, -)."}), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify({"error": "Password must be 8-128 characters."}), 400

    email = f"{username}@{DOMAIN}"
    pw_hash = generate_password_hash(password)
    pw_2layer_io = encode_2layer_io(pw_hash)

    try:
        ensure_db()
        with get_db() as db:
            if using_postgres():
                row = db.execute(
                    "INSERT INTO users (username, email, password_io_2layer) VALUES (%s, %s, %s) RETURNING id, username, email",
                    (username, email, pw_2layer_io),
                ).fetchone()
            else:
                cur = db.execute(
                    "INSERT INTO users (username, email, password_io_2layer) VALUES (%s, %s, %s)",
                    (username, email, pw_2layer_io),
                )
                row = db.execute(
                    "SELECT id, username, email FROM users WHERE id = %s",
                    (cur.lastrowid,),
                ).fetchone()
            db.commit()
    except Exception as exc:
        if "unique" in str(exc).lower():
            return jsonify({"error": "That Usumail address is already taken."}), 409
        return jsonify({"error": "Database unavailable."}), 503

    session.clear()
    session.permanent = remember
    session["user_id"] = row["id"]
    session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify({"user": dict(row), "csrf_token": session["csrf_token"]}), 201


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
    remember = bool(data.get("remember", True))

    try:
        ensure_db()
        with get_db() as db:
            user = db.execute(
                "SELECT id, username, email, password_io_2layer FROM users WHERE username = %s",
                (username,),
            ).fetchone()
    except Exception:
        return jsonify({"error": "Database unavailable."}), 503

    if not user:
        return jsonify({"error": "Invalid username or password."}), 401

    try:
        stored_hash = decode_2layer_io(user["password_io_2layer"])
    except Exception:
        return jsonify({"error": "Stored credential format error."}), 500

    if not check_password_hash(stored_hash, password):
        return jsonify({"error": "Invalid username or password."}), 401

    session.clear()
    session.permanent = remember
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
        with get_db() as db:
            me_row = db.execute("SELECT email FROM users WHERE id = %s", (uid,)).fetchone()
            if not me_row:
                return jsonify({"error": "User not found."}), 401
            my_email = me_row["email"]

            inbox_rows = db.execute(
                """
                SELECT id, sender_email, %s AS recipient_email, subject, body, created_at
                FROM messages
                WHERE recipient_id = %s
                ORDER BY id DESC
                LIMIT 100
                """,
                (my_email, uid),
            ).fetchall()

            sent_rows = db.execute(
                """
                SELECT id, %s AS sender_email, recipient_email, subject, body, created_at
                FROM sent_messages
                WHERE sender_id = %s
                ORDER BY id DESC
                LIMIT 100
                """,
                (my_email, uid),
            ).fetchall()
    except Exception:
        return jsonify({"error": "Database unavailable."}), 503

    combined = []
    for r in inbox_rows:
        item = dict(r)
        item["is_inbox"] = True
        combined.append(item)
    for r in sent_rows:
        item = dict(r)
        item["is_inbox"] = False
        combined.append(item)

    for item in combined:
        ts = item.get("created_at")
        if hasattr(ts, "astimezone"):
            item["created_at"] = ts.astimezone(timezone.utc).isoformat()
        else:
            item["created_at"] = str(ts)

    combined.sort(key=lambda x: x["created_at"], reverse=True)
    return jsonify({"messages": combined[:100]})


@app.post("/api/cluster/deliver")
def cluster_deliver():
    """Internal endpoint for another Usumail data center to deliver mail to a local user."""
    provided = request.headers.get("X-Cluster-Secret", "")
    if not provided or not secrets.compare_digest(provided, CLUSTER_SECRET):
        return jsonify({"error": "Forbidden"}), 403

    data = request.get_json(silent=True) or {}
    target_username = (data.get("target_username") or "").strip().lower()
    sender_email = (data.get("sender_email") or "").strip().lower()
    subject = (data.get("subject") or "(No subject)").strip()[:140]
    body = (data.get("body") or "").strip()[:10000]

    if not USERNAME_RE.match(target_username) or not sender_email.endswith(f"@{DOMAIN}") or not body:
        return jsonify({"error": "Invalid payload"}), 400

    try:
        ensure_db()
        with get_db() as db:
            recipient = db.execute(
                "SELECT id, email FROM users WHERE username = %s",
                (target_username,),
            ).fetchone()
            if not recipient:
                return jsonify({"error": "Not found on this DC"}), 404

            db.execute(
                "INSERT INTO messages (sender_email, recipient_id, subject, body) VALUES (%s, %s, %s, %s)",
                (sender_email, recipient["id"], subject, body),
            )
            db.commit()
    except Exception:
        return jsonify({"error": "Database error"}), 503

    return jsonify({"ok": True}), 201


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

    target_email = f"{target_username}@{DOMAIN}"
    active_key, active_dc = get_active_dc()

    try:
        ensure_db()
        with get_db() as db:
            sender_row = db.execute("SELECT email FROM users WHERE id = %s", (uid,)).fetchone()
            if not sender_row:
                return jsonify({"error": "Authentication required."}), 401
            sender_email = sender_row["email"]

            # 1. Try local data center first
            recipient = db.execute(
                "SELECT id, email FROM users WHERE username = %s",
                (target_username,),
            ).fetchone()

            if recipient:
                db.execute(
                    "INSERT INTO messages (sender_email, recipient_id, subject, body) VALUES (%s, %s, %s, %s)",
                    (sender_email, recipient["id"], subject, body),
                )
                db.execute(
                    "INSERT INTO sent_messages (sender_id, recipient_email, subject, body) VALUES (%s, %s, %s, %s)",
                    (uid, recipient["email"], subject, body),
                )
                db.commit()
                return jsonify({"ok": True, "to": recipient["email"], "delivered_dc": active_dc["name"]}), 201

            # 2. Try other configured data centers in DATA_CENTERS
            for dc_key, dc_cfg in DATA_CENTERS.items():
                if dc_key == active_key:
                    continue
                target_url = dc_cfg["url"].rstrip("/") + "/api/cluster/deliver"
                try:
                    resp = requests.post(
                        target_url,
                        headers={"X-Cluster-Secret": CLUSTER_SECRET},
                        json={
                            "target_username": target_username,
                            "sender_email": sender_email,
                            "subject": subject,
                            "body": body,
                        },
                        timeout=6,
                    )
                    if resp.status_code == 201:
                        db.execute(
                            "INSERT INTO sent_messages (sender_id, recipient_email, subject, body) VALUES (%s, %s, %s, %s)",
                            (uid, target_email, subject, body),
                        )
                        db.commit()
                        return jsonify({"ok": True, "to": target_email, "delivered_dc": dc_cfg["name"]}), 201
                except Exception:
                    continue

            return jsonify({"error": f"No Usumail user found for {target_email} on any data center."}), 404
    except Exception:
        return jsonify({"error": "Database unavailable."}), 503


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
