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
# ADD A DATA CENTER: just add "Name": "https://your-render-url.onrender.com"
# ==============================================================================
DATA_CENTERS = {
    "Primary DC": "https://uwsmail.onrender.com",
    "DC 2": "https://usumail-dc2.onrender.com",
}
# ==============================================================================

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
CLUSTER_SECRET = os.environ.get("CLUSTER_SECRET") or ""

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
_DB_READY = False


def current_dc() -> tuple[str, str]:
    host = (request.headers.get("X-Forwarded-Host") or request.host or "").split(":")[0].lower()
    for name, url in DATA_CENTERS.items():
        if urlparse(url).hostname == host:
            return name, url
    first_name = next(iter(DATA_CENTERS))
    return first_name, DATA_CENTERS[first_name]


def bytes_to_io(data: bytes) -> str:
    return "".join("".join("i" if b == "1" else "o" for b in f"{byte:08b}") for byte in data)


def io_to_bytes(io_str: str) -> bytes:
    if len(io_str) % 8 != 0:
        raise ValueError("Invalid length")
    bits = "".join("1" if c == "i" else "0" if c == "o" else "" for c in io_str)
    if len(bits) != len(io_str):
        raise ValueError("Invalid char")
    return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))


def encode_2layer_io(secret_hash: str) -> str:
    layer1 = bytes_to_io(secret_hash.encode("utf-8"))
    return bytes_to_io(layer1.encode("ascii"))


def decode_2layer_io(layer2_io: str) -> str:
    layer1 = io_to_bytes(layer2_io).decode("ascii")
    return io_to_bytes(layer1).decode("utf-8")


class DB:
    def __init__(self, conn, is_pg: bool):
        self.conn = conn
        self.is_pg = is_pg

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type:
            self.conn.rollback()
        self.conn.close()

    def execute(self, sql: str, params: tuple = ()):
        q = sql if self.is_pg else sql.replace("%s", "?")
        cur = self.conn.cursor()
        cur.execute(q, params)
        return cur

    def commit(self):
        self.conn.commit()


def is_pg() -> bool:
    return bool(os.environ.get("DATABASE_URL")) and psycopg is not None


def get_db() -> DB:
    db_url = os.environ.get("DATABASE_URL")
    if db_url:
        if psycopg is None:
            raise RuntimeError("psycopg missing")
        return DB(psycopg.connect(db_url, row_factory=dict_row), True)
    conn = sqlite3.connect(os.environ.get("SQLITE_PATH", "usumail.db"))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return DB(conn, False)


def ensure_db():
    global _DB_READY
    if _DB_READY:
        return
    pg = is_pg()
    id_type = "SERIAL PRIMARY KEY" if pg else "INTEGER PRIMARY KEY AUTOINCREMENT"
    ts_type = "TIMESTAMPTZ NOT NULL DEFAULT NOW()" if pg else "TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP"
    with get_db() as db:
        db.execute(f"""
            CREATE TABLE IF NOT EXISTS users (
                id {id_type},
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_io_2layer TEXT NOT NULL,
                created_at {ts_type}
            );
        """)
        db.execute(f"""
            CREATE TABLE IF NOT EXISTS messages (
                id {id_type},
                sender_email TEXT NOT NULL,
                recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at {ts_type}
            );
        """)
        db.execute(f"""
            CREATE TABLE IF NOT EXISTS sent_messages (
                id {id_type},
                sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                recipient_email TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at {ts_type}
            );
        """)
        db.commit()
    _DB_READY = True


def rate_limited(key: str, limit: int = 10, window: int = 60) -> bool:
    now = time.time()
    RATE_BUCKET[key] = [t for t in RATE_BUCKET[key] if now - t < window]
    if len(RATE_BUCKET[key]) >= limit:
        return True
    RATE_BUCKET[key].append(now)
    return False


def client_ip() -> str:
    fwd = request.headers.get("X-Forwarded-For", "")
    return fwd.split(",")[0].strip() or request.remote_addr or "unknown"


def require_csrf() -> bool:
    token = request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf_token", "")
    return bool(token and expected and secrets.compare_digest(token, expected))


@app.after_request
def security_headers(resp):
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
    dc_name, dc_url = current_dc()
    return render_template(
        "index.html",
        csrf_token=session["csrf_token"],
        domain=DOMAIN,
        dc_name=dc_name,
        dc_url=dc_url,
        data_centers=DATA_CENTERS,
    )


@app.get("/api/me")
def me():
    dc_name, dc_url = current_dc()
    uid = session.get("user_id")
    if not uid:
        return jsonify({"user": None, "csrf_token": session.get("csrf_token"), "dc_name": dc_name, "dc_url": dc_url})
    try:
        ensure_db()
        with get_db() as db:
            row = db.execute("SELECT id, username, email FROM users WHERE id = %s", (uid,)).fetchone()
    except Exception:
        return jsonify({"error": "Database unavailable."}), 503
    if not row:
        session.clear()
        return jsonify({"user": None})
    return jsonify({"user": dict(row), "csrf_token": session.get("csrf_token"), "dc_name": dc_name, "dc_url": dc_url})


@app.post("/api/register")
def register():
    if not require_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 403
    if rate_limited(f"reg:{client_ip()}", limit=5, window=300):
        return jsonify({"error": "Too many attempts."}), 429

    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""
    remember = bool(data.get("remember", True))

    if not USERNAME_RE.match(username):
        return jsonify({"error": "Username must be 3-24 chars (a-z, 0-9, ., _, -)."}), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify({"error": "Password must be 8-128 chars."}), 400

    pw_2layer = encode_2layer_io(generate_password_hash(password))
    email = f"{username}@{DOMAIN}"

    try:
        ensure_db()
        with get_db() as db:
            if is_pg():
                row = db.execute(
                    "INSERT INTO users (username, email, password_io_2layer) VALUES (%s, %s, %s) RETURNING id, username, email",
                    (username, email, pw_2layer),
                ).fetchone()
            else:
                cur = db.execute(
                    "INSERT INTO users (username, email, password_io_2layer) VALUES (%s, %s, %s)",
                    (username, email, pw_2layer),
                )
                row = db.execute("SELECT id, username, email FROM users WHERE id = %s", (cur.lastrowid,)).fetchone()
            db.commit()
    except Exception as exc:
        if "unique" in str(exc).lower():
            return jsonify({"error": "Username already taken."}), 409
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
        return jsonify({"error": "Too many login attempts."}), 429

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
        return jsonify({"error": "Credential error."}), 500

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

            inbox = db.execute(
                "SELECT id, sender_email, %s AS recipient_email, subject, body, created_at FROM messages WHERE recipient_id = %s ORDER BY id DESC LIMIT 100",
                (my_email, uid),
            ).fetchall()
            sent = db.execute(
                "SELECT id, %s AS sender_email, recipient_email, subject, body, created_at FROM sent_messages WHERE sender_id = %s ORDER BY id DESC LIMIT 100",
                (my_email, uid),
            ).fetchall()
    except Exception:
        return jsonify({"error": "Database unavailable."}), 503

    out = []
    for r in inbox:
        d = dict(r)
        d["is_inbox"] = True
        out.append(d)
    for r in sent:
        d = dict(r)
        d["is_inbox"] = False
        out.append(d)

    for item in out:
        ts = item.get("created_at")
        item["created_at"] = ts.astimezone(timezone.utc).isoformat() if hasattr(ts, "astimezone") else str(ts)

    out.sort(key=lambda x: x["created_at"], reverse=True)
    return jsonify({"messages": out[:100]})


@app.post("/api/cluster/deliver")
def cluster_deliver():
    if not CLUSTER_SECRET:
        return jsonify({"error": "Cluster secret not set"}), 503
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
            recipient = db.execute("SELECT id FROM users WHERE username = %s", (target_username,)).fetchone()
            if not recipient:
                return jsonify({"error": "User not on this DC"}), 404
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
        return jsonify({"error": "Rate limit reached."}), 429

    data = request.get_json(silent=True) or {}
    to_raw = (data.get("to") or "").strip().lower()
    subject = (data.get("subject") or "(No subject)").strip()[:140]
    body = (data.get("body") or "").strip()[:10000]

    if not body:
        return jsonify({"error": "Message body is required."}), 400

    if "@" in to_raw:
        if not to_raw.endswith(f"@{DOMAIN}"):
            return jsonify({"error": f"Only @{DOMAIN} users allowed."}), 400
        target_username = to_raw.removesuffix(f"@{DOMAIN}")
    else:
        target_username = to_raw

    if not USERNAME_RE.match(target_username):
        return jsonify({"error": f"Invalid @{DOMAIN} recipient."}), 400

    target_email = f"{target_username}@{DOMAIN}"
    active_name, active_url = current_dc()

    try:
        ensure_db()
        with get_db() as db:
            sender_row = db.execute("SELECT email FROM users WHERE id = %s", (uid,)).fetchone()
            if not sender_row:
                return jsonify({"error": "Authentication required."}), 401
            sender_email = sender_row["email"]

            recipient = db.execute("SELECT id, email FROM users WHERE username = %s", (target_username,)).fetchone()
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
                return jsonify({"ok": True, "to": recipient["email"], "delivered_dc": active_name}), 201

            if CLUSTER_SECRET:
                for name, url in DATA_CENTERS.items():
                    if url.rstrip("/") == active_url.rstrip("/"):
                        continue
                    try:
                        resp = requests.post(
                            url.rstrip("/") + "/api/cluster/deliver",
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
                            return jsonify({"ok": True, "to": target_email, "delivered_dc": name}), 201
                    except Exception:
                        continue

            return jsonify({"error": f"No @{DOMAIN} user found for {target_username}."}), 404
    except Exception:
        return jsonify({"error": "Database unavailable."}), 503


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
