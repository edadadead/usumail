import os
import uuid
from datetime import datetime, timezone
import requests
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# In-memory store for quick prototyping (swap for Postgres/Supabase/KV for persistence)
MESSAGES = [
    {
        "id": "welcome-1",
        "from": "system@usumail.app",
        "to": "you@usumail.app",
        "subject": "Welcome to Usumail",
        "body": "Your Render + GitHub mail app is live.",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
]


def send_via_resend(sender: str, recipient: str, subject: str, body: str) -> tuple[bool, str]:
    api_key = os.environ.get("RESEND_API_KEY")
    if not api_key:
        return True, "Stored locally (set RESEND_API_KEY in Render to send real external emails)."

    resp = requests.post(
        "https://api.resend.com/emails",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json={
            "from": sender,
            "to": [recipient],
            "subject": subject,
            "text": body,
        },
        timeout=15,
    )
    if resp.status_code in (200, 201):
        return True, "Sent via Resend."
    return False, f"Resend error ({resp.status_code}): {resp.text}"


@app.get("/")
def home():
    return render_template("index.html")


@app.get("/api/messages")
def get_messages():
    return jsonify({"messages": list(reversed(MESSAGES))})


@app.post("/api/send")
def send_message():
    data = request.get_json(silent=True) or {}
    sender = (data.get("from") or "you@usumail.app").strip()
    recipient = (data.get("to") or "").strip()
    subject = (data.get("subject") or "(No subject)").strip()
    body = (data.get("body") or "").strip()

    if not recipient or not body:
        return jsonify({"error": "Recipient ('to') and body are required."}), 400

    ok, status_msg = send_via_resend(sender, recipient, subject, body)
    if not ok:
        return jsonify({"error": status_msg}), 502

    msg = {
        "id": str(uuid.uuid4()),
        "from": sender,
        "to": recipient,
        "subject": subject,
        "body": body,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    MESSAGES.append(msg)
    return jsonify({"message": msg, "delivery": status_msg}), 201


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
