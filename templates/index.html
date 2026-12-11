<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Usumail — Closed Network Mail</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 820px; margin: 2rem auto; padding: 0 1rem; background: #0d1015; color: #f3f4f6; }
    .card { background: #161a22; border: 1px solid #282e3b; border-radius: 10px; padding: 1.25rem; margin-bottom: 1.25rem; }
    input[type="text"], input[type="password"], textarea, select, button {
      width: 100%; box-sizing: border-box; margin-top: 0.5rem; padding: 0.65rem;
      border-radius: 8px; border: 1px solid #323949; background: #0f1319; color: #fff; font: inherit;
    }
    button { background: #2563eb; border: none; font-weight: 600; cursor: pointer; }
    button.secondary { background: #334155; }
    .row { display: flex; gap: 0.5rem; align-items: center; }
    .check-row { display: flex; gap: 0.5rem; align-items: center; margin-top: 0.65rem; font-size: 0.9rem; color: #cbd5e1; }
    .check-row input { width: auto; margin: 0; }
    .msg { border-bottom: 1px solid #252b38; padding: 0.75rem 0; }
    .msg:last-child { border-bottom: none; }
    .meta { font-size: 0.85rem; color: #9ca3af; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; background: #1e293b; color: #93c5fd; }
    .hidden { display: none; }
  </style>
</head>
<body>
  <div class="row" style="justify-content: space-between; flex-wrap: wrap;">
    <h1>
      Usumail
      <span class="badge">@{{ domain }} only</span>
      <span class="badge">DC: {{ active_dc.name }} ({{ active_dc.region }})</span>
    </h1>
  </div>

  <div class="card">
    <label class="meta" for="dc-select">Active Data Center Server</label>
    <div class="row">
      <select id="dc-select" style="margin-top: 0;">
        {% for key, dc in data_centers.items() %}
          <option value="{{ dc.url }}" {% if key == active_dc_key %}selected{% endif %}>
            {{ dc.name }} — {{ dc.url }}
          </option>
        {% endfor %}
      </select>
      <button class="secondary" style="width: auto; margin-top: 0;" onclick="switchDC()">Switch</button>
    </div>
  </div>

  <div id="auth-box" class="card">
    <h2>Sign In or Create Usumail Account</h2>
    <form id="auth-form" onsubmit="event.preventDefault(); auth('/api/login');">
      <input id="auth-user" name="username" type="text" placeholder="Username (e.g. alex)" autocomplete="username" required />
      <input id="auth-pass" name="password" type="password" placeholder="Password (min 8 chars)" autocomplete="current-password" required />
      <label class="check-row">
        <input id="remember-me" type="checkbox" checked />
        Keep me signed in (30 days)
      </label>
      <div class="row">
        <button type="submit">Log In</button>
        <button type="button" class="secondary" onclick="auth('/api/register')">Create Account</button>
      </div>
    </form>
    <p id="auth-status" class="meta"></p>
  </div>

  <div id="mail-box" class="hidden">
    <div class="card row" style="justify-content: space-between;">
      <div>Signed in as <strong id="me-email"></strong></div>
      <button class="secondary" style="width: auto; margin: 0;" onclick="logout()">Log Out</button>
    </div>

    <div class="card">
      <h2>New Internal Mail</h2>
      <input id="to" type="text" placeholder="Recipient username or user@{{ domain }}" />
      <input id="subject" type="text" placeholder="Subject" />
      <textarea id="body" rows="4" placeholder="Write private message..."></textarea>
      <button onclick="sendMail()">Send to Usumail User</button>
      <p id="send-status" class="meta"></p>
    </div>

    <div class="card">
      <h2>Your Private Inbox & Sent</h2>
      <div id="feed">Loading...</div>
    </div>
  </div>

  <script>
    let csrfToken = "{{ csrf_token }}";
    const DOMAIN = "{{ domain }}";

    function switchDC() {
      const targetUrl = document.getElementById("dc-select").value;
      if (targetUrl && targetUrl !== window.location.origin) {
        window.location.href = targetUrl;
      }
    }

    async function api(url, method = "GET", body = null) {
      const headers = { "X-CSRF-Token": csrfToken };
      if (body) headers["Content-Type"] = "application/json";
      const res = await fetch(url, { method, headers, body: body ? JSON.stringify(body) : null });
      const data = await res.json();
      if (data.csrf_token) csrfToken = data.csrf_token;
      return { ok: res.ok, data };
    }

    async function checkSession() {
      const { data } = await api("/api/me");
      if (data.user) {
        document.getElementById("auth-box").classList.add("hidden");
        document.getElementById("mail-box").classList.remove("hidden");
        document.getElementById("me-email").textContent = data.user.email;
        loadMessages();
      } else {
        document.getElementById("auth-box").classList.remove("hidden");
        document.getElementById("mail-box").classList.add("hidden");
      }
    }

    async function auth(endpoint) {
      const status = document.getElementById("auth-status");
      const passInput = document.getElementById("auth-pass");
      passInput.setAttribute("autocomplete", endpoint === "/api/register" ? "new-password" : "current-password");
      status.textContent = "Authenticating...";
      const { ok, data } = await api(endpoint, "POST", {
        username: document.getElementById("auth-user").value,
        password: passInput.value,
        remember: document.getElementById("remember-me").checked,
      });
      if (!ok) {
        status.textContent = data.error || "Failed.";
        return;
      }
      passInput.value = "";
      status.textContent = "";
      checkSession();
    }

    async function logout() {
      await api("/api/logout", "POST");
      checkSession();
    }

    async function sendMail() {
      const status = document.getElementById("send-status");
      const to = document.getElementById("to").value.trim().toLowerCase();
      if (to.includes("@") && !to.endsWith("@" + DOMAIN)) {
        status.textContent = `Blocked: Usumail users can only message @${DOMAIN} users.`;
        return;
      }
      status.textContent = "Sending...";
      const { ok, data } = await api("/api/send", "POST", {
        to,
        subject: document.getElementById("subject").value,
        body: document.getElementById("body").value,
      });
      if (!ok) {
        status.textContent = data.error || "Send failed.";
        return;
      }
      document.getElementById("body").value = "";
      status.textContent = `Delivered securely to ${data.to} (${data.delivered_dc})`;
      loadMessages();
    }

    async function loadMessages() {
      const { ok, data } = await api("/api/messages");
      const feed = document.getElementById("feed");
      if (!ok || !data.messages.length) {
        feed.innerHTML = '<p class="meta">No messages in your inbox.</p>';
        return;
      }
      feed.innerHTML = data.messages.map(m => `
        <div class="msg">
          <span class="badge">${m.is_inbox ? "INBOX" : "SENT"}</span>
          <strong>${esc(m.subject)}</strong>
          <div class="meta">From: ${esc(m.sender_email)} → To: ${esc(m.recipient_email)}</div>
          <p>${esc(m.body)}</p>
        </div>
      `).join("");
    }

    function esc(str) {
      return String(str).replace(/[&<>"']/g, c => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
      }[c]));
    }

    checkSession();
  </script>
</body>
</html>
